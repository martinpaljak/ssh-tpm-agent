package agent_test

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/foxboron/ssh-tpm-agent/agent"
	"github.com/foxboron/ssh-tpm-agent/internal/keytest"
	"github.com/foxboron/ssh-tpm-agent/key"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"github.com/google/go-tpm/tpm2/transport/simulator"
)

// A scenario is the order in which keys sign
type scenario struct {
	name  string
	keys  int
	signs func(r *rand.Rand) []int
}

var scenarios = []scenario{
	{
		// For example the host key of sshd, and the keys of a few users
		name: "one key often, others occasionally",
		keys: 9,
		signs: func(r *rand.Rand) []int {
			s := make([]int, 48)
			for i := range s {
				if r.IntN(4) == 0 {
					s[i] = 1 + r.IntN(8)
				}
			}
			return s
		},
	},
	{
		name: "all keys seldom, at random",
		keys: 8,
		signs: func(r *rand.Rand) []int {
			s := make([]int, 24)
			for i := range s {
				s[i] = r.IntN(8)
			}
			return s
		},
	},
	{
		name: "all keys equally often, in bursts",
		keys: 4,
		signs: func(r *rand.Rand) []int {
			var s []int
			for k := 0; len(s) < 48; k = (k + 1 + r.IntN(3)) % 4 {
				for range 3 + r.IntN(6) {
					s = append(s, k)
				}
			}
			return s
		},
	},
}

// A mode turns on a way of keeping keys loaded
type mode struct {
	name   string
	own    bool // keys on connections of their own
	enable func(ag *agent.Agent, tpm transport.TPMCloser, open func() (transport.TPMCloser, error))
}

var modes = []mode{
	{name: "plain"},
	{
		// All keys on the agent's connection, as with a TPM without a
		// resource manager
		name: "one connection",
		enable: func(ag *agent.Agent, tpm transport.TPMCloser, _ func() (transport.TPMCloser, error)) {
			ag.DangerouslyFasterKeys(shared(tpm))
		},
	},
	{
		name: "own connections",
		own:  true,
		enable: func(ag *agent.Agent, _ transport.TPMCloser, open func() (transport.TPMCloser, error)) {
			ag.DangerouslyFasterKeys(open)
		},
	},
}

// TestScenarios signs in each scenario in each mode, and checks every
// signature. It runs on the simulator, or with SSH_TPM_AGENT_TEST_TPMRM=1 on
// the TPM behind /dev/tpmrm0, where it logs how long the signatures take. It
// creates only transient objects there.
func TestScenarios(t *testing.T) {
	hw := os.Getenv("SSH_TPM_AGENT_TEST_TPMRM") != ""
	var tpm transport.TPMCloser
	var err error
	if hw {
		tpm, err = linuxtpm.Open("/dev/tpmrm0")
	} else {
		tpm, err = simulator.OpenSimulator()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer tpm.Close()
	open := shared(tpm)
	if hw {
		open = func() (transport.TPMCloser, error) { return linuxtpm.Open("/dev/tpmrm0") }
	}

	var keys []key.SSHTPMKey
	for range slices.MaxFunc(scenarios, func(a, b scenario) int { return a.keys - b.keys }).keys {
		k, err := keytest.MkKey(t, tpm, tpm2.TPMAlgECC, 256, []byte(""), "")
		if err != nil {
			t.Fatalf("failed creating key: %v", err)
		}
		keys = append(keys, *k)
	}

	var report strings.Builder
	fmt.Fprintf(&report, "\n%-36s %-40s %5s %5s %7s %7s %7s %7s\n", "scenario", "mode", "signs", "loads", "mean", "p50", "p95", "max")
	for _, sc := range scenarios {
		signs := sc.signs(rand.New(rand.NewPCG(1, 2)))
		for _, m := range modes {
			t.Run(sc.name+"/"+m.name, func(t *testing.T) {
				counter := &loadCounter{TPMCloser: tpm}
				ag := keytest.NewTestAgent(t, counter)
				defer ag.Close()
				countOpen := func() (transport.TPMCloser, error) {
					c, err := open()
					return &countingConn{TPMCloser: c, counter: counter}, err
				}
				if m.enable != nil {
					m.enable(ag, counter, countOpen)
				}
				var agentKeys []*key.SSHTPMKey
				for i := range sc.keys {
					k := keys[i] // a copy, not loaded yet
					if err := ag.AddKey(&k); err != nil {
						t.Fatalf("failed saving key: %v", err)
					}
					agentKeys = append(agentKeys, &k)
				}

				var ms []float64
				for _, i := range signs {
					pub := *agentKeys[i].PublicKey
					start := time.Now()
					sig, err := ag.Sign(pub, []byte("test"))
					ms = append(ms, float64(time.Since(start).Microseconds())/1000)
					if err != nil {
						t.Fatalf("failed signing: %v", err)
					}
					if err := pub.Verify([]byte("test"), sig); err != nil {
						t.Fatalf("signature is not from key %d: %v", i, err)
					}
				}

				var sum float64
				for _, v := range ms {
					sum += v
				}
				slices.Sort(ms)
				fmt.Fprintf(&report, "%-36s %-40s %5d %5d %7.1f %7.1f %7.1f %7.1f\n", sc.name, m.name, len(ms),
					counter.loads, sum/float64(len(ms)), ms[len(ms)/2], ms[len(ms)*95/100], ms[len(ms)-1])
				if used := len(slices.Compact(slices.Sorted(slices.Values(signs)))); hw && m.own && counter.loads != used {
					t.Errorf("%d loads for %d keys used, want each key loaded once", counter.loads, used)
				}
			})
		}
	}
	if hw {
		t.Log("latency in ms, loads count Load commands:" + report.String())
	}
}

// countingConn counts the Load commands on a connection in counter
type countingConn struct {
	transport.TPMCloser
	counter *loadCounter
}

func (c *countingConn) Send(cmd []byte) ([]byte, error) {
	if tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10])) == tpm2.TPMCCLoad {
		c.counter.loads++
	}
	return c.TPMCloser.Send(cmd)
}
