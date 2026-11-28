package agent_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"log"
	"net"
	"path"
	"testing"

	"github.com/foxboron/ssh-tpm-agent/agent"
	"github.com/foxboron/ssh-tpm-agent/internal/keyring"
	"github.com/foxboron/ssh-tpm-agent/internal/keytest"
	"github.com/foxboron/ssh-tpm-agent/key"
	"github.com/foxboron/ssh-tpm-agent/utils"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/simulator"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func TestAddKey(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatal(err)
	}
	defer tpm.Close()

	socket := path.Join(t.TempDir(), "socket")
	unixList, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: socket})

	if err != nil {
		log.Fatalln("Failed to listen on UNIX socket:", err)
	}
	defer unixList.Close()

	ag := agent.NewAgent(unixList,
		[]sshagent.ExtendedAgent{},
		// Keyring callback
		func() *keyring.ThreadKeyring { return &keyring.ThreadKeyring{} },
		// TPM Callback
		func() transport.TPMCloser { return tpm },
		// Owner password
		func() ([]byte, error) { return []byte(""), nil },
		// PIN Callback
		func(_ key.SSHTPMKeys) ([]byte, *keyring.Key, error) { return []byte(""), nil, nil },
	)
	defer ag.Stop()

	conn, err := net.Dial("unix", socket)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	client := sshagent.NewClient(conn)

	k, err := key.NewSSHTPMKey(tpm, tpm2.TPMAlgECC, 256, []byte(""))
	if err != nil {
		t.Fatal(err)
	}

	addedkey := sshagent.AddedKey{
		PrivateKey:  k,
		Certificate: nil,
		Comment:     k.Description,
	}

	_, err = client.Extension(agent.SSH_TPM_AGENT_ADD, agent.MarshalTPMKeyMsg(&addedkey))
	if err != nil {
		t.Fatal(err)
	}
}

func TestSigning(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatal(err)
	}
	defer tpm.Close()

	ca := keytest.MkECDSA(t, elliptic.P256())
	for _, c := range []struct {
		text       string
		alg        tpm2.TPMAlgID
		bits       int
		f          keytest.KeyFunc
		fasterKeys bool
		wanterr    error
	}{
		{
			text: "sign key",
			alg:  tpm2.TPMAlgECC,
			bits: 256,
			f:    keytest.MkKey,
		},
		{
			text: "sign key cert",
			alg:  tpm2.TPMAlgECC,
			bits: 256,
			f:    keytest.MkCertificate(t, &ca),
		},
		{
			text:       "sign key, dangerously faster keys",
			alg:        tpm2.TPMAlgECC,
			bits:       256,
			f:          keytest.MkKey,
			fasterKeys: true,
		},
	} {

		t.Run(c.text, func(t *testing.T) {
			k, err := c.f(t, tpm, c.alg, c.bits, []byte(""), "")
			if err != nil {
				t.Fatalf("failed key import: %v", err)
			}

			ag := keytest.NewTestAgent(t, tpm)
			defer ag.Stop()
			if c.fasterKeys {
				ag.DangerouslyFasterKeys(shared(tpm))
			}

			if err := ag.AddKey(k); err != nil {
				t.Fatalf("failed saving key: %v", err)
			}

			// Shim the certificate if there is one
			var sshkey ssh.PublicKey
			if k.Certificate != nil {
				sshkey = k.Certificate
			} else {
				sshkey = *k.PublicKey
			}

			// Twice, so that a kept key is used again
			for range 2 {
				_, err = ag.Sign(sshkey, []byte("test"))
				if !errors.Is(err, c.wanterr) {
					t.Fatalf("failed signing: %v", err)
				}
			}
		})
	}
}

// Counts the Load commands sent to the TPM
type loadCounter struct {
	transport.TPMCloser
	loads int
}

func (l *loadCounter) Send(cmd []byte) ([]byte, error) {
	if tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10])) == tpm2.TPMCCLoad {
		l.loads++
	}
	return l.TPMCloser.Send(cmd)
}

// shared opens connections that all are tpm, as with a TPM without a resource
// manager
func shared(tpm transport.TPMCloser) func() (transport.TPMCloser, error) {
	return func() (transport.TPMCloser, error) { return utils.Shared(tpm), nil }
}

// The simulator has no resource manager and holds 3 objects, so 2 keys fit
// next to the parent of a key being loaded. A load that does not fit fails,
// and is counted.
func TestDangerouslyFasterKeys(t *testing.T) {
	for _, c := range []struct {
		text      string
		keys      int
		signs     []int
		wantloads int
	}{
		{
			text:      "load once",
			keys:      1,
			signs:     []int{0, 0, 0},
			wantloads: 1,
		},
		{
			text:      "keep several keys",
			keys:      2,
			signs:     []int{0, 1, 1, 0},
			wantloads: 2,
		},
		{
			// 1 is unloaded for 2, and 2 for 1
			text:      "unload the least recently used key",
			keys:      3,
			signs:     []int{0, 1, 0, 2, 0, 1},
			wantloads: 6,
		},
	} {
		t.Run(c.text, func(t *testing.T) {
			sim, err := simulator.OpenSimulator()
			if err != nil {
				t.Fatal(err)
			}
			defer sim.Close()

			tpm := &loadCounter{TPMCloser: sim}
			ag := keytest.NewTestAgent(t, tpm)
			defer ag.Stop()
			ag.DangerouslyFasterKeys(shared(tpm))

			var keys []*key.SSHTPMKey
			for range c.keys {
				k, err := keytest.MkKey(t, sim, tpm2.TPMAlgECC, 256, []byte(""), "")
				if err != nil {
					t.Fatalf("failed creating key: %v", err)
				}
				if err := ag.AddKey(k); err != nil {
					t.Fatalf("failed saving key: %v", err)
				}
				keys = append(keys, k)
			}

			for _, i := range c.signs {
				sig, err := ag.Sign(*keys[i].PublicKey, []byte("test"))
				if err != nil {
					t.Fatalf("failed signing: %v", err)
				}
				if err := (*keys[i].PublicKey).Verify([]byte("test"), sig); err != nil {
					t.Fatalf("signature is not from key %d: %v", i, err)
				}
			}

			if tpm.loads != c.wantloads {
				t.Fatalf("sent %d Load commands, want %d", tpm.loads, c.wantloads)
			}
		})
	}
}

func TestRemoveCertFromProxy(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatal(err)
	}
	defer tpm.Close()

	caEcdsa, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed creating CA key")
	}

	for _, c := range []struct {
		text    string
		alg     tpm2.TPMAlgID
		bits    int
		f       keytest.KeyFunc
		wanterr error
		numkeys int
	}{
		{
			text:    "sign key",
			alg:     tpm2.TPMAlgECC,
			bits:    256,
			f:       keytest.MkKey,
			numkeys: 0,
		},
		{
			text:    "sign key cert",
			alg:     tpm2.TPMAlgECC,
			bits:    256,
			f:       keytest.MkCertificate(t, caEcdsa),
			numkeys: 1,
		},
	} {

		t.Run(c.text, func(t *testing.T) {
			k, err := c.f(t, tpm, c.alg, c.bits, []byte(""), "")
			if err != nil {
				t.Fatalf("failed key import: %v", err)
			}

			proxyagent := keytest.NewTestAgent(t, tpm)
			defer proxyagent.Stop()

			testagent := keytest.NewTestAgent(t, tpm)
			defer testagent.Stop()

			if err := testagent.AddKey(k); err != nil {
				t.Fatalf("failed saving key: %v", err)
			}

			if k.Certificate != nil {
				// If we have a certificate, include
				// the key without the certificate
				c := *k
				c.Certificate = nil
				if err := testagent.AddKey(&c); err != nil {
					t.Fatalf("failed saving key: %v", err)
				}
			}

			// Add testagent to proxyagent
			// We'll try to remove the key from testagent.
			proxyagent.AddProxyAgent(testagent)

			// Shim the certificate if there is one
			var sshkey ssh.PublicKey
			if k.Certificate != nil {
				sshkey = k.Certificate
			} else {
				sshkey = *k.PublicKey
			}

			if err := proxyagent.Remove(sshkey); err != nil {
				t.Fatalf("failed to remove key: %v", err)
			}

			// Check the key doesn't exist in the proxy nor the agent
			proxysl, err := proxyagent.List()
			if err != nil {
				t.Fatalf("%v", err)
			}
			if len(proxysl) != c.numkeys {
				t.Fatalf("still keys in the agent. Should be 0")
			}

			sl, err := testagent.List()
			if err != nil {
				t.Fatalf("%v", err)
			}
			if len(sl) != c.numkeys {
				t.Fatalf("still keys in the agent. Should be 0")
			}
		})
	}
}
