package key_test

import (
	"crypto"
	"crypto/ecdsa"
	"encoding/binary"
	"testing"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/foxboron/ssh-tpm-agent/internal/keytest"
	"github.com/foxboron/ssh-tpm-agent/key"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/simulator"
)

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

func TestHandleCache(t *testing.T) {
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
			// The simulator holds 3 objects: key 2 does not fit next to two
			// keys and its parent. One failed load unloads key 1, which was
			// used least recently, and then the cache unloads before it loads.
			text:      "unload least recently used",
			keys:      3,
			signs:     []int{0, 1, 0, 2, 0, 1},
			wantloads: 5,
		},
	} {
		t.Run(c.text, func(t *testing.T) {
			sim, err := simulator.OpenSimulator()
			if err != nil {
				t.Fatal(err)
			}
			defer sim.Close()

			var keys []*key.SSHTPMKey
			for range c.keys {
				k, err := keytest.MkKey(t, sim, tpm2.TPMAlgECC, 256, []byte(""), "")
				if err != nil {
					t.Fatalf("failed creating key: %v", err)
				}
				keys = append(keys, k)
			}

			tpm := &loadCounter{TPMCloser: sim}
			var cache key.HandleCache
			for _, i := range c.signs {
				digest := make([]byte, 32)
				sig, err := cache.Sign(tpm, keys[i].TPMKey,
					func() ([]byte, error) { return []byte(""), nil },
					func(_ *keyfile.TPMKey) ([]byte, error) { return []byte(""), nil },
					digest, crypto.SHA256)
				if err != nil {
					t.Fatalf("failed signing: %v", err)
				}
				pub, err := keys[i].TPMKey.PublicKey()
				if err != nil {
					t.Fatalf("%v", err)
				}
				if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digest, sig) {
					t.Fatalf("signature is not from key %d", i)
				}
			}

			if tpm.loads != c.wantloads {
				t.Fatalf("sent %d Load commands, want %d", tpm.loads, c.wantloads)
			}
		})
	}
}
