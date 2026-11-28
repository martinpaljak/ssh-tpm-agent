// Measures TPM2 command sequences through /dev/tpmrm0 for one P-256 key file.
//
// Only transient objects are created. Each one is flushed explicitly, and the
// kernel resource manager drops whatever is left when a connection closes.
// Usage: measure KEYFILE.tpm
package main

import (
	"crypto/sha256"
	"fmt"
	"log"
	"os"
	"slices"
	"time"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

const rounds = 10

var digest = func() []byte { d := sha256.Sum256([]byte("measure")); return d[:] }()

func open() transport.TPMCloser {
	t, err := linuxtpm.Open("/dev/tpmrm0")
	if err != nil {
		log.Fatal(err)
	}
	return t
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func flush(t transport.TPM, h tpm2.TPMHandle) {
	must(tpm2.FlushContext{FlushHandle: h}.Execute(t))
}

// timed runs f rounds times and prints the median and range in milliseconds
func timed(name string, f func()) {
	var ms []float64
	for range rounds {
		start := time.Now()
		f()
		ms = append(ms, float64(time.Since(start).Microseconds())/1000)
	}
	slices.Sort(ms)
	fmt.Printf("%-58s median %6.1f ms  (%.1f-%.1f)\n", name, ms[len(ms)/2], ms[0], ms[len(ms)-1])
}

func srk(t transport.TPMCloser) (*tpm2.AuthHandle, *tpm2.TPMTPublic) {
	h, pub, err := keyfile.CreateSRK(keyfile.NewTPMSession(t), tpm2.TPMRHOwner, nil)
	if err != nil {
		log.Fatal(err)
	}
	return h, pub
}

func load(t transport.TPMCloser, parent tpm2.AuthHandle, k *keyfile.TPMKey, s ...tpm2.Session) tpm2.AuthHandle {
	rsp := must(tpm2.Load{ParentHandle: parent, InPrivate: k.Privkey, InPublic: k.Pubkey}.Execute(t, s...))
	return tpm2.AuthHandle{Handle: rsp.ObjectHandle, Name: rsp.Name, Auth: tpm2.PasswordAuth(nil)}
}

func sign(t transport.TPMCloser, h tpm2.AuthHandle, k *keyfile.TPMKey) {
	must(keyfile.TPMSign(t, h, digest, tpm2.TPMAlgSHA256, k.KeySize(), k.KeyAlgo()))
}

func main() {
	k := must(keyfile.Decode(must(os.ReadFile(os.Args[1]))))

	// Load paths, each on a fresh connection with nothing else on it
	timed("miss, library way: CreatePrimary, salted Load, flush", func() {
		t := open()
		defer t.Close()
		p, pub := srk(t)
		sess := tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Salted(p.Handle, *pub), tpm2.AESEncryption(128, tpm2.EncryptInOut))
		h := load(t, *p, k, sess)
		flush(t, p.Handle)
		flush(t, h.Handle)
	})
	timed("miss, no session: CreatePrimary, Load, flush", func() {
		t := open()
		defer t.Close()
		p, _ := srk(t)
		h := load(t, *p, k)
		flush(t, p.Handle)
		flush(t, h.Handle)
	})
	var parentCtx tpm2.TPMSContext
	var parentName tpm2.TPM2BName
	func() {
		t := open()
		defer t.Close()
		p, _ := srk(t)
		parentCtx = must(tpm2.ContextSave{SaveHandle: p.Handle}.Execute(t)).Context
		parentName = p.Name
		flush(t, p.Handle)
	}()
	timed("miss, saved parent: ContextLoad parent, Load, flush", func() {
		t := open()
		defer t.Close()
		ph := must(tpm2.ContextLoad{Context: parentCtx}.Execute(t)).LoadedHandle
		h := load(t, tpm2.AuthHandle{Handle: ph, Name: parentName, Auth: tpm2.PasswordAuth(nil)}, k)
		flush(t, ph)
		flush(t, h.Handle)
	})

	// Sign with a kept key, while 0, 1 or 2 other objects are kept on the same
	// connection. The others come from a saved context, which needs no parent.
	t := open()
	p, _ := srk(t)
	key := load(t, *p, k)
	flush(t, p.Handle)
	keyCtx := must(tpm2.ContextSave{SaveHandle: key.Handle}.Execute(t)).Context
	timed("miss, saved key: ContextLoad key, flush", func() {
		flush(t, must(tpm2.ContextLoad{Context: keyCtx}.Execute(t)).LoadedHandle)
	})
	var extra []tpm2.TPMHandle
	for n := range 3 {
		timed(fmt.Sprintf("hit, %d other objects on the connection: Sign", n), func() { sign(t, key, k) })
		if n < 2 {
			extra = append(extra, must(tpm2.ContextLoad{Context: keyCtx}.Execute(t)).LoadedHandle)
		}
	}
	for _, h := range append(extra, key.Handle) {
		flush(t, h)
	}
	t.Close()

	// A kept key with a long-lived salted session, started while the parent is
	// loaded, as a safe mode would keep it
	func() {
		t := open()
		defer t.Close()
		p, pub := srk(t)
		key := load(t, *p, k)
		sess, closeSess, err := tpm2.HMACSession(t, tpm2.TPMAlgSHA256, 16,
			tpm2.Salted(p.Handle, *pub), tpm2.AESEncryption(128, tpm2.EncryptIn))
		if err != nil {
			log.Fatal(err)
		}
		flush(t, p.Handle)
		timed("hit, kept salted session: Sign", func() {
			must(keyfile.TPMSign(t, key, digest, tpm2.TPMAlgSHA256, k.KeySize(), k.KeyAlgo(), sess))
		})
		timed("refresh, kept salted session: Hash with it", func() {
			must(tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: []byte("x")}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHNull}.Execute(t, sess))
		})
		if err := closeSess(); err != nil {
			log.Fatal(err)
		}
		flush(t, key.Handle)
	}()

	// More kept keys than the TPM has slots: one connection per key
	const conns = 8
	var ts []transport.TPMCloser
	var hs []tpm2.AuthHandle
	for range conns {
		c := open()
		ph := must(tpm2.ContextLoad{Context: parentCtx}.Execute(c)).LoadedHandle
		hs = append(hs, load(c, tpm2.AuthHandle{Handle: ph, Name: parentName, Auth: tpm2.PasswordAuth(nil)}, k))
		flush(c, ph)
		ts = append(ts, c)
	}
	i := 0
	timed(fmt.Sprintf("hit, %d keys kept on %d connections, round robin: Sign", conns, conns), func() {
		sign(ts[i%conns], hs[i%conns], k)
		i++
	})
	for j, c := range ts {
		flush(c, hs[j].Handle)
		c.Close()
	}
}
