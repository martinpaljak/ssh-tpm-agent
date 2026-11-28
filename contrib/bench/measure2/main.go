// Times loading a key under the persistent parent 0x81000001, with a
// transient P-256 key created under it for the test. Writes nothing to the
// TPM's non-volatile memory. Everything transient is flushed.
package main

import (
	"fmt"
	"log"
	"slices"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

func main() {
	t, err := linuxtpm.Open("/dev/tpmrm0")
	if err != nil {
		log.Fatal(err)
	}
	defer t.Close()
	const parent = tpm2.TPMHandle(0x81000001)
	rp, err := tpm2.ReadPublic{ObjectHandle: parent}.Execute(t)
	if err != nil {
		log.Fatal(err)
	}
	p := tpm2.AuthHandle{Handle: parent, Name: rp.Name, Auth: tpm2.PasswordAuth(nil)}
	tmpl := tpm2.TPMTPublic{
		Type: tpm2.TPMAlgECC, NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{SignEncrypt: true, FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			CurveID: tpm2.TPMECCNistP256,
			Scheme: tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256})},
		}),
	}
	c, err := tpm2.Create{ParentHandle: p, InPublic: tpm2.New2B(tmpl)}.Execute(t)
	if err != nil {
		log.Fatal(err)
	}
	var ms []float64
	for range 10 {
		start := time.Now()
		rp, err := tpm2.ReadPublic{ObjectHandle: parent}.Execute(t)
		if err != nil {
			log.Fatal(err)
		}
		l, err := tpm2.Load{ParentHandle: tpm2.AuthHandle{Handle: parent, Name: rp.Name, Auth: tpm2.PasswordAuth(nil)},
			InPrivate: c.OutPrivate, InPublic: c.OutPublic}.Execute(t)
		if err != nil {
			log.Fatal(err)
		}
		if _, err := (tpm2.FlushContext{FlushHandle: l.ObjectHandle}).Execute(t); err != nil {
			log.Fatal(err)
		}
		ms = append(ms, float64(time.Since(start).Microseconds())/1000)
	}
	slices.Sort(ms)
	fmt.Printf("%-58s median %6.1f ms  (%.1f-%.1f)\n", "miss, persistent parent: ReadPublic, Load, flush", ms[5], ms[0], ms[9])
}
