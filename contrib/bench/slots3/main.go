// On one /dev/tpmrm0 connection, loads P-256 keys under the persistent parent
// 0x81000001 and keeps them loaded, until a load fails. Shows how many keys fit
// when no transient parent is needed. Only transient objects; all flushed.
package main

import (
	"fmt"
	"log"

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
	var loaded []tpm2.TPMHandle
	defer func() {
		for _, h := range loaded {
			if _, err := (tpm2.FlushContext{FlushHandle: h}).Execute(t); err != nil {
				log.Printf("flush %#x: %v", h, err)
			}
		}
		fmt.Printf("flushed %d\n", len(loaded))
	}()
	for i := 1; i <= 5; i++ {
		l, err := tpm2.Load{ParentHandle: p, InPrivate: c.OutPrivate, InPublic: c.OutPublic}.Execute(t)
		if err != nil {
			fmt.Printf("key %d under the persistent parent: %v\n", i, err)
			return
		}
		loaded = append(loaded, l.ObjectHandle)
		fmt.Printf("key %d loaded and kept\n", i)
	}
}
