// Creates ECC primary keys on one /dev/tpmrm0 connection until the TPM or the
// kernel resource manager refuses, keeping all of them loaded. Flushes them at the end.
package main

import (
	"fmt"
	"log"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

func main() {
	tpm, err := linuxtpm.Open("/dev/tpmrm0")
	if err != nil {
		log.Fatal(err)
	}
	defer tpm.Close()
	var handles []tpm2.TPMHandle
	defer func() {
		for _, h := range handles {
			if _, err := (tpm2.FlushContext{FlushHandle: h}).Execute(tpm); err != nil {
				log.Printf("flush %#x: %v", h, err)
			}
		}
		fmt.Printf("flushed %d\n", len(handles))
	}()
	for i := 1; i <= 16; i++ {
		rsp, err := tpm2.CreatePrimary{
			PrimaryHandle: tpm2.TPMRHOwner,
			InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
		}.Execute(tpm)
		if err != nil {
			fmt.Printf("object %d: %v\n", i, err)
			return
		}
		handles = append(handles, rsp.ObjectHandle)
		fmt.Printf("object %d loaded: %#x\n", i, rsp.ObjectHandle)
	}
}
