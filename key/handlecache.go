package key

import (
	"crypto"
	"log/slog"
	"slices"
	"sync"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// HandleCache keeps recently used keys loaded in the TPM, so a signature is
// a single TPM2_Sign instead of loading and flushing the key every time.
//
// It keeps as many keys as fit. The TPM does not report how many that is, so
// when a load fails, the least recently used key is unloaded and the load is
// tried again. From then on the cache keeps no more keys than that.
type HandleCache struct {
	mu      sync.Mutex
	entries []handleEntry // least recently used first
	limit   int
}

type handleEntry struct {
	key    *keyfile.TPMKey
	handle tpm2.AuthHandle
}

// Sign signs digest with k, loading k if it is not cached. If signing fails, k
// is unloaded and the next Sign loads it again.
func (c *HandleCache) Sign(tpm transport.TPMCloser, k *keyfile.TPMKey, ownerauth func() ([]byte, error), auth func(*keyfile.TPMKey) ([]byte, error), digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	userauth := []byte("")
	if k.HasAuth() {
		var err error
		if userauth, err = auth(k); err != nil {
			return nil, err
		}
	}
	h, err := c.handle(tpm, k, ownerauth)
	if err != nil {
		return nil, err
	}
	h.Auth = tpm2.PasswordAuth(userauth)
	signer := keyfile.NewTPMHandleSignerFromKey(tpm, k, h)
	sig, err := signer.Sign(nil, digest, opts)
	if err != nil {
		c.unload(tpm, len(c.entries)-1)
	}
	return sig, err
}

// handle returns the handle of k and makes k the most recently used key
func (c *HandleCache) handle(tpm transport.TPMCloser, k *keyfile.TPMKey, ownerauth func() ([]byte, error)) (tpm2.AuthHandle, error) {
	if i := slices.IndexFunc(c.entries, func(e handleEntry) bool { return e.key == k }); i >= 0 {
		e := c.entries[i]
		c.entries = append(slices.Delete(c.entries, i, i+1), e)
		return e.handle, nil
	} else {
		return c.load(tpm, k, ownerauth)
	}
}

// load loads k as the most recently used key
func (c *HandleCache) load(tpm transport.TPMCloser, k *keyfile.TPMKey, ownerauth func() ([]byte, error)) (tpm2.AuthHandle, error) {
	oa, err := ownerauth()
	if err != nil {
		return tpm2.AuthHandle{}, err
	}
	for c.limit > 0 && len(c.entries) >= c.limit {
		c.unload(tpm, 0)
	}
	for evicted := false; ; evicted = true {
		h, parent, err := keyfile.LoadKey(keyfile.NewTPMSession(tpm), k, oa)
		if parent != nil && keyfile.IsMSO(parent.Handle, keyfile.TPM_HT_TRANSIENT) {
			keyfile.FlushHandle(tpm, parent)
		}
		if err == nil {
			c.entries = append(c.entries, handleEntry{key: k, handle: *h})
			if evicted {
				c.limit = len(c.entries)
			}
			return *h, nil
		} else if len(c.entries) == 0 {
			return tpm2.AuthHandle{}, err
		} else {
			slog.Debug("key does not fit in the TPM, unloading least recently used key", slog.Any("err", err))
			c.unload(tpm, 0)
		}
	}
}

func (c *HandleCache) unload(tpm transport.TPMCloser, i int) {
	keyfile.FlushHandle(tpm, c.entries[i].handle)
	c.entries = slices.Delete(c.entries, i, i+1)
}
