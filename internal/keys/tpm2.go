package keys

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"os"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"

	"github.com/VanePulse/GSeal/internal/msg"
)

// TPM2 seals secrets with this machine's TPM 2.0: the sealing key never
// leaves the chip, so a copy of the files (or of the whole disk) is useless
// elsewhere. Not bound to PCRs: firmware and kernel updates do not lock the
// store.
//
// File format: "GSTP1\n" | JSON. The TPM seals a random key (sealed objects
// are limited to 128 bytes); that key encrypts the secret, with the magic and
// the credential name as associated data.
type TPM2 struct{}

var tpmMagic = []byte("GSTP1\n")

type tpmCred struct {
	Pub  []byte `json:"pub"`
	Priv []byte `json:"priv"`
	Body []byte `json:"body"`
}

// openTPM opens the kernel's TPM resource manager (replaceable in tests).
var openTPM = func() (transport.TPMCloser, error) { return linuxtpm.Open("/dev/tpmrm0") }

// Name implements Backend.
func (TPM2) Name() string { return "tpm2" }

func tpmAAD(name string) []byte { return append(append([]byte{}, tpmMagic...), name...) }

// withSRK runs f with the storage root key, which the TPM derives again from
// its own seed each time.
func withSRK(f func(t transport.TPM, srk tpm2.AuthHandle) error) error {
	t, err := openTPM()
	if err != nil {
		return err
	}
	defer t.Close()
	p, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}.Execute(t)
	if err != nil {
		return err
	}
	defer tpm2.FlushContext{FlushHandle: p.ObjectHandle}.Execute(t)
	pub, err := p.OutPublic.Contents()
	if err != nil {
		return err
	}
	// Salted session with parameter encryption: the key does not cross the
	// bus to the chip in clear.
	s := tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Salted(p.ObjectHandle, *pub), tpm2.AESEncryption(128, tpm2.EncryptIn))
	return f(t, tpm2.AuthHandle{Handle: p.ObjectHandle, Name: p.Name, Auth: s})
}

// Wrap implements Backend.
func (TPM2) Wrap(name string, secret []byte, outFile string) error {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	var c tpmCred
	err := withSRK(func(t transport.TPM, srk tpm2.AuthHandle) error {
		r, err := tpm2.Create{
			ParentHandle: srk,
			InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
				Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: key}),
			}},
			InPublic: tpm2.New2B(tpm2.TPMTPublic{
				Type:             tpm2.TPMAlgKeyedHash,
				NameAlg:          tpm2.TPMAlgSHA256,
				ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, UserWithAuth: true, NoDA: true},
			}),
		}.Execute(t)
		if err != nil {
			return err
		}
		c.Pub, c.Priv = r.OutPublic.Bytes(), r.OutPrivate.Buffer
		return nil
	})
	if err != nil {
		return msg.Errorf(msg.TPMFailed, err.Error())
	}
	if c.Body, err = seal(key, secret, tpmAAD(name)); err != nil {
		return err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeNew(outFile, append(append([]byte{}, tpmMagic...), b...))
}

// Unwrap implements Backend.
func (TPM2) Unwrap(name, file string) ([]byte, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var c tpmCred
	if !bytes.HasPrefix(b, tpmMagic) || json.Unmarshal(b[len(tpmMagic):], &c) != nil {
		return nil, msg.Errorf(msg.CredBad)
	}
	var key []byte
	err = withSRK(func(t transport.TPM, srk tpm2.AuthHandle) error {
		o, err := tpm2.Load{
			ParentHandle: srk,
			InPrivate:    tpm2.TPM2BPrivate{Buffer: c.Priv},
			InPublic:     tpm2.BytesAs2B[tpm2.TPMTPublic](c.Pub),
		}.Execute(t)
		if err != nil {
			return err
		}
		defer tpm2.FlushContext{FlushHandle: o.ObjectHandle}.Execute(t)
		srkPub, err := tpm2.ReadPublic{ObjectHandle: srk.Handle}.Execute(t)
		if err != nil {
			return err
		}
		pub, err := srkPub.OutPublic.Contents()
		if err != nil {
			return err
		}
		r, err := tpm2.Unseal{ItemHandle: tpm2.AuthHandle{Handle: o.ObjectHandle, Name: o.Name,
			Auth: tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Salted(srk.Handle, *pub), tpm2.AESEncryption(128, tpm2.EncryptOut))}}.Execute(t)
		if err != nil {
			return err
		}
		key = r.OutData.Buffer
		return nil
	})
	if err != nil {
		return nil, msg.Errorf(msg.TPMFailed, err.Error())
	}
	if len(key) != 32 {
		return nil, msg.Errorf(msg.CredBad)
	}
	pt, err := unseal(key, c.Body, tpmAAD(name))
	if err != nil {
		return nil, msg.Errorf(msg.CredBad)
	}
	return pt, nil
}
