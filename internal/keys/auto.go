package keys

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/VanePulse/GSeal/internal/msg"
)

// Auto chooses the backend for new keys: the first one that works here, best
// protection first. Existing credentials are opened by the backend that wrote
// them (Detect), so nothing about the choice has to be remembered.
type Auto struct{}

func candidates() []Backend { return []Backend{SystemdCreds{}, TPM2{}, Machine{}} }

var choose = sync.OnceValues(func() (Backend, error) {
	var why []string
	for _, b := range candidates() {
		err := probe(b)
		if err == nil {
			return b, nil
		}
		why = append(why, msg.Text(msg.BackendReason, b.Name(), err.Error()))
	}
	return nil, msg.Errorf(msg.NoBackend, strings.Join(why, "\n"))
})

// probe wraps and unwraps a random value: only a backend that really works
// is chosen (a version number or a device file alone proves little).
func probe(b Backend) error {
	dir, err := os.MkdirTemp("", "gseal-probe-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	want := make([]byte, 32)
	if _, err := rand.Read(want); err != nil {
		return err
	}
	f := filepath.Join(dir, "probe.cred")
	if err := b.Wrap("gseal-probe", want, f); err != nil {
		return err
	}
	got, err := b.Unwrap("gseal-probe", f)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return msg.Errorf(msg.CredBad)
	}
	return nil
}

// Resolve returns the backend Auto stands for; any other backend is itself.
func Resolve(b Backend) (Backend, error) {
	if _, ok := b.(Auto); ok {
		return choose()
	}
	return b, nil
}

// Name implements Backend.
func (Auto) Name() string { return "auto" }

// Wrap implements Backend.
func (Auto) Wrap(name string, secret []byte, outFile string) error {
	b, err := choose()
	if err != nil {
		return err
	}
	return b.Wrap(name, secret, outFile)
}

// Unwrap implements Backend.
func (Auto) Unwrap(name, file string) ([]byte, error) {
	return Detect(file, SystemdCreds{}).Unwrap(name, file)
}

// TPMDenied reports whether there is a TPM this user may not open.
func TPMDenied() bool {
	t, err := openTPM()
	if err == nil {
		t.Close()
	}
	return errors.Is(err, os.ErrPermission)
}

func hasMagic(file string, magic []byte) bool {
	f, err := os.Open(file)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, len(magic))
	n, _ := f.Read(b)
	return bytes.Equal(b[:n], magic)
}

// seal is AES-256-GCM with a random nonce in front.
func seal(key, plain, aad []byte) ([]byte, error) {
	g, err := gcmOf(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return g.Seal(nonce, nonce, plain, aad), nil
}

func unseal(key, body, aad []byte) ([]byte, error) {
	if len(body) < 28 {
		return nil, msg.Errorf(msg.CredBad)
	}
	return pwOpen(key, aad, body)
}

func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
