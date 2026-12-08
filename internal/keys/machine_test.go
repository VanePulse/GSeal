package keys

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/VanePulse/GSeal/internal/msg"
)

func facts() Facts {
	return Facts{FactMAC: "02:00:00:00:00:01", FactDisk: "SERIAL-0001", FactCPU: "cpu a", FactModel: "model a", FactMachineID: "id-a"}
}

func changed(names ...string) Facts {
	f := facts()
	for _, n := range names {
		f[n] += "-other"
	}
	return f
}

func TestMachineGroups(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	file := filepath.Join(t.TempDir(), "c")
	if err := machineWrap("n", []byte("secret"), facts(), file); err != nil {
		t.Fatal(err)
	}
	// Every subset of changed facts: opens if and only if three facts are
	// left and one of them is the network card or the disk.
	for mask := range 1 << len(FactNames) {
		var ch []string
		left, dist := 0, false
		for i, n := range FactNames {
			if mask&(1<<i) != 0 {
				ch = append(ch, n)
			} else {
				left++
				dist = dist || i < distinctive
			}
		}
		b, err := machineOpen("n", file, changed(ch...))
		if want := left >= 3 && dist; (err == nil) != want {
			t.Errorf("changed %v: opens = %v, want %v", ch, err == nil, want)
		} else if want && string(b.Secret) != "secret" {
			t.Errorf("changed %v: wrong secret", ch)
		}
	}
	if _, err := machineOpen("other", file, facts()); err == nil {
		t.Error("opens under another credential name")
	}
	// The same hardware with another app key, or none.
	t.Setenv("HOME", t.TempDir())
	if _, err := machineOpen("n", file, facts()); msg.IDOf(err) != msg.AppKeyRead {
		t.Errorf("no app key: %v", err)
	}
	if _, err := appKey(true); err != nil {
		t.Fatal(err)
	}
	if _, err := machineOpen("n", file, facts()); msg.IDOf(err) != msg.MachineOther {
		t.Errorf("another app key: %v", err)
	}
}

func TestMachineTooFewFacts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	f := facts()
	delete(f, FactMAC)
	delete(f, FactDisk)
	if err := machineWrap("n", nil, f, filepath.Join(t.TempDir(), "c")); msg.IDOf(err) != msg.MachineFew {
		t.Errorf("no distinctive fact: %v", err)
	}
	if p, _ := AppKeyFile(); p != "" {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Error("app key created for nothing")
		}
	}
}

func TestCompareKeepsMissing(t *testing.T) {
	now := maps.Clone(facts())
	delete(now, FactDisk)
	if st, due := compare(facts(), now); due || st[FactDisk] != FactMissing {
		t.Error("a fact that cannot be read must not trigger rebinding")
	}
	if st, due := compare(facts(), changed(FactCPU)); !due || st[FactCPU] != FactChanged {
		t.Error("a changed fact must trigger rebinding")
	}
}

// With access to a TPM (group tss) this uses it; otherwise it is skipped.
func TestTPM2(t *testing.T) {
	d, err := openTPM()
	if err != nil {
		t.Skip("no usable TPM: ", err)
	}
	d.Close()
	file := filepath.Join(t.TempDir(), "c")
	secret := make([]byte, 500) // more than a sealed object holds
	secret[0], secret[499] = 1, 2
	if err := (TPM2{}).Wrap("n", secret, file); err != nil {
		t.Fatal(err)
	}
	got, err := Detect(file, nil).Unwrap("n", file)
	if err != nil || string(got) != string(secret) {
		t.Fatal("round trip: ", err)
	}
	if _, err := (TPM2{}).Unwrap("other", file); err == nil {
		t.Error("opens under another credential name")
	}
}
