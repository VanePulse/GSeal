package keys

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/VanePulse/GSeal/internal/msg"
)

// Machine binds secrets to a random per-user key file (app.key, outside the
// store) and to this machine's hardware, for machines with neither
// systemd-creds --user nor a usable TPM.
//
// There is no "does the hardware match" test that could be patched out: each
// admissible group of three facts derives, together with app.key and the uid,
// a key that opens one slot. A group needs at least one distinctive fact
// (network card, disk): the others are equal on every clone of a virtual
// machine. The facts are identifiers, not secrets: whoever has app.key, the
// store and the facts can derive the key too.
//
// File format: "GSMK1\n" | JSON. Every slot holds the same random key, which
// encrypts the secret and the facts it is bound to.
type Machine struct{}

// Facts, in the order used for slots. The first two are distinctive.
const (
	FactMAC       = "mac"
	FactDisk      = "disk"
	FactCPU       = "cpu"
	FactModel     = "model"
	FactMachineID = "machine-id"
)

// FactNames lists all facts.
var FactNames = []string{FactMAC, FactDisk, FactCPU, FactModel, FactMachineID}

const distinctive = 2 // FactNames[:distinctive]

// Facts maps a fact name to its value; facts that cannot be read are absent.
type Facts map[string]string

var machineMagic = []byte("GSMK1\n")

type machineSlot struct {
	Facts []string `json:"facts"`
	Key   []byte   `json:"key"`
}

type machineCred struct {
	Salt  []byte        `json:"salt"`
	Slots []machineSlot `json:"slots"`
	Body  []byte        `json:"body"`
}

type machineBody struct {
	Secret []byte `json:"secret"`
	Facts  Facts  `json:"facts"`
}

// Name implements Backend.
func (Machine) Name() string { return "machine" }

// IsMachineFile reports whether file was written by the machine backend.
func IsMachineFile(file string) bool { return hasMagic(file, machineMagic) }

// groups returns the admissible groups of three among the facts in f.
func groups(f Facts) [][]string {
	var out [][]string
	n := len(FactNames)
	for i := 0; i < distinctive; i++ { // the first member is distinctive
		for j := i + 1; j < n; j++ {
			for k := j + 1; k < n; k++ {
				g := []string{FactNames[i], FactNames[j], FactNames[k]}
				if f[g[0]] != "" && f[g[1]] != "" && f[g[2]] != "" {
					out = append(out, g)
				}
			}
		}
	}
	return out
}

func slotKey(app, salt []byte, name string, g []string, f Facts) ([]byte, error) {
	var info bytes.Buffer
	add := func(s string) {
		binary.Write(&info, binary.BigEndian, uint32(len(s)))
		info.WriteString(s)
	}
	add("gseal-machine-v1")
	add(name)
	add(strconv.Itoa(os.Getuid()))
	for _, x := range g {
		add(x)
		add(f[x])
	}
	return hkdf.Key(sha256.New, app, salt, info.String(), 32)
}

func machineAAD(name string) []byte { return append(append([]byte{}, machineMagic...), name...) }

// AppKeyFile is the per-user random key: always ~/.config/gseal/app.key, so
// that jobs with a minimal environment find the same file.
func AppKeyFile() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		u, e := user.Current()
		if e != nil {
			return "", err
		}
		home = u.HomeDir
	}
	return filepath.Join(home, ".config", "gseal", "app.key"), nil
}

func appKey(create bool) ([]byte, error) {
	p, err := AppKeyFile()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) && create {
		if err := newAppKey(p); err != nil {
			return nil, err
		}
		b, err = os.ReadFile(p)
	}
	if err != nil {
		return nil, msg.Errorf(msg.AppKeyRead, err.Error())
	}
	if len(b) != 32 {
		return nil, msg.Errorf(msg.AppKeyBad, p)
	}
	return b, nil
}

// newAppKey publishes a complete file or nothing; if another process was
// first, its key is kept.
func newAppKey(p string) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return err
	}
	tmp := p + ".tmp-" + strconv.Itoa(os.Getpid())
	defer os.Remove(tmp)
	if err := writeNew(tmp, k); err != nil {
		return err
	}
	if err := os.Link(tmp, p); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if d, err := os.Open(filepath.Dir(p)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// Wrap implements Backend.
func (Machine) Wrap(name string, secret []byte, outFile string) error {
	return machineWrap(name, secret, readFacts(), outFile)
}

func machineWrap(name string, secret []byte, f Facts, outFile string) error {
	gs := groups(f)
	if len(gs) == 0 {
		return msg.Errorf(msg.MachineFew)
	}
	app, err := appKey(true)
	if err != nil {
		return err
	}
	key := make([]byte, 32)
	c := machineCred{Salt: make([]byte, 16)}
	if _, err := rand.Read(key); err != nil {
		return err
	}
	if _, err := rand.Read(c.Salt); err != nil {
		return err
	}
	for _, g := range gs {
		k, err := slotKey(app, c.Salt, name, g, f)
		if err != nil {
			return err
		}
		s, err := seal(k, key, machineAAD(name))
		if err != nil {
			return err
		}
		c.Slots = append(c.Slots, machineSlot{g, s})
	}
	body, err := json.Marshal(machineBody{secret, f})
	if err != nil {
		return err
	}
	if c.Body, err = seal(key, body, machineAAD(name)); err != nil {
		return err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeNew(outFile, append(append([]byte{}, machineMagic...), b...))
}

// Unwrap implements Backend.
func (Machine) Unwrap(name, file string) ([]byte, error) {
	b, err := machineOpen(name, file, readFacts())
	if err != nil {
		return nil, err
	}
	return b.Secret, nil
}

func machineOpen(name, file string, now Facts) (*machineBody, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var c machineCred
	if !bytes.HasPrefix(raw, machineMagic) || json.Unmarshal(raw[len(machineMagic):], &c) != nil {
		return nil, msg.Errorf(msg.CredBad)
	}
	app, err := appKey(false)
	if err != nil {
		return nil, err
	}
	for _, g := range groups(now) {
		for _, s := range c.Slots {
			if strings.Join(s.Facts, "+") != strings.Join(g, "+") {
				continue
			}
			k, err := slotKey(app, c.Salt, name, g, now)
			if err != nil {
				return nil, err
			}
			key, err := unseal(k, s.Key, machineAAD(name))
			if err != nil {
				continue
			}
			pt, err := unseal(key, c.Body, machineAAD(name))
			var body machineBody
			if err != nil || json.Unmarshal(pt, &body) != nil {
				return nil, msg.Errorf(msg.CredBad)
			}
			return &body, nil
		}
	}
	return nil, msg.Errorf(msg.MachineOther)
}

// FactState compares a fact with the one a credential is bound to.
type FactState int

const (
	FactSame    FactState = iota
	FactChanged           // differs, or newly readable: rebinding is due
	FactMissing           // not readable now; the bound value (if any) is kept
)

func compare(bound, now Facts) (map[string]FactState, bool) {
	out, due := map[string]FactState{}, false
	for _, n := range FactNames {
		switch {
		case now[n] == "":
			out[n] = FactMissing
		case now[n] != bound[n]:
			out[n], due = FactChanged, true
		default:
			out[n] = FactSame
		}
	}
	return out, due
}

// MachineStatus opens a credential and compares its facts with the machine
// as it is now; due means Rebind would change the file.
func MachineStatus(name, file string) (st map[string]FactState, due bool, err error) {
	now := readFacts()
	b, err := machineOpen(name, file, now)
	if err != nil {
		return nil, false, err
	}
	st, due = compare(b.Facts, now)
	return st, due, nil
}

// Rebind binds a credential to the machine's current facts, if they changed.
// Facts that cannot be read now keep their bound value. The file is replaced
// atomically, after the new one was opened. The caller holds the store lock.
func Rebind(name, file string) error {
	now := readFacts()
	b, err := machineOpen(name, file, now)
	if err != nil {
		return err
	}
	if _, due := compare(b.Facts, now); !due {
		return nil
	}
	merged := Facts{}
	for _, n := range FactNames {
		if merged[n] = now[n]; merged[n] == "" {
			merged[n] = b.Facts[n]
		}
		if merged[n] == "" {
			delete(merged, n)
		}
	}
	r := make([]byte, 6)
	if _, err := rand.Read(r); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(file), "."+filepath.Base(file)+".tmp-"+strconv.FormatUint(uint64(binary.BigEndian.Uint32(r)), 16))
	defer os.Remove(tmp)
	if err := machineWrap(name, b.Secret, merged, tmp); err != nil {
		return err
	}
	got, err := machineOpen(name, tmp, now)
	if err != nil {
		return err
	}
	if !bytes.Equal(got.Secret, b.Secret) {
		return msg.Errorf(msg.CredBad)
	}
	if err := os.Rename(tmp, file); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(file)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
