package test

// Automatic key backend and the machine backend. Fake stores and fake
// hardware (GSEAL_TEST_FACTS, gsealtest build); ids M6.<x>.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VanePulse/GSeal/internal/msg"
)

// machineStore: a store whose key backend was chosen automatically on a
// machine without systemd-creds. set replaces the hardware facts.
func machineStore(t *testing.T, name string) (e *e2e, set func(kv ...string)) {
	if f, err := os.OpenFile("/dev/tpmrm0", os.O_RDWR, 0); err == nil {
		f.Close()
		t.Skip("a usable TPM is chosen before the machine backend here")
	}
	pbin := filepath.Join(scratch, name+"-path")
	os.MkdirAll(pbin, 0o700)
	bash, _ := exec.LookPath("bash")
	os.Symlink(bash, filepath.Join(pbin, "bash"))
	root := filepath.Join(scratch, name)
	os.MkdirAll(filepath.Join(root, "env"), 0o700)
	hw := filepath.Join(scratch, name+"-facts.json")
	set = func(kv ...string) {
		f := map[string]string{"mac": "02:00:00:00:00:01", "disk": "SERIAL-0001", "cpu": "cpu a", "model": "model a", "machine-id": "id-a"}
		for i := 0; i < len(kv); i += 2 {
			f[kv[i]] = kv[i+1]
		}
		b, _ := json.Marshal(f)
		write(t, hw, string(b))
	}
	set()
	return &e2e{t: t, c: checker{t}, root: root, envDir: filepath.Join(root, "env"), backend: "machine",
		env: with(baseEnv(t), "GSEAL_STORE="+root, "PATH="+pbin, "GSEAL_TEST_FACTS="+hw)}, set
}

const m6Check = `[ "$POL_N_PSWD" = pol-secret-111 ] && echo same`

func Test_M6_Machine(t *testing.T) {
	e, set := machineStore(t, "m6-machine")
	c := e.c
	r := e.run("--init")
	app := filepath.Join(envOf(e.env, "HOME"), ".config", "gseal", "app.key")
	st, err := os.Stat(app)
	c.ok("M6.1", r.status == 0 && strings.HasPrefix(read(e.file(".datakey.cred")), "GSMK1\n") && err == nil && st.Mode().Perm() == 0o600 && has(r.stderr, msg.MachineNote),
		"--init without options and without systemd-creds: machine backend, app.key mode 600, no prompt", r)
	for _, v := range []string{"SERIAL-0001", "02:00:00"} {
		c.ok("M6.1", !strings.Contains(read(e.file(".datakey.cred")), v), "no hardware identifier in clear")
	}
	e.write(e.imp("pol.ini"), m3Fixture)
	r = e.run("--import", "pol")
	c.ok("M6.2", r.status == 0 && e.sh("pol.n", m6Check) == "same\n", "import and injection without a prompt", r)

	dk := func() string { return read(e.file(".datakey.cred")) }
	before := dk()
	e.sh("pol.n", m6Check)
	c.ok("M6.3", dk() == before, "unchanged hardware: key file not rewritten")

	set("cpu", "cpu b", "disk", "SERIAL-0002")
	r = e.run("doctor")
	c.ok("M6.4", r.status == 0 && has(r.stdout, msg.DocMachineDue) && dk() == before && !strings.Contains(r.stdout, "SERIAL"), "two changes: doctor warns, shows no identifier, changes nothing", r)
	journal := e.file(".swap-journal.json")
	write(t, journal, "{}")
	ok := e.sh("pol.n", m6Check) == "same\n"
	c.ok("M6.5", ok && dk() == before, "interrupted operation pending: usable, key file not touched")
	os.Remove(journal)
	ok = e.sh("pol.n", m6Check) == "same\n"
	r = e.run("doctor")
	c.ok("M6.6", ok && dk() != before && has(r.stdout, msg.DocMachine) && !has(r.stdout, msg.DocMachineDue), "two changes: opens and updates the binding", r)
	set("cpu", "cpu b", "disk", "SERIAL-0002", "model", "model b", "machine-id", "id-b")
	c.ok("M6.7", e.sh("pol.n", m6Check) == "same\n", "two more changes later: opens (four in total)")

	before = dk()
	set("cpu", "cpu b", "disk", "SERIAL-0003", "model", "model b", "machine-id", "id-b", "mac", "02:00:00:00:00:09")
	r = e.run("pol.n", "--", m6Check)
	c.ok("M6.8", r.status != 0 && has(r.stderr, msg.MachineOther) && dk() == before, "clone (same cpu, model, machine-id; other card and disk): refused", r)
}

func Test_M6_BackupAndRestore(t *testing.T) {
	if _, err := exec.LookPath("script"); err != nil {
		t.Skip("script(1) not available")
	}
	e, set := machineStore(t, "m6-restore")
	c := e.c
	e.run("--init")
	e.write(e.imp("pol.ini"), m3Fixture)
	e.run("--import", "pol")
	bk := filepath.Join(e.root, "bk")
	r := e.tty(e2ePass+"\n"+e2ePass+"\n", "--backup", bk)
	c.ok("M6.9", r.status == 0 && strings.HasPrefix(read(e.file(".backupkey.cred")), "GSMK1\n"), "backup key bound to the machine too", r)
	old := read(e.file(".backupkey.cred"))
	set("cpu", "cpu b", "model", "model b")
	r = e.run("--backup")
	c.ok("M6.10", r.status == 0 && read(e.file(".backupkey.cred")) != old, "a management command updates both bindings after it releases the lock", r)
	set("cpu", "x", "model", "x", "machine-id", "x", "mac", "x", "disk", "x")
	r = e.run("pol.n", "--", m6Check)
	c.ok("M6.11", r.status != 0, "all hardware changed: refused", r)
	r = e.tty(e2ePass+"\n", "--restore", newest(bk, "secrets-base-"))
	c.ok("M6.12", r.status == 0 && e.sh("pol.n", m6Check) == "same\n", "restore on the new hardware, without options", r)
}

func envOf(env []string, k string) string {
	for _, x := range env {
		if v, ok := strings.CutPrefix(x, k+"="); ok {
			return v
		}
	}
	return ""
}
