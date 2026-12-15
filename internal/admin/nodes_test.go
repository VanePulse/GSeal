package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/VanePulse/GSeal/internal/config"
	"github.com/VanePulse/GSeal/internal/ini"
	"github.com/VanePulse/GSeal/internal/msg"
	"github.com/VanePulse/GSeal/internal/store"
)

func TestDescText(t *testing.T) {
	ok := []struct{ in, want string }{
		{"one", "one"},
		{"\n\n  first  \n\nsecond\n  HOST  meaning\n\n", "first||second|  HOST  meaning"},
		{"", ""},
		{"see https://x.invalid/?a=b", "see https://x.invalid/?a=b"},
		{"用法：值 = 不写在这里", "用法：值 = 不写在这里"},
	}
	for _, c := range ok {
		got, _, err := descText(c.in)
		if err != nil || strings.Join(got, "|") != c.want {
			t.Errorf("descText(%q) = %q, %v", c.in, got, err)
		}
	}
	bad := []struct {
		in string
		id msg.ID
	}{
		{"PSWD = x", msg.DescAssign},
		{"ok\nold TOKEN=abc", msg.DescAssign},
		{"x\n@encrypt", msg.DescTagLine},
		{"x\n  @desc again", msg.DescTagLine},
		{"a\rb", msg.DescControl},
		{"a\x00b", msg.DescControl},
		{"a\u2028b", msg.DescControl},
		// Checked on the raw input, before anything is trimmed (review N-1):
		{"Updated\r", msg.DescControl},
		{"\vUpdated", msg.DescControl},
		{"Updated\v", msg.DescControl},
		{"\fUpdated", msg.DescControl},
		{"Updated\r\nsecond", msg.DescControl},
		{"\x1b", msg.DescControl},
		{"\r", msg.DescControl},
		{"\n\n\x00\n", msg.DescControl},
		{"x\n\n\u0085", msg.DescControl},
		// Nothing visible: refused, never read as '' (which removes).
		{"\t", msg.DescBlank},
		{" ", msg.DescBlank},
		{"\n", msg.DescBlank},
		{" \t\n\u3000\n", msg.DescBlank},
		// Only invisible format characters or blank fillers (review R2-B1).
		{"\u200b", msg.DescBlank},
		{"\u200b\n\u2060\n\u200d", msg.DescBlank},
		{" \u200b\u00a0\t", msg.DescBlank},
		{"\u200e\u200f\u2061", msg.DescBlank},
		{"\u3164\u2800\u115f", msg.DescBlank},
		{"\u034f", msg.DescBlank},
		{"\n\u200b\n\n", msg.DescBlank},
	}
	// Format characters inside text that shows something stay allowed.
	for in, want := range map[string]string{
		"zero\u200bwidth":          "zero\u200bwidth",
		"\u200bleading":            "\u200bleading",
		"x":                        "x",
		"1":                        "1",
		"\u2014":                   "\u2014",
		"\u4e2d\u6587\u8bf4\u660e": "\u4e2d\u6587\u8bf4\u660e",
		"\u200b\nreal line":        "\u200b|real line",
		"emoji \U0001F469\u200d\U0001F4BB dev box": "emoji \U0001F469\u200d\U0001F4BB dev box",
	} {
		got, _, err := descText(in)
		if err != nil || strings.Join(got, "|") != want {
			t.Errorf("descText(%q) = %q, %v", in, got, err)
		}
	}
	for _, c := range bad {
		if _, _, err := descText(c.in); msg.IDOf(err) != c.id {
			t.Errorf("descText(%q): want %s, got %v", c.in, c.id, err)
		}
	}
}

// Line numbers count input lines, also after dropped leading blank lines.
func TestDescTextLineNumbers(t *testing.T) {
	_, _, err := descText("\n\nfine\nPSWD = x")
	if msg.IDOf(err) != msg.DescAssign || !strings.Contains(err.Error(), "line 4 ") {
		t.Errorf("got %v", err)
	}
	lines, skip, err := descText("\n\n  a\nb\n\n")
	if err != nil || skip != 2 || strings.Join(lines, "|") != "a|b" {
		t.Errorf("got %q %d %v", lines, skip, err)
	}
	if lines, _, err := descText(""); err != nil || lines != nil {
		t.Errorf("'' must mean remove: %q %v", lines, err)
	}
}

// The block --desc writes reads back as exactly the text given.
func TestDescRoundTrip(t *testing.T) {
	for _, in := range []string{"one", "a\n\n  b\nc  d", "  lead\nx"} {
		want, _, err := descText(in)
		if err != nil {
			t.Fatal(err)
		}
		lines := []string{"[n]"}
		for i, l := range want {
			switch {
			case i == 0:
				lines = append(lines, "; @desc "+l)
			case l == "":
				lines = append(lines, ";")
			default:
				lines = append(lines, "; "+l)
			}
		}
		f := ini.Parse(strings.Join(append(lines, "K = v"), "\n"))
		if strings.Join(f.SecDesc["n"], "\n") != strings.Join(want, "\n") {
			t.Errorf("%q: read back %q", in, f.SecDesc["n"])
		}
	}
}

// auditFixture: a store with no data key at all (anything that tried to
// decrypt would fail) and one file whose values cannot be decrypted.
func auditFixture(t *testing.T, locked bool) (*Admin, func() map[string]any) {
	t.Helper()
	root := t.TempDir()
	st := store.Open(root, nil)
	if err := os.MkdirAll(st.Env, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Env, "redis.ini"), []byte("[DEFAULT]\nPORT = 1\n[dev]\nPSWD = ENC:v1:not-decryptable\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	a := &Admin{St: st, Cfg: &config.Config{AuditEnabled: true}, Stdout: &out, Stderr: &errOut}
	if locked {
		f, err := os.CreateTemp(root, "lock")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		a.lock = f
	}
	last := func() map[string]any {
		b, err := os.ReadFile(filepath.Join(st.Logs, "audit.log"))
		if err != nil {
			t.Fatal(err)
		}
		l := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		var m map[string]any
		if err := json.Unmarshal([]byte(l[len(l)-1]), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	return a, last
}

func namesOf(m map[string]any) string {
	var n []string
	for _, x := range m["names"].([]any) {
		n = append(n, x.(string))
	}
	return strings.Join(n, ",")
}

// The record uses only the section names of the parsed file: no data key,
// values that do not decrypt, and still the existing node and the new name
// are recorded. A failed rename counts the new name; not holding the lock
// records no name. [DEFAULT] is never a node (review R4-B2), and a run the
// command refuses before reading the file (invalid new name, bad --desc
// text, wrong argument count) records no name.
func TestAuditedNames(t *testing.T) {
	ok := func(args []string) (int, error) { return 0, nil }
	for _, c := range []struct {
		locked  bool
		op      string
		args    []string
		run     func([]string) (int, error)
		names   string
		unknown float64
	}{
		{true, "--rename", []string{"redis.dev", "stg"}, nil, "redis.dev,redis.stg", 0},
		{true, "--rename", []string{"redis.dev", "stg"}, func([]string) (int, error) { return ExitFail, msg.Errorf(msg.NodeExists, "redis", "stg") }, "redis.dev", 1},
		{true, "--rename", []string{"redis.nope", "stg"}, ok, "", 2},
		{true, "--remove", []string{"redis.dev"}, ok, "redis.dev", 0},
		{true, "--remove", []string{"other.dev"}, ok, "", 1},
		{true, "--desc", []string{"redis", "x"}, ok, "redis", 0},
		{true, "--desc", []string{"redis.dev", "x"}, ok, "redis.dev", 0},
		{true, "--desc", []string{"redis.dev.x", "x"}, ok, "", 1},
		{false, "--remove", []string{"redis.dev"}, ok, "", 1},
		{true, "--remove", []string{"redis.DEFAULT"}, ok, "", 1},
		{true, "--rename", []string{"redis.DEFAULT", "stg"}, ok, "", 2},
		{true, "--desc", []string{"redis.DEFAULT", "x"}, ok, "", 1},
		{true, "--rename", []string{"redis.dev", "DEFAULT"}, ok, "", 2},
		{true, "--rename", []string{"redis.dev", "bad.name"}, ok, "", 2},
		{true, "--rename", []string{"redis.dev", "dev"}, ok, "", 2},
		{true, "--desc", []string{"redis.dev", "A = b"}, ok, "", 1},
		{true, "--remove", []string{"redis.dev", "extra"}, ok, "", 1},
	} {
		a, last := auditFixture(t, c.locked)
		run := c.run
		if run == nil { // a rename that succeeded: the new header is there
			run = func([]string) (int, error) {
				return 0, os.WriteFile(a.facFile("redis"), []byte("[stg]\nPSWD = ENC:v1:not-decryptable\n"), 0o600)
			}
		}
		a.audited(c.op, c.args, run)
		m := last()
		unk, _ := m["unknownNames"].(float64)
		if namesOf(m) != c.names || unk != c.unknown || m["cmd"] != c.op || m["op"] != c.op || m["cwd"] != "" {
			t.Errorf("%v %v (locked %v): %v", c.op, c.args, c.locked, m)
		}
	}
}

func TestErrCategory(t *testing.T) {
	for _, c := range []struct {
		err  error
		exit int
		want string
	}{
		{nil, 0, ""},
		{nil, ExitCommittedIncomplete, string(msg.ChangedPending)},
		{msg.Errorf(msg.NodeMissing, "a", "/secret/path"), 1, string(msg.NodeMissing)},
		{swapPending{msg.Errorf(msg.RecoverFailed, "/secret/path")}, ExitSwapPending, string(msg.RecoverFailed)},
		{errors.New("open /secret/path: permission denied"), 1, "error"},
		{fmt.Errorf("wrapped: %w", msg.Errorf(msg.LockBusy, "x", 1)), 1, string(msg.LockBusy)},
	} {
		if got := errCategory(c.err, c.exit); got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}

func TestAuditWriteKind(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{&fs.PathError{Op: "open", Path: "/x/secret", Err: syscall.EACCES}, "permission"},
		{&fs.PathError{Op: "open", Path: "/x/secret", Err: syscall.ELOOP}, "symlink"},
		{&fs.PathError{Op: "write", Path: "/x/secret", Err: syscall.ENOSPC}, "no-space"},
		{&fs.PathError{Op: "open", Path: "/x/secret", Err: syscall.EISDIR}, "not-a-file"},
		{msg.Errorf(msg.AuditNotOwned), string(msg.AuditNotOwned)},
		{errors.New("/x/secret: something"), "io"},
	} {
		got := auditWriteKind(c.err)
		if got != c.want || strings.Contains(msg.Text(msg.NodeAuditWrite, got), "secret") {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}

func TestNameArgs(t *testing.T) {
	for _, c := range []struct {
		op   string
		args []string
		want int
	}{
		{"--remove", nil, 0}, {"--remove", []string{"a.b", "x"}, 1}, {"--rename", []string{"a.b"}, 1},
		{"--rename", []string{"a.b", "c", "d"}, 2}, {"--desc", []string{"a", "text"}, 1},
	} {
		if got := nameArgs(c.op, c.args); got != c.want {
			t.Errorf("%s %v: %d, want %d", c.op, c.args, got, c.want)
		}
	}
}

// readFacFile (review R4-B3): a regular file, also through a symbolic link
// (followed, as Store.Load and doctor do); a FIFO, a device, a directory and
// a link to a device are refused, the FIFO without blocking; the read is
// bounded; an invalid facility name is refused as Store.Load refuses it.
func TestReadFacFile(t *testing.T) {
	a, _ := auditFixture(t, true)
	env := a.St.Env
	other := filepath.Join(t.TempDir(), "outside.ini")
	if err := os.WriteFile(other, []byte("[n]\nK = v\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Symlink(other, filepath.Join(env, "linked.ini")))
	must(os.Symlink("/dev/null", filepath.Join(env, "devlink.ini")))
	must(syscall.Mkfifo(filepath.Join(env, "pipe.ini"), 0o600))
	must(os.Mkdir(filepath.Join(env, "dir.ini"), 0o700))
	big, err := os.Create(filepath.Join(env, "big.ini"))
	must(err)
	must(big.Truncate(int64(maxFacFile) + 1))
	big.Close()
	must(os.WriteFile(filepath.Join(env, "bad name.ini"), []byte("[n]\n"), 0o600))

	for _, c := range []struct {
		fac  string
		want string // "" = read; else the message ID, or "missing"
	}{
		{"redis", ""}, {"linked", ""},
		{"devlink", string(msg.NodeNotRegular)}, {"pipe", string(msg.NodeNotRegular)}, {"dir", string(msg.NodeNotRegular)},
		{"big", string(msg.NodeTooLarge)}, {"bad name", string(msg.InvalidFacility)}, {"nope", "missing"},
	} {
		done := make(chan error, 1)
		go func() { _, err := a.readFacFile(c.fac); done <- err }()
		var err error
		select {
		case err = <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: readFacFile blocked", c.fac)
		}
		got := string(msg.IDOf(err))
		if errors.Is(err, fs.ErrNotExist) {
			got = "missing"
		} else if err != nil && got == "" {
			got = err.Error()
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.fac, got, c.want)
		}
	}
	if !a.nodeExists("linked", "n") || a.nodeExists("pipe", "") || a.nodeExists("pipe", "n") || a.nodeExists("redis", "DEFAULT") || !a.nodeExists("redis", "") {
		t.Error("nodeExists does not follow readFacFile / the DEFAULT rule")
	}
}

// sizedINI is "[<sec>]\nK = v\n" padded with one comment line to exactly n
// bytes.
func sizedINI(sec string, n int) string {
	head := "[" + sec + "]\nK = v\n; "
	return head + strings.Repeat("x", n-len(head)-1) + "\n"
}

// Review R5-B1: the node commands never write a file larger than they read.
// With a small bound (same variable as the read): a file exactly at the
// bound can be read and changed; a rename or a description that would make
// it larger is refused (exit 1, node-result-too-large) with the file, its
// backups and the rest unchanged; afterwards an unrelated rename (whose
// clash check reads the file at the bound) succeeds, and a successful rename
// records the new name.
func TestCommitLimit(t *testing.T) {
	keep := maxFacFile
	maxFacFile = 4096
	t.Cleanup(func() { maxFacFile = keep })
	root := t.TempDir()
	st := store.Open(root, nil)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(st.Env, 0o700))
	bigFile := filepath.Join(st.Env, "big.ini")
	atLimit := sizedINI("n", maxFacFile)
	must(os.WriteFile(bigFile, []byte(atLimit), 0o600))
	must(os.WriteFile(filepath.Join(st.Env, "other.ini"), []byte("[m]\nK = w\n"), 0o600))
	run := func(args ...string) (int, string, map[string]any) {
		var out, errOut bytes.Buffer
		a := &Admin{St: st, Cfg: &config.Config{AuditEnabled: true}, Stdout: &out, Stderr: &errOut}
		code := a.Run(args[0], args[1:])
		b, err := os.ReadFile(filepath.Join(st.Logs, "audit.log"))
		must(err)
		l := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		var m map[string]any
		must(json.Unmarshal([]byte(l[len(l)-1]), &m))
		return code, out.String() + errOut.String(), m
	}
	backups := func() int {
		n := 0
		ents, _ := os.ReadDir(filepath.Join(st.Env, ".backup"))
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), "big.ini.") {
				n++
			}
		}
		return n
	}
	if text, err := (&Admin{St: st}).readFacFile("big"); err != nil || text != atLimit {
		t.Fatalf("a file exactly at the bound must be readable: %v", err)
	}
	for _, args := range [][]string{{"--rename", "big.n", "longer"}, {"--desc", "big.n", "doc"}, {"--desc", "big", "file doc"}} {
		code, out, m := run(args...)
		b, _ := os.ReadFile(bigFile)
		if code != ExitFail || string(b) != atLimit || backups() != 0 || m["error"] != string(msg.NodeResultTooLarge) ||
			!msg.Pattern(msg.NodeResultTooLarge).MatchString(out) {
			t.Errorf("%v: code %d, file changed %v, backups %d, record %v, out %q", args, code, string(b) != atLimit, backups(), m, out)
		}
	}
	// An unrelated rename: its clash check reads big.ini (at the bound).
	if code, out, m := run("--rename", "other.m", "final"); code != ExitOK || namesOf(m) != "other.m,other.final" {
		t.Errorf("unrelated rename: code %d, record %v, out %q", code, m, out)
	}
	// A rename that keeps the size (n -> q): at the bound, allowed; recorded.
	if code, out, m := run("--rename", "big.n", "q"); code != ExitOK || namesOf(m) != "big.n,big.q" {
		t.Errorf("rename at the bound: code %d, record %v, out %q", code, m, out)
	}
	if b, _ := os.ReadFile(bigFile); len(b) != maxFacFile || !strings.HasPrefix(string(b), "[q]\n") {
		t.Errorf("after the rename at the bound: %d bytes", len(b))
	}
	// One byte under the bound, a rename one byte longer: exactly at the
	// bound again, allowed.
	must(os.WriteFile(bigFile, []byte(sizedINI("q", maxFacFile-1)), 0o600))
	if code, out, m := run("--rename", "big.q", "qq"); code != ExitOK || namesOf(m) != "big.q,big.qq" {
		t.Errorf("rename to exactly the bound: code %d, record %v, out %q", code, m, out)
	}
	if b, _ := os.ReadFile(bigFile); len(b) != maxFacFile {
		t.Errorf("rename to exactly the bound: %d bytes", len(b))
	}
}
