package test

// Node commands (not in the VaneSecret baseline): --remove, --rename, --desc.
// Fake stores only (a temporary --store / GSEAL_STORE with a fresh data
// key); ids N.<x>.

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/VanePulse/GSeal/internal/msg"
)

var nodeSecrets = []string{"dev-secret-111", "prod-secret-222", "prod-token-333", "other-secret-444"}

const nodeFixture = "; @desc Redis cache\n; Keys:\n;   HOST  server address\n;   PSWD  password\n\n" +
	"[dev]\n; @desc Development instance\n; second line\n; @remark kept as written\nHOST = dev.invalid\nPSWD = dev-secret-111\nZETA = z1\nALPHA = a1\n\n" +
	"[prod]\n; @desc Production\nHOST = prod.invalid\nPSWD = prod-secret-222\nTOKEN = prod-token-333\n"

const nodeOther = "[n]\nHOST = other.invalid\nPSWD = other-secret-444\n"

// nodesFixtureStore: two files imported, automatic backup set up in <root>/bk.
func nodesFixtureStore(t *testing.T, name string) (*e2e, func() int) {
	e := newE2E(t, name)
	if r := e.run("--init"); r.status != 0 {
		t.Fatal(r)
	}
	e.write(e.imp("redis.ini"), nodeFixture)
	e.write(e.imp("other.ini"), nodeOther)
	if r := e.run("--import", "redis"); r.status != 0 {
		t.Fatal(r)
	}
	if r := e.run("--import", "other"); r.status != 0 {
		t.Fatal(r)
	}
	bk := filepath.Join(e.root, "bk")
	if r := e.tty(e2ePass+"\n"+e2ePass+"\n", "--backup", bk); r.status != 0 {
		t.Fatal(r)
	}
	return e, func() int { return len(filterSuffix(names(bk), ".wsbk")) }
}

func localCopies(e *e2e) int { return len(withPrefix(names(e.file(".backup")), "redis.ini.")) }

func Test_Nodes_Remove(t *testing.T) {
	e, bundles := nodesFixtureStore(t, "nodes-remove")
	c := e.c
	nb, nl := bundles(), localCopies(e)
	r := e.run("--remove", "redis.dev")
	st := e.store("redis.ini")
	c.ok("N.R1", r.status == 0 && hasArgs(r.stdout, msg.RemoveDone, "redis", "dev", "4") && !strings.Contains(st, "[dev]") &&
		!strings.Contains(st, "Development instance") && !strings.Contains(st, "second line") && !strings.Contains(st, "kept as written") &&
		!strings.Contains(st, "dev.invalid") && strings.Contains(st, "; @desc Redis cache") && strings.Contains(st, "; @desc Production"),
		"--remove deletes the node with its description, keeps the file doc and other nodes", r, st)
	c.ok("N.R2", e.sh("redis.prod", `[ "$REDIS_PROD_PSWD|$REDIS_PROD_TOKEN" = 'prod-secret-222|prod-token-333' ] && echo same`) == "same\n",
		"the other node still injects its values")
	r2 := e.run("redis.dev", "--", "true")
	c.ok("N.R3", r2.status != 0 && has(r2.stderr, msg.UnknownName), "the removed name no longer injects", r2)
	c.ok("N.R4", bundles() == nb+1 && localCopies(e) == nl+1 && hasArgs(r.stdout, msg.NodeBackup, filepath.Join(e.envDir, ".backup")),
		"one automatic backup and a local copy of the previous file", r)
	c.ok("N.R5", len(leaksOf(r.stdout+r.stderr, nodeSecrets)) == 0, "output names keys, never values", r)
	c.ok("N.R6", !strings.Contains(st, "\n\n\n") && strings.HasSuffix(st, "\n") && !strings.HasSuffix(st, "\n\n"), "no stray blank lines left", st)

	snap := e.snapshot()
	for _, v := range []struct {
		args []string
		id   msg.ID
	}{
		{[]string{"--remove", "redis.dev"}, msg.NodeMissing},
		{[]string{"--remove", "redis.DEFAULT"}, msg.NodeDefault},
		{[]string{"--remove", "nofile.x"}, msg.NodeNoFile},
		{[]string{"--remove", "redis"}, msg.RemoveUsage},
		{[]string{"--remove"}, msg.RemoveUsage},
	} {
		r := e.run(v.args...)
		c.ok("N.R7", r.status == 1 && has(r.stderr, v.id) && same(e.snapshot(), snap), strings.Join(v.args, " ")+": refused, store unchanged", r)
	}
	// Removing the last node keeps the file (and its doc).
	r = e.run("--remove", "redis.prod")
	c.ok("N.R8", r.status == 0 && strings.Contains(e.store("redis.ini"), "; @desc Redis cache") && !strings.Contains(e.store("redis.ini"), "["),
		"removing the last node keeps the file with its doc", r)
}

func Test_Nodes_Rename(t *testing.T) {
	e, bundles := nodesFixtureStore(t, "nodes-rename")
	c := e.c
	before := e.store("redis.ini")
	nb, nl := bundles(), localCopies(e)
	r := e.run("--rename", "redis.dev", "staging")
	after := e.store("redis.ini")
	c.ok("N.N1", r.status == 0 && hasArgs(r.stdout, msg.RenameDone, "redis", "dev", "redis", "staging") &&
		hasArgs(r.stdout, msg.RenameVars, "REDIS_DEV_", "REDIS_STAGING_") && hasArgs(r.stdout, msg.RenameReEnc, "3"),
		"--rename reports old and new variable prefixes and the re-encrypted values", r)
	c.ok("N.N2", e.sh("redis.staging", `[ "$REDIS_STAGING_HOST|$REDIS_STAGING_PSWD|$REDIS_STAGING_ZETA|$REDIS_STAGING_ALPHA" = 'dev.invalid|dev-secret-111|z1|a1' ] && echo same`) == "same\n",
		"the new name injects the same values, the secret included (no value typed again)")
	r2 := e.run("redis.dev", "--", "true")
	c.ok("N.N3", r2.status != 0 && has(r2.stderr, msg.UnknownName), "the old name no longer injects", r2)
	// Every line but the header and the ciphertext is unchanged, in order.
	enc := regexp.MustCompile(`(?m)^(\w+ = )ENC:v1:\S+$`)
	norm := func(s string) string { return enc.ReplaceAllString(s, "${1}ENC") }
	c.ok("N.N4", norm(strings.Replace(before, "[dev]", "[staging]", 1)) == norm(after) && encCount(after) == encCount(before),
		"descriptions, @remark, comments and key order are kept; only the header and the ciphertext change", before, after)
	devPSWD := regexp.MustCompile(`(?s)\[dev\].*?PSWD = (ENC:v1:\S+)`).FindStringSubmatch(before)
	c.ok("N.N5", devPSWD != nil && !strings.Contains(after, devPSWD[1]), "the old ciphertext (bound to the old name) is gone")
	l := e.run("--list", "redis.staging")
	c.ok("N.N6", l.status == 0 && strings.Contains(l.stdout, "Development instance") && regexp.MustCompile(`REDIS_STAGING_PSWD +password`).MatchString(l.stdout),
		"--list shows the node under its new name with its description", l)
	c.ok("N.N7", bundles() == nb+1 && localCopies(e) == nl+1, "one automatic backup and a local copy of the previous file")
	c.ok("N.N8", len(leaksOf(r.stdout+r.stderr, nodeSecrets)) == 0, "output never shows a value", r)

	// Refusals: the store stays unchanged.
	e.write(e.file("redis-staging.ini"), "[x]\nHOST = clash.invalid\n")
	snap := e.snapshot()
	for _, v := range []struct {
		args []string
		id   msg.ID
		desc string
	}{
		{[]string{"--rename", "redis.staging", "prod"}, msg.NodeExists, "new name exists"},
		{[]string{"--rename", "redis.staging", "bad.name"}, msg.NodeBadName, "invalid name (dot)"},
		{[]string{"--rename", "redis.staging", "bad name"}, msg.NodeBadName, "invalid name (space)"},
		{[]string{"--rename", "redis.staging", ""}, msg.NodeBadName, "empty name"},
		{[]string{"--rename", "redis.staging", "DEFAULT"}, msg.NodeDefault, "DEFAULT"},
		{[]string{"--rename", "redis.staging", "staging"}, msg.NodeSameName, "same name"},
		{[]string{"--rename", "redis.nope", "x"}, msg.NodeMissing, "no such node"},
		{[]string{"--rename", "redis.staging", "Prod"}, msg.NodeClashName, "differs only in case: same variables as redis.prod"},
		{[]string{"--rename", "redis.staging", "staging_x"}, msg.NodeClashName, "normalized clash with redis-staging.x (REDIS_STAGING_X_)"},
		{[]string{"--rename", "redis.staging", "staging-x"}, msg.NodeClashName, "normalized clash, other spelling"},
		{[]string{"--rename", "redis.staging"}, msg.RenameUsage, "missing new name"},
	} {
		r := e.run(v.args...)
		c.ok("N.N9", r.status == 1 && has(r.stderr, v.id) && same(e.snapshot(), snap), v.desc+": refused, store unchanged", r)
	}
	// Variable-level clash: [a_b] C_D and [a_b_c] D both give CLASH_A_B_C_D.
	e.write(e.file("clash.ini"), "[a_b]\nC_D = 1\n[q]\nD = 1\n")
	snap = e.snapshot()
	r = e.run("--rename", "clash.q", "a_b_c")
	c.ok("N.N10", r.status == 1 && hasArgs(r.stderr, msg.NodeClashVar, "CLASH_A_B_C_D") && same(e.snapshot(), snap),
		"a new name whose variable equals another node's variable (CLASH_A_B_C_D) is refused", r)

	// Review R4-N1: a readable file with an invalid facility name cannot be
	// checked for clashes (as Store.Load refuses the name): the rename of
	// another file's node is refused, as in round 3.
	e.write(e.file("bad name.ini"), "[x]\nHOST = h\n")
	snap = e.snapshot()
	r = e.run("--rename", "clash.q", "zz")
	c.ok("N.N11", r.status == 1 && hasArgs(r.stderr, msg.NodeLoadFailed, "bad name", "*") && hasArgs(r.stderr, msg.InvalidFacility, "bad name") &&
		same(e.snapshot(), snap), "a file with an invalid facility name in env/: rename refused (invalid-facility), store unchanged", r)
	os.Remove(e.file("bad name.ini"))
}

func Test_Nodes_Desc(t *testing.T) {
	e, bundles := nodesFixtureStore(t, "nodes-desc")
	c := e.c
	nb := bundles()
	r := e.run("--desc", "redis.dev", "Staging box\n\nused by CI\n  HOST  the host")
	st := e.store("redis.ini")
	c.ok("N.D1", r.status == 0 && hasArgs(r.stdout, msg.DescDone, "redis.dev", "4") &&
		strings.Contains(st, "[dev]\n; @desc Staging box\n;\n; used by CI\n;   HOST  the host\n; @remark kept as written\nHOST = dev.invalid") &&
		!strings.Contains(st, "Development instance") && !strings.Contains(st, "second line"),
		"--desc replaces the node's @desc (multi-line, blank line kept), @remark stays", r, st)
	l := e.run("--list", "redis.dev")
	c.ok("N.D2", l.status == 0 && strings.Contains(l.stdout, "redis.dev\n  Staging box\n\n  used by CI\n    HOST  the host\n"), "--list shows the new description", l)
	c.ok("N.D3", bundles() == nb+1, "one automatic backup")
	c.ok("N.D4", e.sh("redis.dev", `[ "$REDIS_DEV_PSWD" = dev-secret-111 ] && echo same`) == "same\n", "values unchanged")

	r = e.run("--desc", "redis", "Cache cluster\nKeys:\n  PSWD  the password")
	l = e.run("--list", "redis")
	l2 := e.run("--list", "redis.dev")
	c.ok("N.D5", r.status == 0 && strings.HasPrefix(e.store("redis.ini"), "; @desc Cache cluster\n; Keys:\n;   PSWD  the password\n\n[dev]") &&
		strings.Contains(l.stdout, "Cache cluster") && !strings.Contains(l.stdout, "Redis cache") && regexp.MustCompile(`REDIS_DEV_PSWD +the password`).MatchString(l2.stdout),
		"file-level --desc replaces the file doc (key meanings included)", r, e.store("redis.ini"), l)

	r = e.run("--desc", "other.n", "Other node")
	c.ok("N.D6", r.status == 0 && strings.Contains(e.store("other.ini"), "[n]\n; @desc Other node\nHOST"), "a node without a description gets one after its header", r, e.store("other.ini"))
	r = e.run("--desc", "other", "Other file")
	c.ok("N.D7", r.status == 0 && strings.HasPrefix(e.store("other.ini"), "; @desc Other file\n\n[n]"), "a file without a doc gets one at the top", r, e.store("other.ini"))

	r = e.run("--desc", "redis.prod", "")
	c.ok("N.D8", r.status == 0 && has(r.stdout, msg.DescCleared) && !strings.Contains(e.store("redis.ini"), "Production"), "'' removes the description", r)
	snap := e.snapshot()
	nb = bundles()
	r = e.run("--desc", "redis.prod", "")
	r2 := e.run("--desc", "redis.dev", "Staging box\n\nused by CI\n  HOST  the host")
	c.ok("N.D9", r.status == 0 && r2.status == 0 && has(r.stdout, msg.DescNoChange) && has(r2.stdout, msg.DescNoChange) && same(e.snapshot(), snap) && bundles() == nb,
		"nothing to change: exit 0, nothing written, no backup", r, r2)

	for _, v := range []struct {
		target, text string
		id           msg.ID
		desc         string
	}{
		{"redis.dev", "password is dev-secret-111", msg.DescSecret, "a stored secret value"},
		{"redis.dev", "ok\nsee other-secret-444 too", msg.DescSecret, "another file's secret value"},
		{"redis", "PSWD = something", msg.DescAssign, "KEY = value"},
		{"redis.dev", "fine\nold TOKEN=abc", msg.DescAssign, "KEY=value on a later line"},
		{"redis", "x\n@encrypt", msg.DescTagLine, "a @tag line (would change the policy)"},
		{"redis.dev", "a\x07b", msg.DescControl, "a control character"},
		{"redis.dev", "a\rb", msg.DescControl, "a carriage return"},
		{"redis.nope", "x", msg.NodeMissing, "no such node"},
		{"redis.DEFAULT", "x", msg.NodeDefault, "DEFAULT"},
		{"nofile", "x", msg.NodeNoFile, "no such file"},
	} {
		r := e.run("--desc", v.target, v.text)
		c.ok("N.D10", r.status == 1 && has(r.stderr, v.id) && same(e.snapshot(), snap) && len(leaksOf(r.stdout+r.stderr, nodeSecrets)) == 0,
			v.desc+": refused, store unchanged, the value is not echoed", r)
	}
	// Review N-1: the raw input is checked before trimming. A control
	// character at the start or end of a line, or input holding nothing
	// visible, is refused; the existing description stays (never replaced,
	// never removed).
	listBefore, fileListBefore := e.run("--list", "redis.dev").stdout, e.run("--list", "redis").stdout
	for _, v := range []struct {
		target, text string
		id           msg.ID
		desc         string
	}{
		{"redis.dev", "Updated\r", msg.DescControl, "CR at the end of the line"},
		{"redis.dev", "\vUpdated", msg.DescControl, "VT at the start of the line"},
		{"redis.dev", "Updated\v", msg.DescControl, "VT at the end of the line"},
		{"redis.dev", "Updated\r\nsecond", msg.DescControl, "CR LF line ends"},
		{"redis.dev", "\x1b", msg.DescControl, "only a control character"},
		{"redis.dev", "\n\v\n", msg.DescControl, "a control character between blank lines"},
		{"redis", "\fUpdated", msg.DescControl, "file doc: FF at the start"},
		{"redis.dev", "\t", msg.DescBlank, "only a Tab"},
		{"redis.dev", "   ", msg.DescBlank, "only spaces"},
		{"redis.dev", "\n\n", msg.DescBlank, "only line breaks"},
		{"redis", " \t\n", msg.DescBlank, "file doc: only white space"},
		// Review R2-B1: only invisible format characters (UTF-8 bytes:
		// U+200B e2 80 8b, U+2060 e2 81 a0, U+200D e2 80 8d, U+00A0 c2 a0).
		{"redis.dev", "\xe2\x80\x8b", msg.DescBlank, "only a zero width space"},
		{"redis.dev", "\xe2\x80\x8b\n\xe2\x81\xa0\n\xe2\x80\x8d", msg.DescBlank, "only format characters on several lines"},
		{"redis.dev", " \xe2\x80\x8b\xc2\xa0", msg.DescBlank, "format character and spaces"},
		{"redis", "\xe2\x80\x8b", msg.DescBlank, "file doc: only a zero width space"},
	} {
		r := e.run("--desc", v.target, v.text)
		c.ok("N.D13", r.status == 1 && has(r.stderr, v.id) && same(e.snapshot(), snap) && !strings.Contains(r.stdout, "Updated"),
			v.desc+": exit 1, store unchanged", r)
	}
	c.ok("N.D13", e.run("--list", "redis.dev").stdout == listBefore && e.run("--list", "redis").stdout == fileListBefore &&
		strings.Contains(listBefore, "Staging box"), "the descriptions are still shown as before", listBefore)

	r = e.run("--desc", "redis.dev")
	c.ok("N.D11", r.status == 1 && has(r.stderr, msg.DescUsage), "text missing: usage", r)
	// A plain (shown) value is not a secret: it may appear in a description.
	r = e.run("--desc", "redis.dev", "host is dev.invalid")
	c.ok("N.D12", r.status == 0, "a plain value (HOST) may be named", r)
}

// Review N-2: a stored secret that reads like the mask ("***") is still
// found. The check is whether a secret matches, not whether masking changes
// the text.
func Test_Nodes_DescMaskLikeSecret(t *testing.T) {
	e, _ := nodesFixtureStore(t, "nodes-desc-mask")
	c := e.c
	if r := e.tty("***\n", "--set", "other.n", "PSWD"); r.status != 0 || !hasArgs(r.stdout, msg.SetDone, "other", "n", "PSWD", msg.Text(msg.StoredEnc)) {
		t.Fatal(r)
	}
	if e.sh("other.n", `[ "$OTHER_N_PSWD" = '***' ] && echo same`) != "same\n" {
		t.Fatal("precondition: PSWD holds ***")
	}
	snap := e.snapshot()
	for _, v := range []struct{ target, text string }{
		{"other.n", "the password is ***"},
		{"other.n", "first line\n***"},
		{"redis.dev", "copy of other: *** here"},
		{"redis", "x***y inside a word (encrypted values match anywhere)"},
	} {
		r := e.run("--desc", v.target, v.text)
		c.ok("N.D14", r.status == 1 && has(r.stderr, msg.DescSecret) && same(e.snapshot(), snap) &&
			!strings.Contains(r.stdout+r.stderr, "***") && !strings.Contains(r.stdout+r.stderr, v.text),
			v.target+": text with a secret equal to the mask is refused, store unchanged, input not echoed", r)
	}
	r := e.run("--desc", "other.n", "two stars ** only")
	c.ok("N.D14", r.status == 0, "text without the secret is accepted", r)
}

// Without automatic backup set up, the node commands behave like --import:
// exit 0, a warning that it is not set up, only the local copy.
func Test_Nodes_NoAutoBackup(t *testing.T) {
	e := newE2E(t, "nodes-no-auto")
	c := e.c
	if r := e.run("--init"); r.status != 0 {
		t.Fatal(r)
	}
	e.write(e.imp("redis.ini"), nodeFixture)
	if r := e.run("--import", "redis"); r.status != 0 || !has(r.stderr, msg.AutoNotSetUp) {
		t.Fatal(r)
	}
	for i, a := range [][]string{{"--desc", "redis.dev", "new"}, {"--rename", "redis.dev", "staging"}, {"--remove", "redis.prod"}} {
		r := e.run(a...)
		c.ok("N.B1", r.status == 0 && has(r.stderr, msg.AutoNotSetUp) && !has(r.stderr, msg.ChangedPending) && localCopies(e) == i+1,
			a[0]+" without automatic backup: exit 0, warning, local copy of the previous file", r)
	}
	c.ok("N.B1", !exists(e.file(".backup.json")) && !exists(e.file(".backupkey.cred")), "(no backup was set up)")
}

// nodeAudit returns the management records of the store's audit log (read
// from the temporary store only), and the whole log text.
func nodeAudit(t *testing.T, e *e2e) ([]map[string]any, string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.root, "logs", "audit.log"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("audit line is not JSON: %q", l)
		}
		if _, ok := m["op"]; ok {
			out = append(out, m)
		}
	}
	return out, string(b)
}

func auditNamesOf(m map[string]any) string {
	var n []string
	l, _ := m["names"].([]any)
	for _, x := range l {
		s, _ := x.(string)
		n = append(n, s)
	}
	return strings.Join(n, ",")
}

// Every run of the node commands leaves one audit record: op, checked
// logical names, exit code, error category, time; never the --desc text and
// never a value. With [audit] enabled = false nothing is written.
func Test_Nodes_Audit(t *testing.T) {
	e, _ := nodesFixtureStore(t, "nodes-audit")
	c := e.c
	const docText = "audit-doc-marker-7781 shown by --list"
	type want struct {
		args        []string
		exit        int
		errID       string
		names       string
		unknown     float64
		cmd         string
		extra       []string
		description string
	}
	cases := []want{
		{[]string{"--desc", "redis.dev", docText}, 0, "", "redis.dev", 0, "--desc", nil, "--desc success"},
		{[]string{"--desc", "redis.dev", "pw is dev-secret-111"}, 1, string(msg.DescSecret), "redis.dev", 0, "--desc", nil, "--desc refused (secret)"},
		{[]string{"--desc", "redis", "Cache\nPSWD = prod-secret-222"}, 1, string(msg.DescAssign), "", 1, "--desc", nil, "--desc refused (KEY = value) before the file is read: only counted"},
		{[]string{"--rename", "redis.dev", "staging"}, 0, "", "redis.dev,redis.staging", 0, "--rename", nil, "--rename success"},
		{[]string{"--rename", "redis.staging", "bad.name"}, 1, string(msg.NodeBadName), "", 2, "--rename", nil, "--rename refused (invalid name) before the file is read: both only counted"},
		{[]string{"--rename", "redis.staging", "prod"}, 1, string(msg.NodeExists), "redis.staging", 1, "--rename", nil, "--rename refused (exists): a failed rename only counts the new name"},
		{[]string{"--remove", "redis.prod"}, 1, string(msg.FaultAt), "redis.prod", 0, "--remove", []string{"GSEAL_FAULT=before-commit"}, "--remove failing before the commit"},
		{[]string{"--remove", "dev-secret-111"}, 1, string(msg.RemoveUsage), "", 1, "--remove", nil, "--remove with a value where the name goes: not recorded"},
		{[]string{"--remove", "redis.prod"}, 0, "", "redis.prod", 0, "--remove", nil, "--remove success"},
		{[]string{"--remove", "redis.nope"}, 1, string(msg.NodeMissing), "", 1, "--remove", nil, "--remove of a node that does not exist: only counted"},
		{[]string{"--desc", "nofile", "x"}, 1, string(msg.NodeNoFile), "", 1, "--desc", nil, "--desc of a file that does not exist: only counted"},
		// Review R4-B2: [DEFAULT] is not a node (redis.ini has one).
		{[]string{"--remove", "redis.DEFAULT"}, 1, string(msg.NodeDefault), "", 1, "--remove", nil, "--remove redis.DEFAULT: refused, not recorded as a node"},
		{[]string{"--rename", "redis.DEFAULT", "dflt"}, 1, string(msg.NodeDefault), "", 2, "--rename", nil, "--rename redis.DEFAULT: refused, both only counted"},
		{[]string{"--desc", "redis.DEFAULT", "doc"}, 1, string(msg.NodeDefault), "", 1, "--desc", nil, "--desc redis.DEFAULT: refused, not recorded as a node"},
	}
	e.write(e.file("redis.ini"), e.store("redis.ini")+"\n[DEFAULT]\nPORT = 6379\n")
	for i, w := range cases {
		r := e.runE(w.extra, w.args...)
		recs, _ := nodeAudit(t, e)
		ok := r.status == w.exit && len(recs) == i+1
		var m map[string]any
		if ok {
			m = recs[i]
			errV, _ := m["error"].(string)
			unk, _ := m["unknownNames"].(float64)
			ms, hasMS := m["ms"].(float64)
			_, hasShell := m["shell"]
			ts, _ := m["ts"].(string)
			ok = m["op"] == w.args[0] && m["exit"] == float64(w.exit) && errV == w.errID && auditNamesOf(m) == w.names &&
				unk == w.unknown && m["cmd"] == w.cmd && m["cwd"] == "" && hasMS && ms >= 0 && !hasShell && ts != ""
		}
		c.ok("N.A1", ok, w.description+": one record with op, names of existing nodes, exit, error category, time; cmd is op alone, no cwd", r, m)
	}
	// Exit 3 (committed, automatic backup failed) is recorded as 3.
	var conf map[string]any
	json.Unmarshal([]byte(e.store(".backup.json")), &conf)
	e.write(filepath.Join(e.root, "not-a-dir"), "")
	conf["dir"] = filepath.Join(e.root, "not-a-dir", "bk")
	cj, _ := json.Marshal(conf)
	e.write(e.file(".backup.json"), string(cj))
	r := e.run("--desc", "redis.staging", "after")
	recs, logText := nodeAudit(t, e)
	c.ok("N.A2", r.status == 3 && len(recs) == len(cases)+1 && recs[len(recs)-1]["exit"] == float64(3) && recs[len(recs)-1]["error"] == string(msg.ChangedPending),
		"a committed change with an incomplete follow-up step is recorded with exit 3 and category changed-pending", r, recs)
	c.ok("N.A3", len(leaksOf(logText, nodeSecrets)) == 0 && !strings.Contains(logText, "audit-doc-marker-7781") && !strings.Contains(logText, "pw is") &&
		!strings.Contains(logText, "bad.name") && !strings.Contains(logText, "\"after\"") && !strings.Contains(logText, "nope") && !strings.Contains(logText, "nofile"),
		"the log holds no value and no --desc text; invalid or missing name arguments are only counted", logText)

	// [audit] enabled = false: nothing is written.
	cfg := filepath.Join(e.root, "config.ini")
	write(t, cfg, "[audit]\nenabled = false\n")
	e.env = with(e.env, "GSEAL_CONFIG="+cfg)
	_, before := nodeAudit(t, e)
	r1 := e.run("--desc", "redis.staging", "off")
	r2 := e.run("--rename", "redis.staging", "dev")
	r3 := e.run("--remove", "redis.nope")
	_, after := nodeAudit(t, e)
	c.ok("N.A4", r1.status == 3 && r2.status == 3 && r3.status == 1 && after == before, "audit disabled: the commands run, nothing is appended", r1, r2, r3)
}

// runIn runs the test binary with cwd dir.
func (e *e2e) runIn(dir string, extra []string, args ...string) res {
	c := e.command(extra, args...)
	c.Dir = dir
	var o, er bytes.Buffer
	c.Stdout, c.Stderr = &o, &er
	return finish(c.Run(), &o, &er)
}

func lastRec(t *testing.T, e *e2e) map[string]any {
	t.Helper()
	recs, _ := nodeAudit(t, e)
	if len(recs) == 0 {
		return nil
	}
	return recs[len(recs)-1]
}

// Reviews R2-B2, R3: the record holds nothing that would need masking. A
// protected value shaped like a logical name, given where a name goes, names
// no existing node and is only counted; a failed rename never records the
// new name; the cwd is not recorded; a damaged data key does not change the
// record (nothing is decrypted for it).
func Test_Nodes_AuditMasked(t *testing.T) {
	e, _ := nodesFixtureStore(t, "nodes-audit-masked")
	c := e.c
	// TOKEN stays plain text at rest but is a protected (masked) key.
	cfg := filepath.Join(e.root, "config.ini")
	write(t, cfg, "[encrypt]\nkeys = PSWD, API_KEY\n")
	e.env = with(e.env, "GSEAL_CONFIG="+cfg)
	const nameLike, nameLike2, inCwd = "sample.marker", "redis.leak9", "cwdsecret-zz9"
	for _, s := range [][]string{{nameLike, "PSWD"}, {nameLike2, "TOKEN"}, {inCwd, "API_KEY"}} {
		if r := e.tty(s[0]+"\n", "--set", "other.n", s[1], "--create"); r.status != 0 {
			t.Fatal(r)
		}
	}
	if !strings.Contains(e.store("other.ini"), "TOKEN = "+nameLike2) || strings.Contains(e.store("other.ini"), nameLike) {
		t.Fatal("precondition: TOKEN plain at rest, PSWD encrypted", e.store("other.ini"))
	}
	secrets := []string{nameLike, nameLike2, inCwd}
	work := filepath.Join(e.root, "work-"+inCwd)
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	type step struct {
		args    []string
		extra   []string
		exit    int
		names   string
		unknown float64
		desc    string
	}
	fault := []string{"GSEAL_FAULT=before-commit"}
	for _, s := range []step{
		{[]string{"--remove", nameLike}, nil, 1, "", 1, "--remove with a protected value shaped like a name: no such node, only counted"},
		{[]string{"--desc", nameLike, "doc"}, nil, 1, "", 1, "--desc target"},
		{[]string{"--desc", nameLike2, "doc"}, nil, 1, "", 1, "--desc target in an existing file, no such node"},
		{[]string{"--rename", nameLike, "other2"}, nil, 1, "", 2, "--rename source (and the new name) only counted"},
		{[]string{"--rename", "redis.dev", "leak9"}, fault, 1, "redis.dev", 1, "--rename to a name equal to a plain-at-rest protected value, failing: the new name only counted"},
		{[]string{"--desc", "redis.prod", "plain doc"}, nil, 0, "redis.prod", 0, "an existing node is recorded"},
	} {
		r := e.runIn(work, s.extra, s.args...)
		m := lastRec(t, e)
		unk, _ := m["unknownNames"].(float64)
		c.ok("N.A5", r.status == s.exit && m != nil && m["exit"] == float64(s.exit) && auditNamesOf(m) == s.names && unk == s.unknown &&
			m["cmd"] == s.args[0] && m["cwd"] == "",
			s.desc+": exit as before, no cwd, cmd is op alone", r, m)
	}
	_, logText := nodeAudit(t, e)
	c.ok("N.A6", len(leaksOf(logText, secrets)) == 0 && len(leaksOf(logText, nodeSecrets)) == 0 && !strings.Contains(logText, "leak9") &&
		!strings.Contains(logText, "marker") && !strings.Contains(logText, work),
		"no field of any record holds a protected value or the cwd", logText)

	// Damaged data key: the names and the fixed fields of the record do not
	// depend on the key (nothing is decrypted for them); the exit code and
	// the error category are the command's own and do change (here it fails
	// its secret check: exit 1, desc-no-check, where a good key gives 0).
	keyFile := e.file(".datakey.cred")
	keep := read(keyFile)
	e.write(keyFile, "damaged")
	r := e.runIn(work, nil, "--desc", "redis.dev", "needs the check")
	m := lastRec(t, e)
	e.write(keyFile, keep)
	_, hasUnk := m["unknownNames"]
	c.ok("N.A7", r.status == 1 && m != nil && m["op"] == "--desc" && auditNamesOf(m) == "redis.dev" && m["cmd"] == "--desc" && m["cwd"] == "" &&
		!hasUnk && m["exit"] == float64(1) && m["error"] == string(msg.DescNoCheck),
		"data key unusable: names, op, cmd and cwd as with a good key; exit and category are the command's result (1, desc-no-check)", r, m)
	_, logText = nodeAudit(t, e)
	c.ok("N.A7", len(leaksOf(logText, secrets)) == 0 && !strings.Contains(logText, work), "(still no protected value and no cwd in the log)", logText)

	// Review R4-B1, the owner's decision (documented exception): a node name
	// confirmed to exist is structural and recorded as it is, also when it
	// equals a protected value stored in another file. Only names holds it.
	const nodeLike = "zq-node-77"
	if r := e.tty(nodeLike+"\n", "--set", "other.m", "PSWD", "--create"); r.status != 0 {
		t.Fatal(r)
	}
	if strings.Contains(e.store("other.ini"), nodeLike) {
		t.Fatal("precondition: the protected value is encrypted at rest")
	}
	r = e.runIn(work, nil, "--rename", "redis.prod", nodeLike)
	m = lastRec(t, e)
	line := ""
	_, logText = nodeAudit(t, e)
	if ls := strings.Split(strings.TrimRight(logText, "\n"), "\n"); len(ls) > 0 {
		line = ls[len(ls)-1]
	}
	other := true
	for _, k := range []string{"op", "cmd", "cwd", "error", "ts"} {
		if s, _ := m[k].(string); strings.Contains(s, nodeLike) {
			other = false
		}
	}
	_, hasUnk = m["unknownNames"]
	c.ok("N.A14", r.status == 0 && m != nil && auditNamesOf(m) == "redis.prod,redis."+nodeLike && m["exit"] == float64(0) && !hasUnk &&
		other && strings.Count(line, nodeLike) == 1 && m["cmd"] == "--rename" && m["cwd"] == "",
		"rename (exit 0) to a name equal to a protected value of another file: names holds the new name as it is, no other field does", r, m, line)
}

// A node command that fails before it starts (lock busy, an interrupted
// operation that cannot be completed: exit 5) is recorded too, with fixed
// fields only: no name (the store is not known to be complete), the name
// arguments counted.
func Test_Nodes_AuditBeforeStart(t *testing.T) {
	e, _ := nodesFixtureStore(t, "nodes-audit-before")
	c := e.c
	if r := e.run("--desc", "redis.prod", "Production"); r.status != 0 || read(e.file(".lock")) != "" {
		t.Fatal(r)
	}
	recs, _ := nodeAudit(t, e)
	n0 := len(recs)
	hold := e.async([]string{"GSEAL_HOLD_MS=1500"}, "--desc", "redis.prod", "held")
	waitFor(t, func() bool { return read(e.file(".lock")) != "" })
	r := e.runE([]string{"GSEAL_LOCK_WAIT_MS=200"}, "--remove", "redis.dev")
	recs, _ = nodeAudit(t, e)
	m := lastRec(t, e)
	c.ok("N.A8", r.status == 1 && has(r.stderr, msg.LockBusy) && len(recs) == n0+1 && m["op"] == "--remove" && auditNamesOf(m) == "" &&
		m["unknownNames"] == float64(1) && m["cmd"] == "--remove" && m["exit"] == float64(1) && m["error"] == string(msg.LockBusy),
		"lock busy: one record, exit 1, category lock-busy, no name (counted)", r, m)
	if h := <-hold; h.status != 0 {
		t.Fatal(h)
	}
	recs, _ = nodeAudit(t, e)
	n := len(recs)
	c.ok("N.A8", n == n0+2 && recs[n-1]["op"] == "--desc" && auditNamesOf(recs[n-1]) == "redis.prod" && recs[n-1]["exit"] == float64(0),
		"(the holder's own run is recorded exactly once, after it)", recs)

	e.write(e.file(".swap-journal.json"), "{not json")
	r = e.run("--rename", "redis.dev", "staging")
	m = lastRec(t, e)
	recs, logText := nodeAudit(t, e)
	c.ok("N.A9", r.status == 5 && has(r.stderr, msg.RecoverFailed) && len(recs) == n+1 && m["op"] == "--rename" && m["cmd"] == "--rename" &&
		auditNamesOf(m) == "" && m["unknownNames"] == float64(2) && m["exit"] == float64(5) && m["error"] == string(msg.RecoverFailed),
		"interrupted operation that cannot be completed: recorded once, exit 5, category recover-failed, no name (both counted)", r, m)
	c.ok("N.A9", len(leaksOf(logText, nodeSecrets)) == 0, "(no value in the log)")
	os.Remove(e.file(".swap-journal.json"))
}

// Review R3-B1: a file that cannot be read cannot confirm a node, so nothing
// from the arguments is written (before, an unreadable file made the secret
// collection look complete and the arguments went out unmasked). Also: a
// failing audit write warns with a fixed text and a category, no error text.
func Test_Nodes_AuditUnreadable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads files with mode 000")
	}
	e, _ := nodesFixtureStore(t, "nodes-audit-unreadable")
	c := e.c
	const nameLike = "sample.marker"
	if r := e.tty(nameLike+"\n", "--set", "other.n", "API_KEY", "--create"); r.status != 0 {
		t.Fatal(r)
	}
	other := e.file("other.ini")
	if err := os.Chmod(other, 0); err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct {
		args    []string
		names   string
		unknown float64
		errID   string
	}{
		{[]string{"--remove", "other.n"}, "", 1, "error"},
		{[]string{"--desc", "other", "doc"}, "", 1, "error"},
		{[]string{"--desc", "other.n", "doc"}, "", 1, "error"},
		{[]string{"--remove", nameLike}, "", 1, string(msg.NodeNoFile)},
		// other.ini cannot be checked for clashes: the rename is refused
		{[]string{"--rename", "redis.dev", "marker"}, "redis.dev", 1, string(msg.NodeLoadFailed)},
	} {
		r := e.run(s.args...)
		m := lastRec(t, e)
		c.ok("N.A10", r.status == 1 && m != nil && m["op"] == s.args[0] && auditNamesOf(m) == s.names && m["unknownNames"] == s.unknown &&
			m["cmd"] == s.args[0] && m["cwd"] == "" && m["error"] == s.errID,
			strings.Join(s.args, " ")+": a file that cannot be read confirms nothing; refused, the name arguments only counted", r, m)
	}
	os.Chmod(other, 0o600)
	_, logText := nodeAudit(t, e)
	c.ok("N.A10", !strings.Contains(logText, "marker") && !strings.Contains(logText, "other."),
		"(no argument of those runs in the log)", logText)

	// The audit log cannot be written (a symbolic link): the command result
	// is unchanged; the warning has a fixed text and the kind, no path.
	log := filepath.Join(e.root, "logs", "audit.log")
	if err := os.Rename(log, log+".keep"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(e.root, "elsewhere-zq7"), log); err != nil {
		t.Fatal(err)
	}
	r := e.run("--desc", "redis.dev", "with a broken log")
	os.Remove(log)
	os.Rename(log+".keep", log)
	var warn []string
	for _, l := range lines(r.stderr) {
		if has(l, msg.NodeAuditWrite) {
			warn = append(warn, l)
		}
	}
	c.ok("N.A12", r.status == 0 && len(warn) == 1 && hasArgs(warn[0], msg.NodeAuditWrite, "symlink") && !strings.Contains(warn[0], "/") &&
		!strings.Contains(r.stderr, "elsewhere-zq7") && !exists(filepath.Join(e.root, "elsewhere-zq7")),
		"audit write fails: exit as without it, one warning with a fixed text and the kind, no path", r)
}

// Review R3-B4: recording never asks for a passphrase. With the passphrase
// backend under a terminal (the passphrase is typed in, so a prompt would be
// answered and show up), a run that fails before the command reads a value
// asks nothing; a run that needs the key asks once (the command's own check).
func Test_Nodes_AuditPassphrase(t *testing.T) {
	if _, err := exec.LookPath("script"); err != nil {
		t.Skip("script(1) not available")
	}
	c := checker{t}
	pbin := filepath.Join(scratch, "nodes-pw-path")
	os.MkdirAll(pbin, 0o700)
	bash, _ := exec.LookPath("bash")
	os.Symlink(bash, filepath.Join(pbin, "bash"))
	root := filepath.Join(scratch, "nodes-audit-pw")
	os.RemoveAll(root)
	os.MkdirAll(filepath.Join(root, "env"), 0o700)
	e := &e2e{t: t, c: c, root: root, envDir: filepath.Join(root, "env"),
		env: with(baseEnv(t), "GSEAL_STORE="+root, "PATH="+pbin), backend: "passphrase"}
	const sp = "nodes store passphrase"
	if r := e.tty(sp+"\n"+sp+"\n", "--init", "--backend", "passphrase"); r.status != 0 {
		t.Fatal(r)
	}
	e.write(e.imp("redis.ini"), nodeFixture)
	if r := e.tty(sp+"\n", "--import", "redis"); r.status != 0 {
		t.Fatal(r)
	}
	// The lock held by another holder (this test).
	lf, err := os.OpenFile(e.file(".lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	r := e.ttyE([]string{"GSEAL_LOCK_WAIT_MS=200"}, sp+"\n", "--remove", "redis.dev")
	took := time.Since(start)
	syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	lf.Close()
	m := lastRec(t, e)
	c.ok("N.A11", r.status == 1 && has(r.stdout, msg.LockBusy) && count(r.stdout, msg.PromptStorePass) == 0 && took < 20*time.Second &&
		m != nil && m["error"] == string(msg.LockBusy) && auditNamesOf(m) == "",
		"lock busy: recorded and returned without asking for the passphrase", r, m)
	for _, s := range []struct {
		args    []string
		exit    int
		prompts int
		errID   msg.ID
		names   string
	}{
		{[]string{"--remove", "redis.nope"}, 1, 0, msg.NodeMissing, ""},
		{[]string{"--desc", "redis.dev", "A = b"}, 1, 0, msg.DescAssign, ""}, // refused before the file is read: only counted
		{[]string{"--desc", "redis", "file doc"}, 0, 1, "", "redis"},
	} {
		r := e.tty(sp+"\n", s.args...)
		m := lastRec(t, e)
		errV, _ := m["error"].(string)
		c.ok("N.A11", r.status == s.exit && count(r.stdout, msg.PromptStorePass) == s.prompts && m != nil && errV == string(s.errID) && auditNamesOf(m) == s.names,
			strings.Join(s.args, " ")+": the record adds no passphrase prompt", r, m)
	}
}

// runWithin runs the test binary and kills it after d; ok is false then.
func (e *e2e) runWithin(d time.Duration, extra []string, args ...string) (r res, ok bool) {
	c := e.command(extra, args...)
	var o, er bytes.Buffer
	c.Stdout, c.Stderr = &o, &er
	if err := c.Start(); err != nil {
		e.t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case err := <-done:
		return finish(err, &o, &er), true
	case <-time.After(d):
		c.Process.Kill()
		<-done
		return res{status: -1, stdout: o.String(), stderr: er.String()}, false
	}
}

// Review R4-B3: special files in env/. A FIFO with no writer never blocks a
// node command (with the audit on, under the lock): the audit and the
// command read only regular files, opened without blocking. A symbolic link
// is followed as by the rest of the store; a link to a device is refused.
func Test_Nodes_SpecialFiles(t *testing.T) {
	e, _ := nodesFixtureStore(t, "nodes-special")
	c := e.c
	if err := syscall.Mkfifo(e.file("pipe.ini"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(e.root, "outside.ini")
	e.write(outside, "[n]\nHOST = linked.invalid\n")
	if err := os.Symlink(outside, e.file("link.ini")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", e.file("devnull.ini")); err != nil {
		t.Fatal(err)
	}
	// (Not e.snapshot: that would read the FIFO in this process.)
	files := func() string { return e.store("redis.ini") + "\x00" + e.store("other.ini") + "\x00" + read(outside) }
	before := files()
	fault := []string{"GSEAL_FAULT=before-commit"}
	for _, s := range []struct {
		extra   []string
		args    []string
		errID   msg.ID
		names   string
		unknown float64
	}{
		{nil, []string{"--desc", "pipe.n", "A = b"}, msg.DescAssign, "", 1},
		{nil, []string{"--desc", "pipe.n", "doc"}, msg.NodeNotRegular, "", 1},
		{nil, []string{"--desc", "pipe", "doc"}, msg.NodeNotRegular, "", 1},
		{nil, []string{"--remove", "pipe.n"}, msg.NodeNotRegular, "", 1},
		{nil, []string{"--rename", "pipe.n", "m"}, msg.NodeNotRegular, "", 2},
		{nil, []string{"--rename", "redis.dev", "staging"}, msg.NodeLoadFailed, "redis.dev", 1}, // the clash check meets pipe.ini
		{nil, []string{"--remove", "devnull.n"}, msg.NodeNotRegular, "", 1},
		{fault, []string{"--remove", "link.n"}, msg.FaultAt, "link.n", 0}, // a link to a regular file is followed
	} {
		r, ok := e.runWithin(10*time.Second, s.extra, s.args...)
		m := lastRec(t, e)
		errV, _ := m["error"].(string)
		unk, _ := m["unknownNames"].(float64)
		c.ok("N.A13", ok && r.status == 1 && has(r.stderr, s.errID) && m != nil && m["op"] == s.args[0] && errV == string(s.errID) &&
			auditNamesOf(m) == s.names && unk == s.unknown && read(e.file(".lock")) == "",
			strings.Join(s.args, " ")+": returns within 10 s, lock released, recorded", r, m)
	}
	c.ok("N.A13", files() == before, "(nothing changed in the store)")
	// The lock is free again: a normal command runs.
	os.Remove(e.file("pipe.ini"))
	os.Remove(e.file("link.ini"))
	os.Remove(e.file("devnull.ini"))
	r, ok := e.runWithin(10*time.Second, nil, "--desc", "redis.prod", "after the FIFO")
	c.ok("N.A13", ok && r.status == 0, "(afterwards the next command takes the lock and runs)", r)
}

// Review R5-B1 at the real bound (16 MiB, the same constant for reading and
// writing): a file of exactly 16 MiB can be read and changed; a rename or a
// description that would make it larger is refused (exit 1,
// node-result-too-large) with the file unchanged and no backup; afterwards
// an unrelated rename succeeds; a successful rename records the new name.
// The file is written in one go (one comment line pads it); every run has a
// time limit. The smaller bound and more cases: TestCommitLimit.
func Test_Nodes_SizeLimit(t *testing.T) {
	e := newE2E(t, "nodes-size")
	c := e.c
	if r := e.run("--init"); r.status != 0 {
		t.Fatal(r)
	}
	const limit = 16 << 20
	// Padded with 64-byte comment lines (one huge line is much slower to
	// parse), the last one shortened to hit n exactly.
	sized := func(sec string, n int) string {
		head := "[" + sec + "]\nK = v\n"
		line := "; " + strings.Repeat("x", 61) + "\n"
		rest := n - len(head)
		pad := strings.Repeat(line, rest/len(line))
		if r := rest % len(line); r > 0 {
			if r < 3 { // a line needs "; " and its newline
				pad = pad[:len(pad)-len(line)]
				r += len(line)
			}
			pad += "; " + strings.Repeat("x", r-3) + "\n"
		}
		return head + pad
	}
	large := sized("n", limit)
	e.write(e.file("large.ini"), large)
	e.write(e.file("ordinary.ini"), "[m]\nHOST = h\n")
	start := time.Now()
	// (--desc is refused the same way; it parses the file more often and
	// takes longer, so it is covered by TestCommitLimit with a small bound.)
	for _, args := range [][]string{{"--rename", "large.n", "longer"}} {
		r, ok := e.runWithin(60*time.Second, nil, args...)
		m := lastRec(t, e)
		c.ok("N.L1", ok && r.status == 1 && has(r.stderr, msg.NodeResultTooLarge) && e.store("large.ini") == large &&
			len(withPrefix(names(e.file(".backup")), "large.ini.")) == 0 && m != nil && m["error"] == string(msg.NodeResultTooLarge),
			strings.Join(args, " ")+": the file would exceed 16 MiB: refused (exit 1, node-result-too-large), file unchanged, no backup", r, m)
	}
	r, ok := e.runWithin(60*time.Second, nil, "--rename", "ordinary.m", "final")
	m := lastRec(t, e)
	c.ok("N.L2", ok && r.status == 0 && auditNamesOf(m) == "ordinary.m,ordinary.final",
		"afterwards an unrelated rename succeeds (its clash check reads the 16 MiB file)", r, m)
	r, ok = e.runWithin(60*time.Second, nil, "--rename", "large.n", "q")
	m = lastRec(t, e)
	st := e.store("large.ini")
	c.ok("N.L3", ok && r.status == 0 && len(st) == limit && strings.HasPrefix(st, "[q]\n") && auditNamesOf(m) == "large.n,large.q",
		"a rename that keeps the file at exactly 16 MiB succeeds; the record names the new node (the audit read the written file back)", r, m)
	t.Logf("N.L1-L3 took %v", time.Since(start))
}

func Test_Nodes_Consistency(t *testing.T) {
	e, bundles := nodesFixtureStore(t, "nodes-consistency")
	c := e.c
	snap := e.snapshot()
	cmds := [][]string{{"--remove", "redis.dev"}, {"--rename", "redis.dev", "staging"}, {"--desc", "redis.dev", "new text"}}
	for _, a := range cmds {
		r := e.runE([]string{"GSEAL_FAULT=before-commit"}, a...)
		c.ok("N.C1", r.status == 1 && hasArgs(r.stderr, msg.FaultAt, "before-commit") && same(e.snapshot(), snap) && e.noTemps(),
			a[0]+" failing before the commit: exit 1, store unchanged", r)
		r = e.runE([]string{"GSEAL_CRASH=before-commit"}, a...)
		c.ok("N.C2", r.signal == "SIGKILL" && same(e.snapshot(), snap), a[0]+" killed before the commit: store unchanged", r)
	}
	// The lock: a command waits for another holder and gives up after the wait.
	// (The killed runs above left holder info in the lock file; a normal
	// run clears it, so the wait below sees the new holder.)
	if r := e.run("--desc", "redis.prod", "Production"); r.status != 0 || read(e.file(".lock")) != "" {
		t.Fatal(r)
	}
	hold := e.async([]string{"GSEAL_HOLD_MS=1500"}, "--desc", "redis.prod", "held")
	waitFor(t, func() bool { return read(e.file(".lock")) != "" })
	r := e.runE([]string{"GSEAL_LOCK_WAIT_MS=200"}, "--rename", "redis.dev", "staging")
	c.ok("N.C3", r.status == 1 && has(r.stderr, msg.LockBusy) && strings.Contains(e.store("redis.ini"), "[dev]"), "lock held by another command: refused after the wait", r)
	if h := <-hold; h.status != 0 {
		t.Fatal(h)
	}
	snap = e.snapshot()
	// A pending import file of the same file: refused (it would bring the old node back).
	e.run("--export", "redis")
	for _, a := range cmds {
		r := e.run(a...)
		c.ok("N.C4", r.status == 1 && has(r.stderr, msg.NodePending) && same(e.snapshot(), snap), a[0]+" refused while an import file is waiting", r)
	}
	os.Remove(e.imp("redis.ini"))

	// An interrupted journaled operation is completed by the next node command (exit 0 after it).
	cfg := filepath.Join(e.root, "config.ini")
	write(t, cfg, "[encrypt]\nkeys =\n")
	e.env = with(e.env, "GSEAL_CONFIG="+cfg)
	e.runE([]string{"GSEAL_CRASH=swap-in"}, "--apply-policy")
	c.ok("N.C5", exists(e.file(".swap-journal.json")), "(crash in the middle of apply-policy leaves the journal)")
	r = e.run("--rename", "redis.dev", "staging")
	c.ok("N.C5", r.status == 0 && has(r.stderr, msg.RecoverDone) && !exists(e.file(".swap-journal.json")) &&
		e.sh("redis.staging", `[ "$REDIS_STAGING_HOST|$REDIS_STAGING_PSWD" = 'dev.invalid|dev-secret-111' ] && echo same`) == "same\n",
		"the next --rename completes the interrupted operation first, then renames", r)

	// Automatic backup failing after the commit: exit 3, the change itself is complete.
	var conf map[string]any
	json.Unmarshal([]byte(e.store(".backup.json")), &conf)
	e.write(filepath.Join(e.root, "not-a-dir"), "")
	conf["dir"] = filepath.Join(e.root, "not-a-dir", "bk")
	cj, _ := json.Marshal(conf)
	e.write(e.file(".backup.json"), string(cj))
	nb := bundles()
	for _, a := range [][]string{{"--desc", "redis.staging", "after"}, {"--rename", "redis.staging", "dev"}, {"--remove", "redis.prod"}} {
		r := e.run(a...)
		c.ok("N.C6", r.status == 3 && has(r.stderr, msg.ChangedPending) && has(r.stderr, msg.AutoFailed) && bundles() == nb,
			a[0]+": automatic backup failing after the commit: exit 3", r)
	}
	st := e.store("redis.ini")
	c.ok("N.C7", strings.Contains(st, "[dev]\n; @desc after") && !strings.Contains(st, "[prod]") && !strings.Contains(st, "[staging]"), "the three changes are in the store", st)
}

// waitFor polls cond for up to 5 s.
func waitFor(t *testing.T, cond func() bool) {
	for i := 0; i < 500; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting")
}
