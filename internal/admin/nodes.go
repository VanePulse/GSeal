package admin

// Node commands:
//
//	--remove <file>.<node>             delete a node with its description
//	--rename <file>.<node> <new>       rename a node; encrypted values are
//	                                   re-encrypted for the new name
//	--desc <file>[.<node>] '<text>'    set (or with '' remove) the @desc of a
//	                                   file or a node
//
// Like --set they take the lock, refuse while an import file of the same file
// is waiting, check the new file text before writing (every value decrypts,
// no case clash), keep the previous file in .backup/, write atomically and
// end with one automatic backup (exit 3 if that does not complete). Each run
// is recorded in the audit log with fixed identifiers and the names of
// existing nodes only, so nothing is decrypted for it (see writeNodeAudit);
// Run records the runs that fail before the command starts (lock, recovery)
// without any name.

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/VanePulse/GSeal/internal/audit"
	"github.com/VanePulse/GSeal/internal/ini"
	"github.com/VanePulse/GSeal/internal/msg"
	"github.com/VanePulse/GSeal/internal/redact"
	"github.com/VanePulse/GSeal/internal/store"
)

var descTarget = regexp.MustCompile(`^([\w-]+)(?:\.([\w-]+))?$`)

// nodeFile reads the file of fac for a node command (under the lock).
func (a *Admin) nodeFile(fac string) (string, error) {
	if exists(a.importFile(fac)) {
		return "", msg.Errorf(msg.NodePending, fac, a.importFile(fac), fac)
	}
	text, err := a.readFacFile(fac)
	if errors.Is(err, fs.ErrNotExist) {
		return "", msg.Errorf(msg.NodeNoFile, fac)
	}
	if err != nil {
		return "", err
	}
	return text, nil
}

// maxFacFile bounds the size of a store file for the node commands: they
// read at most this much (readFacFile) and never write a larger file
// (commitFile), so every file they write they can read again. A variable
// only so tests can use a small bound.
var maxFacFile = 16 << 20

// readFacFile reads env/<fac>.ini for the node commands: the commands
// themselves, the clash check of --rename and the audit record all read
// through it. The facility name is checked as Store.Load checks it. Trust
// rule as in the rest of the store (Store.Load, doctor): a symbolic link is
// followed, and what it ends at must be a regular file; a FIFO, device,
// socket or directory is refused. The file is checked by name before it is
// opened (so a device is never opened), opened with O_NONBLOCK (so a FIFO
// cannot block the open while the lock is held), checked again on the open
// descriptor (no race with the name), and read up to maxFacFile bytes.
func (a *Admin) readFacFile(fac string) (string, error) {
	if !store.NameRe.MatchString(fac) {
		return "", msg.Errorf(msg.InvalidFacility, fac)
	}
	p := a.facFile(fac)
	st, err := os.Stat(p) // follows a link
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", msg.Errorf(msg.NodeNotRegular, fac)
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if st, err = f.Stat(); err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", msg.Errorf(msg.NodeNotRegular, fac)
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(maxFacFile)+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxFacFile {
		return "", msg.Errorf(msg.NodeTooLarge, fac, maxFacFile)
	}
	return string(b), nil
}

// commitFile checks text and replaces the file of fac with it; it returns
// the local copy of the previous file. A result larger than maxFacFile (a
// rename or a description can make the file grow) is refused first, before
// any check, backup or write: the file stays as it is.
func (a *Admin) commitFile(fac, text string) (string, error) {
	if len(text) > maxFacFile {
		return "", msg.Errorf(msg.NodeResultTooLarge, fac, len(text), maxFacFile)
	}
	if err := a.selfCheck(fac, text); err != nil {
		return "", msg.Errorf(msg.NodeCheck, err.Error())
	}
	bak, err := a.localBackup(a.facFile(fac), fac+".ini")
	if err != nil {
		return "", err
	}
	if err := faultAt("before-commit"); err != nil {
		return "", err
	}
	if err := atomicWrite(a.facFile(fac), []byte(text), false); err != nil { // <- commit point
		return "", err
	}
	return bak, nil
}

func joinText(lines []string) string {
	return strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
}

// ------------------------------------------------------------------ audit ----

func (a *Admin) cmdRemove(args []string) (int, error) {
	return a.audited("--remove", args, a.removeNode)
}

func (a *Admin) cmdRename(args []string) (int, error) {
	return a.audited("--rename", args, a.renameNode)
}

func (a *Admin) cmdDesc(args []string) (int, error) {
	return a.audited("--desc", args, a.setDesc)
}

// nodeOps: the commands whose runs are recorded in the audit log, mapped to
// the fixed name written as op (a constant, never the argument as typed).
var nodeOps = map[string]string{"--remove": "--remove", "--rename": "--rename", "--desc": "--desc"}

// audited runs a node command and records it (see writeNodeAudit). It runs
// under the lock, after any interrupted operation was completed. The names
// recorded are those of nodes (or, for --desc <file>, files) that exist
// before the run (see auditTarget, nodeExists), and for --rename the new
// name once the rename succeeded; every other name argument is only counted.
// Nothing is decrypted, so recording never asks for a passphrase.
func (a *Admin) audited(op string, args []string, run func([]string) (int, error)) (int, error) {
	started, ts := now(), isoNow()
	names, unknown := []string{}, 0
	fac := ""
	if a.auditOn() {
		unknown = nameArgs(op, args)
		if f, sec, ok := a.auditTarget(op, args); ok && a.nodeExists(f, sec) {
			names, fac = append(names, args[0]), f
			unknown--
		}
	}
	code, err := run(args)
	// The new name only once the rename succeeded (auditTarget checked it
	// is a valid name); a failed rename only counts it.
	if a.auditOn() && op == "--rename" && fac != "" && err == nil && a.nodeExists(fac, args[1]) {
		names = append(names, fac+"."+args[1])
		unknown--
	}
	a.writeNodeAudit(op, ts, started, exitOf(code, err), err, names, unknown)
	return code, err
}

// auditTarget returns the file and node (sec "" for --desc <file>) of a run
// that gets past the checks the command makes before it reads the file: the
// number of arguments, the target's form, [DEFAULT] (not a node), the new
// name of --rename (valid, not DEFAULT, not the same), the --desc text, a
// waiting import file. A run those checks refuse at once is recorded
// without reading anything: its name arguments are only counted.
func (a *Admin) auditTarget(op string, args []string) (fac, sec string, ok bool) {
	re, n := setTarget, 1
	switch op {
	case "--rename":
		n = 2
	case "--desc":
		re, n = descTarget, 2
	}
	if len(args) != n {
		return "", "", false
	}
	m := re.FindStringSubmatch(args[0])
	if m == nil || m[2] == "DEFAULT" {
		return "", "", false
	}
	switch op {
	case "--rename":
		if nw := args[1]; !store.NameRe.MatchString(nw) || nw == "DEFAULT" || nw == m[2] {
			return "", "", false
		}
	case "--desc":
		if _, _, err := descText(args[1]); err != nil {
			return "", "", false
		}
	}
	if exists(a.importFile(m[1])) {
		return "", "", false
	}
	return m[1], m[2], true
}

// nodeExists reports whether node sec of file fac exists ([DEFAULT] never
// counts as a node), or with sec "" whether the file exists. It reads the
// file through readFacFile (a regular file only, link followed, bounded,
// never blocking on a FIFO) and parses it with ini.Parse, of which only the
// section names are used; no value is decrypted. It answers false whenever
// it cannot tell: not under the lock, a file that cannot be read or is not a
// regular file.
func (a *Admin) nodeExists(fac, sec string) bool {
	if a.lock == nil || sec == "DEFAULT" {
		return false
	}
	text, err := a.readFacFile(fac)
	if err != nil {
		return false
	}
	if sec == "" {
		return true
	}
	_, ok := ini.Parse(text).Raw.Get(sec)
	return ok
}

// nameArgs is how many arguments of op are logical names (the --desc text is
// not one).
func nameArgs(op string, args []string) int {
	n := 1
	if op == "--rename" {
		n = 2
	}
	return min(n, len(args))
}

func (a *Admin) auditOn() bool { return a.Cfg != nil && a.Cfg.AuditEnabled }

// exitOf is the exit code Run reports for a command's result.
func exitOf(code int, err error) int {
	if err == nil {
		return code
	}
	var sp swapPending
	if errors.As(err, &sp) {
		return ExitSwapPending
	}
	return ExitFail
}

// writeNodeAudit appends one record for a run of a node command when the
// audit log is enabled. It is written without masking, so nothing has to be
// decrypted: op (a constant from nodeOps), cmd (op alone,
// never the arguments), the names of existing nodes the caller found (see
// audited; empty for a run that failed before it held the lock or before the
// store was known to be complete), how many name arguments were left out,
// the exit code as Run reports it, the error category (a message ID, or
// "changed-pending" for exit 3, or "error") and the time taken. No cwd, no
// --desc text, no stored value, no unconfirmed argument, no error text. A
// confirmed node name is written as it is (structural, as --list shows it),
// even when it equals a protected value: a documented exception.
func (a *Admin) writeNodeAudit(op, ts string, started time.Time, exit int, err error, names []string, unknown int) {
	a.nodeAudited = true
	if !a.auditOn() {
		return
	}
	if names == nil {
		names = []string{}
	}
	cmd := op
	rec := audit.Record{TS: ts, Op: op, Names: names, Cmd: &cmd, Exit: exit,
		MS: now().Sub(started).Milliseconds(), UnknownNames: unknown, Error: errCategory(err, exit)}
	if werr := audit.Write(a.St.Logs, rec, nil); werr != nil {
		a.warn(msg.Text(msg.NodeAuditWrite, auditWriteKind(werr)))
	}
}

// errCategory is the error field of a node record: a fixed identifier only.
func errCategory(err error, exit int) string {
	if err == nil {
		if exit == ExitCommittedIncomplete {
			return string(msg.ChangedPending)
		}
		return ""
	}
	var sp swapPending
	if errors.As(err, &sp) {
		err = sp.err
	}
	if id := msg.IDOf(err); id != "" {
		return string(id)
	}
	return "error"
}

// auditWriteKind names the kind of an audit write failure for the warning,
// without the error text (it can hold a path).
func auditWriteKind(err error) string {
	switch {
	case msg.IDOf(err) != "":
		return string(msg.IDOf(err))
	case errors.Is(err, fs.ErrPermission):
		return "permission"
	case errors.Is(err, syscall.ELOOP):
		return "symlink"
	case errors.Is(err, syscall.ENOSPC):
		return "no-space"
	case errors.Is(err, syscall.EISDIR), errors.Is(err, syscall.ENOTDIR):
		return "not-a-file"
	}
	return "io"
}

// --------------------------------------------------------------- --remove ----

func (a *Admin) removeNode(args []string) (int, error) {
	if len(args) != 1 {
		return ExitFail, msg.Errorf(msg.RemoveUsage)
	}
	m := setTarget.FindStringSubmatch(args[0])
	if m == nil {
		return ExitFail, msg.Errorf(msg.RemoveUsage)
	}
	fac, sec := m[1], m[2]
	if sec == "DEFAULT" {
		return ExitFail, msg.Errorf(msg.NodeDefault)
	}
	text, err := a.nodeFile(fac)
	if err != nil {
		return ExitFail, err
	}
	f := ini.Parse(text)
	keys, ok := f.Raw.Get(sec)
	if !ok {
		return ExitFail, msg.Errorf(msg.NodeMissing, fac, sec)
	}
	var out []string
	dropping := false
	trimBlank := func() {
		for len(out) > 0 && ini.Trim(out[len(out)-1]) == "" {
			out = out[:len(out)-1]
		}
	}
	for _, l := range splitLines(text) {
		if s := sectionLine(ini.Trim(l)); s != nil {
			if *s == sec {
				dropping = true
				trimBlank()
				continue
			}
			if dropping && len(out) > 0 {
				out = append(out, "")
			}
			dropping = false
		}
		if !dropping {
			out = append(out, l)
		}
	}
	trimBlank()
	nt := joinText(out)
	if nf := ini.Parse(nt); func() bool { _, ok := nf.Raw.Get(sec); return ok }() {
		return ExitFail, msg.Errorf(msg.NodeCheck, msg.Text(msg.NodeExists, fac, sec))
	}
	bak, err := a.commitFile(fac, nt)
	if err != nil {
		return ExitFail, err
	}
	a.say(msg.Text(msg.RemoveDone, fac, sec, keys.Len()))
	if keys.Len() > 0 {
		a.say(msg.Text(msg.RemoveKeys, strings.Join(keys.Keys(), ", ")))
	}
	if bak != "" {
		a.say(msg.Text(msg.NodeBackup, bak))
	}
	return a.afterChange(), nil
}

// --------------------------------------------------------------- --rename ----

func (a *Admin) renameNode(args []string) (int, error) {
	if len(args) != 2 {
		return ExitFail, msg.Errorf(msg.RenameUsage)
	}
	m := setTarget.FindStringSubmatch(args[0])
	if m == nil {
		return ExitFail, msg.Errorf(msg.RenameUsage)
	}
	fac, sec, nw := m[1], m[2], args[1]
	if !store.NameRe.MatchString(nw) {
		return ExitFail, msg.Errorf(msg.NodeBadName, nw)
	}
	if sec == "DEFAULT" || nw == "DEFAULT" {
		return ExitFail, msg.Errorf(msg.NodeDefault)
	}
	if nw == sec {
		return ExitFail, msg.Errorf(msg.NodeSameName, sec)
	}
	text, err := a.nodeFile(fac)
	if err != nil {
		return ExitFail, err
	}
	f := ini.Parse(text)
	if _, ok := f.Raw.Get(sec); !ok {
		return ExitFail, msg.Errorf(msg.NodeMissing, fac, sec)
	}
	if _, ok := f.Raw.Get(nw); ok {
		return ExitFail, msg.Errorf(msg.NodeExists, fac, nw)
	}
	if err := a.renameClash(fac, f, sec, nw); err != nil {
		return ExitFail, err
	}

	// Header lines renamed in place; encrypted values re-encrypted (the
	// ciphertext is bound to file, node and key). Every other line — docs,
	// @remark, comments, key order, plain values — stays as written.
	var dk []byte
	reenc := 0
	lines := splitLines(text)
	cur := ""
	for i, l := range lines {
		t := ini.Trim(l)
		if s := sectionLine(t); s != nil {
			cur = *s
			if cur == sec {
				lead := l[:len(l)-len(strings.TrimLeftFunc(l, ini.IsSpace))]
				lines[i] = lead + "[" + nw + "]"
			}
			continue
		}
		eq := strings.Index(t, "=")
		if cur != sec || t == "" || isComment(t) || eq < 0 {
			continue
		}
		key := ini.Trim(t[:eq])
		raw := ini.Trim(t[eq+1:])
		v := ini.ParseValue(raw)
		if !store.IsEnc(v) {
			continue
		}
		if dk == nil {
			if dk, err = a.St.DataKey(); err != nil {
				return ExitFail, err
			}
		}
		p, err := store.Decrypt(dk, fac, sec, key, v)
		if err != nil {
			return ExitFail, msg.Errorf(msg.DecryptFailed, fac, sec, key)
		}
		s, err := store.Encrypt(dk, fac, nw, key, p)
		if err != nil {
			return ExitFail, err
		}
		fv, ok := ini.EncodeValue(s)
		if !ok {
			return ExitFail, msg.Errorf(msg.ImpBothQuotes)
		}
		lines[i] = key + " = " + fv + splitInlineComment(raw)
		reenc++
	}
	nt := joinText(lines)

	// The renamed node must inject exactly what the old one did, with the
	// same description; the old name must be gone.
	nf := ini.Parse(nt)
	if _, ok := nf.Raw.Get(sec); ok {
		return ExitFail, msg.Errorf(msg.NodeCheck, msg.Text(msg.NodeExists, fac, sec))
	}
	before, err := a.St.Section(fac, f, sec)
	if err != nil {
		return ExitFail, err
	}
	after, err := a.St.Section(fac, nf, nw)
	if err != nil {
		return ExitFail, msg.Errorf(msg.NodeCheck, err.Error())
	}
	same := len(before) == len(after) && strings.Join(f.SecDesc[sec], "\n") == strings.Join(nf.SecDesc[nw], "\n")
	for i := 0; same && i < len(before); i++ {
		same = before[i].Key == after[i].Key && before[i].Plain == after[i].Plain && before[i].Encrypted == after[i].Encrypted
	}
	if !same {
		return ExitFail, msg.Errorf(msg.NodeCheck, fac+"."+nw)
	}
	bak, err := a.commitFile(fac, nt)
	if err != nil {
		return ExitFail, err
	}
	a.say(msg.Text(msg.RenameDone, fac, sec, fac, nw))
	a.say(msg.Text(msg.RenameVars, store.EnvPrefix(fac+"."+sec), store.EnvPrefix(fac+"."+nw)))
	if reenc > 0 {
		a.say(msg.Text(msg.RenameReEnc, reenc))
	}
	if bak != "" {
		a.say(msg.Text(msg.NodeBackup, bak))
	}
	return a.afterChange(), nil
}

// renameClash refuses a new name whose variables could not be injected or
// would collide (after upper-casing and replacing other characters by _)
// with those of any other logical name in the store.
func (a *Admin) renameClash(fac string, f *ini.File, sec, nw string) error {
	name := fac + "." + nw
	prefix := store.EnvPrefix(name)
	keys, _ := f.Merged.Get(sec)
	vars := map[string]bool{}
	for _, k := range keys.Keys() {
		vn := store.VarName(prefix, k)
		if !store.EnvName.MatchString(vn) {
			return msg.Errorf(msg.NodeBadVar, name, k, vn)
		}
		if r := store.ReservedEnv.FindString(vn); r != "" {
			return msg.Errorf(msg.NodeReserved, name, vn, r)
		}
		vars[vn] = true
	}
	facs, err := a.St.Facilities()
	if err != nil {
		return err
	}
	for _, other := range facs {
		of := f
		if other != fac {
			// Not St.Load (which treats any read error as a missing file):
			// a file that cannot be read (also an invalid facility name, as
			// St.Load refuses it, or not a regular file) cannot be checked,
			// so the rename is refused; only a file gone since the listing
			// is skipped.
			text, err := a.readFacFile(other)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return msg.Errorf(msg.NodeLoadFailed, other, err.Error())
			}
			of = ini.Parse(text)
		}
		for _, s := range of.Merged.Names() {
			if other == fac && s == sec {
				continue
			}
			on := other + "." + s
			op := store.EnvPrefix(on)
			if op == prefix {
				return msg.Errorf(msg.NodeClashName, name, prefix, on)
			}
			m, _ := of.Merged.Get(s)
			for _, k := range m.Keys() {
				if vn := store.VarName(op, k); vars[vn] {
					return msg.Errorf(msg.NodeClashVar, vn, name, on)
				}
			}
		}
	}
	return nil
}

// ----------------------------------------------------------------- --desc ----

// descText checks the text of --desc and returns its lines. The raw input
// is checked first, before anything is trimmed: a control character (Tab
// excepted), CR, U+2028 / U+2029 or BOM anywhere refuses it, and input that is
// not empty but holds nothing visible (only white space, blank lines or
// invisible format characters such as U+200B; see visible) is
// refused rather than read as an empty argument (which removes the
// description). Then
// leading and trailing blank lines are dropped, trailing white space and the
// first line's leading white space trimmed. Line numbers in errors count
// lines of the input as given; skip is the number of leading input lines
// dropped (line i of the result is input line skip+i+1).
func descText(text string) (lines []string, skip int, err error) {
	raw := strings.Split(text, "\n")
	for i, l := range raw {
		for _, r := range l {
			if (unicode.IsControl(r) && r != '\t') || r == '\u2028' || r == '\u2029' || r == '\uFEFF' {
				return nil, 0, msg.Errorf(msg.DescControl, i+1)
			}
		}
	}
	if text == "" {
		return nil, 0, nil
	}
	first, last := 0, len(raw)
	for first < last && ini.Trim(raw[first]) == "" {
		first++
	}
	for last > first && ini.Trim(raw[last-1]) == "" {
		last--
	}
	if first == last || !strings.ContainsFunc(text, visible) {
		return nil, 0, msg.Errorf(msg.DescBlank)
	}
	for _, l := range raw[first:last] {
		lines = append(lines, ini.TrimEnd(l))
	}
	lines[0] = strings.TrimLeftFunc(lines[0], ini.IsSpace)
	for i, l := range lines {
		n := first + i + 1
		if _, tag := ini.Tag(ini.Trim("; " + strings.TrimLeftFunc(l, ini.IsSpace))); tag {
			return nil, 0, msg.Errorf(msg.DescTagLine, n)
		}
		if ini.CommentedAssign.MatchString(ini.Trim("; " + l)) {
			return nil, 0, msg.Errorf(msg.DescAssign, n)
		}
	}
	return lines, first, nil
}

// visible: a character that shows as something — a letter, digit,
// punctuation or symbol. White space (any kind), format characters (U+200B,
// U+2060, ...: category Cf), lone combining marks and the blank fillers that
// are classed as letters or symbols (Hangul fillers, braille blank) do not.
// Format characters stay allowed inside text that has visible content.
func visible(r rune) bool {
	switch r {
	case 0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800: // Hangul fillers, braille blank
		return false
	}
	return unicode.In(r, unicode.L, unicode.N, unicode.P, unicode.S)
}

// descSecret reports whether doc text contains a secret by the rules --list
// masks with (secrets of every file, as whole tokens; encrypted values
// wherever they occur). It reports a match, not a change: a secret that reads
// like the mask itself is still found. An error means a value could not be
// decrypted, so the text cannot be checked.
func (a *Admin) descSecret(fac, text string) (func(string) bool, error) {
	facs, err := a.St.Facilities()
	if err != nil {
		return nil, err
	}
	var secret, encrypted []string
	for _, other := range facs {
		f := ini.Parse(text)
		if other != fac {
			if f, err = a.St.Load(other); err != nil {
				return nil, err
			}
			if f == nil {
				continue
			}
		}
		vals, err := a.St.DecryptRaw(other, f)
		if err != nil {
			return nil, err
		}
		for _, sec := range vals.Names {
			for _, kv := range vals.Sec[sec] {
				if a.Plain.Redacted(kv.Key, kv.Encrypted) {
					secret = append(secret, kv.Plain)
					if kv.Encrypted {
						encrypted = append(encrypted, kv.Plain)
					}
				}
			}
		}
	}
	patterns, forced := redact.Patterns(secret), redact.Patterns(encrypted)
	return func(s string) bool { return redact.WordsMatch(s, patterns, forced) }, nil
}

func (a *Admin) setDesc(args []string) (int, error) {
	if len(args) != 2 {
		return ExitFail, msg.Errorf(msg.DescUsage)
	}
	m := descTarget.FindStringSubmatch(args[0])
	if m == nil {
		return ExitFail, msg.Errorf(msg.DescUsage)
	}
	fac, sec := m[1], m[2]
	if sec == "DEFAULT" {
		return ExitFail, msg.Errorf(msg.NodeDefault)
	}
	want, skip, err := descText(args[1])
	if err != nil {
		return ExitFail, err
	}
	text, err := a.nodeFile(fac)
	if err != nil {
		return ExitFail, err
	}
	f := ini.Parse(text)
	label := msg.Text(msg.DescFileDoc, fac)
	if sec != "" {
		if _, ok := f.Raw.Get(sec); !ok {
			return ExitFail, msg.Errorf(msg.NodeMissing, fac, sec)
		}
		label = fac + "." + sec
	}
	if len(want) > 0 {
		secret, err := a.descSecret(fac, text)
		if err != nil {
			return ExitFail, msg.Errorf(msg.DescNoCheck, err.Error())
		}
		for i, l := range want { // --list masks line by line
			if secret(l) {
				return ExitFail, msg.Errorf(msg.DescSecret, skip+i+1)
			}
		}
	}

	// Remove every @desc block of the scope (the lines Parse reads as its
	// text; commented-out assignments inside stay where they are) and put
	// the new block where the first one was: right after the node's header
	// or at the top of the file if there was none.
	lines := splitLines(text)
	inScope := func(cur string, in bool) bool {
		if sec == "" {
			return !in || cur == "DEFAULT"
		}
		return in && cur == sec
	}
	drop := make([]bool, len(lines))
	at := -1
	cur, in, block := "", false, ""
	for i, l := range lines {
		t := ini.Trim(l)
		if tag, ok := ini.Tag(t); ok {
			block = tag
			if tag == "desc" && inScope(cur, in) {
				drop[i] = true
				if at < 0 {
					at = i
				}
			}
			continue
		}
		if isComment(t) {
			if block == "desc" && inScope(cur, in) && !ini.CommentedAssign.MatchString(t) {
				drop[i] = true
			}
			continue
		}
		block = ""
		if s := sectionLine(t); s != nil {
			cur, in = *s, true
			if sec != "" && cur == sec && at < 0 {
				at = i + 1
			}
		}
	}
	if at < 0 {
		at = 0
	}
	var nb []string
	for i, l := range want {
		switch {
		case i == 0:
			nb = append(nb, "; @desc "+l)
		case l == "":
			nb = append(nb, ";")
		default:
			nb = append(nb, "; "+l)
		}
	}
	var out []string
	end := -1 // index in out just after the new block
	for i, l := range lines {
		if i == at {
			out = append(out, nb...)
			end = len(out)
		}
		if !drop[i] {
			out = append(out, l)
		}
	}
	if end < 0 {
		out = append(out, nb...)
		end = len(out)
	}
	// Keep the new block from running into what follows: an untagged comment
	// right after it would be read as part of it; at the top of the file a
	// blank line separates it from the rest.
	if len(nb) > 0 && end < len(out) {
		t := ini.Trim(out[end])
		_, tag := ini.Tag(t)
		if (isComment(t) && !tag && !ini.CommentedAssign.MatchString(t)) || (sec == "" && t != "") {
			out = append(out[:end], append([]string{""}, out[end:]...)...)
		}
	}
	cur0 := f.Desc
	if sec != "" {
		cur0 = f.SecDesc[sec]
	}
	if strings.Join(cur0, "\n") == strings.Join(want, "\n") {
		a.say(msg.Text(msg.DescNoChange, label))
		return ExitOK, nil
	}
	nt := joinText(out)

	// What --list will show must be exactly the new text, and nothing else in
	// the file may change meaning.
	nf := ini.Parse(nt)
	got := nf.Desc
	if sec != "" {
		got = nf.SecDesc[sec]
	}
	ok := strings.Join(got, "\n") == strings.Join(want, "\n") && nf.Encrypt == f.Encrypt && nf.HasEncrypt == f.HasEncrypt
	if sec != "" {
		ok = ok && strings.Join(nf.Desc, "\n") == strings.Join(f.Desc, "\n")
	}
	ok = ok && sameValues(f, nf)
	for _, n := range f.Merged.Names() {
		if n != sec {
			ok = ok && strings.Join(f.SecDesc[n], "\n") == strings.Join(nf.SecDesc[n], "\n")
		}
	}
	if !ok {
		return ExitFail, msg.Errorf(msg.NodeCheck, label)
	}
	bak, err := a.commitFile(fac, nt)
	if err != nil {
		return ExitFail, err
	}
	if len(want) == 0 {
		a.say(msg.Text(msg.DescCleared, label))
	} else {
		a.say(msg.Text(msg.DescDone, label, len(want)))
		for _, l := range want {
			a.say(strings.TrimRight(msg.Text(msg.DescLine, l), " "))
		}
	}
	if bak != "" {
		a.say(msg.Text(msg.NodeBackup, bak))
	}
	return a.afterChange(), nil
}

// sameValues: both files hold the same sections, keys and stored values in
// the same order.
func sameValues(x, y *ini.File) bool {
	xn, yn := x.Raw.Names(), y.Raw.Names()
	if strings.Join(xn, "\x00") != strings.Join(yn, "\x00") {
		return false
	}
	for _, s := range xn {
		xm, _ := x.Raw.Get(s)
		ym, _ := y.Raw.Get(s)
		xk, yk := xm.Keys(), ym.Keys()
		if strings.Join(xk, "\x00") != strings.Join(yk, "\x00") {
			return false
		}
		for _, k := range xk {
			a, _ := xm.Get(k)
			b, _ := ym.Get(k)
			if a != b {
				return false
			}
		}
	}
	return true
}
