package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readLines(t *testing.T, dir string) []map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not JSON: %q", l)
		}
		out = append(out, m)
	}
	return out
}

// A management record carries op and leaves shell out; an injection record
// is written exactly as before (shell present, no op).
func TestRecordOp(t *testing.T) {
	dir := t.TempDir()
	cmd := "--rename"
	if err := Write(dir, Record{TS: "t", Op: "--rename", Names: []string{"redis.dev", "redis.staging"}, Cmd: &cmd, Exit: 0, MS: 3}, nil); err != nil {
		t.Fatal(err)
	}
	inj := "echo x"
	if err := Write(dir, Record{TS: "t", Names: []string{"redis.dev"}, Shell: "bash", Cmd: &inj, Cwd: "/w"}, nil); err != nil {
		t.Fatal(err)
	}
	recs := readLines(t, dir)
	if len(recs) != 2 {
		t.Fatalf("records: %d", len(recs))
	}
	if recs[0]["op"] != "--rename" || recs[0]["cmd"] != cmd || recs[0]["exit"] != float64(0) || recs[0]["cwd"] != "" {
		t.Errorf("management record: %v", recs[0])
	}
	if _, ok := recs[0]["shell"]; ok {
		t.Errorf("management record has a shell: %v", recs[0])
	}
	if _, ok := recs[1]["op"]; ok || recs[1]["shell"] != "bash" {
		t.Errorf("injection record changed: %v", recs[1])
	}
	if st, err := os.Stat(filepath.Join(dir, "audit.log")); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("mode: %v %v", st, err)
	}
}

// Masking still applies to every string of a management record.
func TestRecordOpMasked(t *testing.T) {
	dir := t.TempDir()
	cmd := "--desc x.y"
	if err := Write(dir, Record{TS: "t", Op: "--desc", Names: []string{"x.y"}, Cmd: &cmd, Cwd: "/tmp/hunter2-dir", Error: "e"}, []string{"hunter2"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "audit.log"))
	if strings.Contains(string(b), "hunter2") {
		t.Errorf("value in the log: %s", b)
	}
}
