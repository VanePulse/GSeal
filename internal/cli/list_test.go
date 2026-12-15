package cli

import (
	"reflect"
	"testing"
)

func TestIsPattern(t *testing.T) {
	for in, want := range map[string]bool{
		"":            false,
		"ssh":         false,
		"ssh.office1": false,
		"ssh.office*": true,
		"ssh.offic?1": true,
		"*.dayend_*":  true,
		"a[b].c":      false,
	} {
		if got := isPattern(in); got != want {
			t.Errorf("isPattern(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestMatchNames(t *testing.T) {
	names := []string{
		"ssh.office1", "ssh.office2", "ssh.home", "ssh.dev_uat", "ssh.uat",
		"db.dayend_a", "db.dayend_b", "redis.dayend_x", "redis.uat",
	}
	for _, c := range []struct {
		pattern string
		want    []string
	}{
		{"ssh.office*", []string{"ssh.office1", "ssh.office2"}},
		{"*.dayend_*", []string{"db.dayend_a", "db.dayend_b", "redis.dayend_x"}},
		{"ssh.*uat*", []string{"ssh.dev_uat", "ssh.uat"}},
		{"ssh.office?", []string{"ssh.office1", "ssh.office2"}},
		{"*uat", []string{"ssh.dev_uat", "ssh.uat", "redis.uat"}}, // * spans the '.'
		{"ssh*", []string{"ssh.office1", "ssh.office2", "ssh.home", "ssh.dev_uat", "ssh.uat"}},
		{"*", names},
		{"ssh.office", nil}, // whole name must match
		{"nope.*", nil},     // no match
		{"ssh.[*", nil},     // malformed pattern matches nothing
	} {
		if got := matchNames(c.pattern, names); !reflect.DeepEqual(got, c.want) {
			t.Errorf("matchNames(%q) = %v, want %v", c.pattern, got, c.want)
		}
	}
}
