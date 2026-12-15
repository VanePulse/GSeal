package store

import "testing"

func TestEnvPrefix(t *testing.T) {
	for in, want := range map[string]string{"redis.dev": "REDIS_DEV_", "pay-db.dev01": "PAY_DB_DEV01_", "redis.dev_1": "REDIS_DEV_1_", "redis-dev.1": "REDIS_DEV_1_", "a.B--c": "A_B_C_"} {
		if got := EnvPrefix(in); got != want {
			t.Errorf("EnvPrefix(%q) = %q, want %q", in, got, want)
		}
	}
	if VarName("A_", "pswd") != "A_PSWD" {
		t.Error("VarName")
	}
}
