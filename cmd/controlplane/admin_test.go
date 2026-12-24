package main

import "testing"

func TestAdminDSN(t *testing.T) {
	cases := []struct {
		production, dsn string
		ok              bool
	}{
		{"", "postgres://db/r?sslmode=verify-full", true},
		{"", "postgres://db/r?sslmode=disable", false},
		{"0", "postgres://db/r", false},
		{"false", "postgres://db/r?sslmode=disable", true},
		{"false", "", false},
	}
	for _, c := range cases {
		t.Setenv("ROOTSEAL_PRODUCTION", c.production)
		t.Setenv("DATABASE_URL", c.dsn)
		if _, err := adminDSN(); (err == nil) != c.ok {
			t.Errorf("production=%q dsn=%q: got error %v", c.production, c.dsn, err)
		}
	}
}

func TestEKVerifyStrictFromEnv(t *testing.T) {
	cases := []struct {
		production bool
		value      string
		want       bool
	}{
		{true, "", true},
		{true, "true", true},
		{true, "false", false},
		{false, "", false},
		{false, "true", true},
	}
	for _, c := range cases {
		t.Setenv("EK_VERIFY_STRICT", c.value)
		if got := ekVerifyStrictFromEnv(c.production); got != c.want {
			t.Errorf("production=%v value=%q: got %v want %v", c.production, c.value, got, c.want)
		}
	}
}
