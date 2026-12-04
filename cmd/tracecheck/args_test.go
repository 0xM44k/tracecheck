package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRefusedRunsLeaveTheOldReportAlone(t *testing.T) {
	out := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(out, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--format", "yaml", "--out", out},
		{"--only", "no-such-check", "--out", out},
		{"full", "--out", out},
	} {
		if code := cmdVerify(args); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
		if b, _ := os.ReadFile(out); string(b) != "previous" {
			t.Errorf("%v: report was replaced", args)
		}
	}
}

func TestUnknownAndAboveLevelIDsAreRefused(t *testing.T) {
	good := "lin-exec-shell"
	full := "lin-persist-cron"
	if runtime.GOOS == "windows" {
		good, full = "win-exec-cmd", "win-persist-service"
	}
	if code := cmdVerify([]string{"--dry-run", "--only", good}); code != 0 {
		t.Errorf("valid ID refused: %d", code)
	}
	for _, only := range []string{good + ",typo", good + "," + full} {
		if code := cmdVerify([]string{"--dry-run", "--only", only}); code != 2 {
			t.Errorf("--only %s: exit %d, want 2", only, code)
		}
	}
}

func TestRulesRefusesOtherJSON(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"empty.json": `{}`, "other.json": `{"results":[]}`} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if code := cmdRules([]string{"--from", p}); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
}
