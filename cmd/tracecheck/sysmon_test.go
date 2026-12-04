package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func output(t *testing.T, run func() int) (int, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	code := run()
	os.Stdout = old
	w.Close()
	return code, <-done
}

func TestSysmonCommand(t *testing.T) {
	config := filepath.Join(t.TempDir(), "sysmon.xml")
	os.WriteFile(config, []byte(`<Sysmon schemaversion="4.90"><EventFiltering><NetworkConnect onmatch="include"/></EventFiltering></Sysmon>`), 0o600)

	code, text := output(t, func() int { return cmdSysmon([]string{"--config", config}) })
	if code != 0 || !strings.Contains(text, "win-net-connect") || strings.Contains(text, "win-account-create") {
		t.Fatalf("%d\n%s", code, text)
	}
	code, text = output(t, func() int {
		return cmdSysmon([]string{"--config", config, "--only", "win-exec-cmd", "--format", "json", "--fail-on-unlogged"})
	})
	if code != 0 || !strings.Contains(text, `"logged": "yes"`) {
		t.Fatalf("%d\n%s", code, text)
	}
	code, _ = output(t, func() int {
		return cmdSysmon([]string{"--config", config, "--only", "win-net-connect", "--fail-on-unlogged"})
	})
	if code != 1 {
		t.Fatalf("an unlogged check gave exit %d", code)
	}
	for _, args := range [][]string{
		{}, {"--config", config + ".missing"}, {"--config", config, "--only", "win-account-create"},
		{"--config", config, "--only", "nothing"}, {"--config", config, "--format", "xml"},
	} {
		if code, _ := output(t, func() int { return cmdSysmon(args) }); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if _, err := hostSysmon(config, "linux"); err == nil {
		t.Error("a Windows file was accepted for a Linux host")
	}
}
