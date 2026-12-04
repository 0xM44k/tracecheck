package watch

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDeploy_CreatesAndRemovesDecoys(t *testing.T) {
	dir := t.TempDir()
	paths, err := Deploy(dir)
	if err != nil || len(paths) != len(decoys) {
		t.Fatalf("paths=%v err=%v", paths, err)
	}
	Remove(paths)
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestDeploy_FailureLeavesNothingNewAndKeepsUserFiles(t *testing.T) {
	dir := t.TempDir()
	mine := filepath.Join(dir, decoys[2].Name)
	if err := os.WriteFile(mine, []byte("my real file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Deploy(dir); err == nil {
		t.Fatal("expected refusal to overwrite a user file")
	}
	left, _ := os.ReadDir(dir)
	if len(left) != 1 || left[0].Name() != decoys[2].Name {
		t.Errorf("left behind: %v", left)
	}
	if b, _ := os.ReadFile(mine); string(b) != "my real file" {
		t.Error("user file was changed")
	}
}

func TestProtectedProcesses(t *testing.T) {
	table := parseProcessTable("4,0\r\n100,4\r\n200,100\r\n300,200\r\n999,4\r\njunk\r\n")
	got := withAncestors(table, 300)
	for _, p := range []int{300, 200, 100, 4} {
		if !got[p] {
			t.Errorf("%d should be protected", p)
		}
	}
	if got[999] {
		t.Error("unrelated process protected")
	}
	if len(withAncestors(map[int]int{1: 2, 2: 1}, 1)) != 2 {
		t.Error("a parent cycle must terminate")
	}
}

func TestAllowedNames(t *testing.T) {
	if !allowedNames("linux", []string{"very-long-backup-agent"})["very-long-backu"] {
		t.Error("linux names are truncated to 15 bytes")
	}
	w := allowedNames("windows", []string{"Backup", "scan.exe"})
	if !w["backup.exe"] || !w["scan.exe"] || w["scan.exe.exe"] {
		t.Errorf("windows names = %v", w)
	}
}
