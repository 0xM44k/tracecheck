package watch

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProtectionNeverSignalsUnknownInitOrAncestors(t *testing.T) {
	ancestors := map[int]bool{40: true}
	for _, pid := range []int{-1, 0, 1, 40} {
		if protection(pid, ancestors) == "" {
			t.Errorf("process %d must not be signalled", pid)
		}
	}
	if why := protection(4242, ancestors); why != "" {
		t.Errorf("ordinary process protected: %s", why)
	}
}

func TestDeployRefusesLinksAndAlteredFiles(t *testing.T) {
	target := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(target, []byte("mentions tracecheck decoy, but is mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, plant := range map[string]func(p string) error{
		"symlink": func(p string) error { return os.Symlink(target, p) },
		"altered": func(p string) error { return os.WriteFile(p, []byte("# tracecheck decoy\nreal=value\n"), 0o600) },
	} {
		dir := t.TempDir()
		if err := plant(filepath.Join(dir, decoys[0].Name)); err != nil {
			t.Fatal(err)
		}
		if paths, err := Deploy(dir); err == nil {
			t.Errorf("%s: accepted as our decoy: %v", name, paths)
		}
	}
	if b, err := os.ReadFile(target); err != nil || len(b) == 0 {
		t.Fatalf("target was touched: %v", err)
	}
}

func TestDeployReusesItsOwnDecoysAndRemoveLeavesLinks(t *testing.T) {
	dir := t.TempDir()
	first, err := Deploy(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := Deploy(dir); err != nil || len(again) != len(first) {
		t.Fatalf("second deploy: %v %v", again, err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(first[0], link); err != nil {
		t.Fatal(err)
	}
	Remove([]string{link})
	if _, err := os.Lstat(link); err != nil {
		t.Error("Remove deleted a link it did not create")
	}
}
