package auditfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenWaitsOutARotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path+".1", []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		time.Sleep(50 * time.Millisecond)
		done <- os.WriteFile(path, []byte("new\n"), 0o600)
	}()
	f, err := Open(path)
	if werr := <-done; werr != nil {
		t.Fatal(werr)
	}
	if err != nil {
		t.Fatalf("a log absent only during rotation was not opened: %v", err)
	}
	f.Close()
}

func TestOpenGivesUpAtOnceWithoutRotatedFiles(t *testing.T) {
	start := time.Now()
	_, err := Open(filepath.Join(t.TempDir(), "audit.log"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v, want not found", err)
	}
	if took := time.Since(start); took > RotationWait/2 {
		t.Errorf("waited %v for a log that was never there", took)
	}
}
