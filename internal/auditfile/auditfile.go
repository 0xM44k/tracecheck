// Package auditfile opens auditd's log, which other code both searches and
// reports on.
package auditfile

import (
	"errors"
	"io/fs"
	"os"
	"time"
)

// RotationWait is how long Open waits for a log that is being rotated.
const RotationWait = time.Second

// Open opens an audit log for reading. While auditd rotates, the log is briefly
// absent: it has been renamed to path.1 and its replacement is not there yet.
// Giving up at that instant would treat a host that records as one that does
// not, so Open waits for the replacement when a rotated file shows there is one
// to wait for.
func Open(path string) (*os.File, error) {
	deadline := time.Now().Add(RotationWait)
	for {
		f, err := os.Open(path)
		if !errors.Is(err, fs.ErrNotExist) || time.Now().After(deadline) {
			return f, err
		}
		if _, rotated := os.Stat(path + ".1"); rotated != nil {
			return f, err // nothing was rotated, so the log is simply not there
		}
		time.Sleep(5 * time.Millisecond)
	}
}
