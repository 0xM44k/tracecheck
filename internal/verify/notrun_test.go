package verify

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/0xM44k/tracecheck/internal/canary"
	"github.com/0xM44k/tracecheck/internal/hostcfg"
	"github.com/0xM44k/tracecheck/internal/runner"
	"github.com/0xM44k/tracecheck/internal/sink"
)

type denied struct{}

func (denied) Run(context.Context, string, ...string) ([]byte, error) {
	return nil, errors.New("fork/exec: permission denied")
}

var _ runner.Runner = denied{}

// A program that could not be started leaves nothing to find, so the check must
// not be reported as a blind spot.
func TestProgramThatNeverRanIsSkippedNotBlind(t *testing.T) {
	for goos, id := range map[string]string{"linux": "lin-exec-shell", "windows": "win-discovery-whoami"} {
		o := Options{Level: canary.Safe, Only: []string{id}, Timeout: time.Millisecond, Interval: time.Millisecond}
		env := &canary.Env{R: denied{}, TmpDir: t.TempDir()}
		rs, _ := Run(context.Background(), goos, &hostcfg.Config{OS: goos}, []sink.Sink{}, env, o)
		if len(rs) != 1 || rs[0].Status != Skipped {
			t.Errorf("%s: got %+v", id, rs)
		}
	}
}
