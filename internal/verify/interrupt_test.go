package verify

import (
	"context"
	"testing"

	"github.com/0xM44k/tracecheck/internal/canary"
	"github.com/0xM44k/tracecheck/internal/hostcfg"
	"github.com/0xM44k/tracecheck/internal/match"
	"github.com/0xM44k/tracecheck/internal/runner"
	"github.com/0xM44k/tracecheck/internal/sink"
)

// An interrupted check says nothing about the host. Reporting it as blind
// would make monitor record a regression that never happened.
func TestRunOne_InterruptedIsSkippedNotBlind(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c := testCanary("int", func(_ context.Context, _ *canary.Env, nonce string) (match.Spec, func() error, error) {
		cancel()
		return match.Spec{Needles: []string{nonce}}, nil, nil
	})
	s := &fakeSink{name: "fake", available: true}
	r := runOne(ctx, c, &hostcfg.Config{}, []sink.Sink{s}, &canary.Env{}, Options{})
	if r.Status != Skipped {
		t.Fatalf("status = %v (%s), want skipped", r.Status, r.Detail)
	}
}

func TestRun_NothingRunsAfterInterrupt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := &runner.Fake{}
	rs, sum := Run(ctx, "windows", &hostcfg.Config{}, nil, &canary.Env{R: f}, Options{Level: canary.Full})
	if len(f.Calls) != 0 {
		t.Errorf("commands ran after the interrupt: %v", f.Calls)
	}
	if len(rs) == 0 || sum.Skipped != len(rs) {
		t.Errorf("summary = %+v, want every check skipped", sum)
	}
}
