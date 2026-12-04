// Package canary holds the harmless, reversible actions tracecheck performs to
// find out whether the host's own telemetry records them.
//
// Every canary carries a unique nonce (or the tracecheck process ID) so a hit
// can only come from the canary itself. None of them runs a payload, touches
// data that is not its own, or leaves anything behind: whatever a canary
// creates, it removes again.
package canary

import (
	"context"
	"errors"
	"os/exec"
	"sort"
	"time"

	"github.com/0xM44k/tracecheck/internal/hostcfg"
	"github.com/0xM44k/tracecheck/internal/match"
	"github.com/0xM44k/tracecheck/internal/runner"
)

// Level says how much a canary touches.
type Level int

const (
	// Safe canaries only run harmless programs, open files, or make a loopback
	// connection. They change nothing on the host.
	Safe Level = iota
	// Full canaries create and then delete real configuration objects
	// (a cron file, an account, a scheduled task) and need --level full --yes.
	Full
)

func (l Level) String() string {
	if l == Safe {
		return "safe"
	}
	return "full"
}

// ErrSkip is returned by a canary that cannot run here, with the reason.
type ErrSkip struct{ Reason string }

func (e ErrSkip) Error() string { return e.Reason }

// IsSkip reports whether err is an ErrSkip and returns its reason.
func IsSkip(err error) (string, bool) {
	var s ErrSkip
	if errors.As(err, &s) {
		return s.Reason, true
	}
	return "", false
}

// Fix is the configuration that makes the host record the canary's action.
type Fix struct {
	Auditd  []string // /etc/audit/rules.d lines
	Windows []string // commands to run from an elevated prompt
	Note    string
}

// Env is what a canary may use.
type Env struct {
	R      runner.Runner
	PID    int
	TmpDir string
}

// mutateTimeout bounds a command that creates or removes something.
const mutateTimeout = 30 * time.Second

// mutate runs a command that creates or removes an object on the host. It is
// deliberately not tied to the run's context: an interrupt must neither kill a
// creation half way nor stop the removal that follows it.
func (e *Env) mutate(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), mutateTimeout)
	defer cancel()
	_, err := e.R.Run(ctx, name, args...)
	return err
}

// create runs a creating command and returns the matching removal. If the
// creation reports an error it may still have half happened, so the removal is
// attempted anyway.
func (e *Env) create(what string, make, undo []string) (func() error, error) {
	if err := e.mutate(make[0], make[1:]...); err != nil {
		_ = e.mutate(undo[0], undo[1:]...)
		return noCleanup, ErrSkip{what + " failed: " + err.Error()}
	}
	return func() error { return e.mutate(undo[0], undo[1:]...) }, nil
}

// ran turns a failure to start a program into a skip: an action that never
// happened leaves nothing to look for. A non-zero exit is fine, and expected
// from some checks.
func ran(err error) error {
	var exit *exec.ExitError
	if err == nil || errors.As(err, &exit) {
		return nil
	}
	return ErrSkip{"the program could not be run: " + err.Error()}
}

// Canary is one technique emulation.
type Canary struct {
	ID          string
	Name        string
	Technique   string
	Tactic      string
	Platform    string
	Level       Level
	Description string
	Sinks       []string // sink labels that can carry the evidence; empty = all
	Predict     func(*hostcfg.Config) (hostcfg.Prediction, string)
	Run         func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error)
	Fix         Fix
}

// All returns the canaries for a platform, ordered by ID.
func All(goos string) []Canary {
	var out []Canary
	switch goos {
	case "linux":
		out = linuxCanaries()
	case "windows":
		out = windowsCanaries()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func noCleanup() error { return nil }
