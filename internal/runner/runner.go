// Package runner wraps command execution so every collector and canary can be
// tested with a fake runner and the real one stays tiny.
package runner

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Runner runs an external command and returns its standard output.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Real executes commands on the host. Arguments are passed directly, never
// through a shell.
type Real struct{}

// maxStderr bounds how much of a failed command's message is kept.
const maxStderr = 400

func (Real) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = childEnv(name, os.Environ())
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	err := cmd.Run()
	if msg := strings.Join(strings.Fields(errOut.String()), " "); err != nil && msg != "" {
		if len(msg) > maxStderr {
			msg = msg[:maxStderr] + "..."
		}
		err = fmt.Errorf("%w: %s", err, msg)
	}
	return out.Bytes(), err
}

// childEnv returns the environment for a command, or nil to inherit it
// unchanged. Windows PowerShell must not inherit PSModulePath: when tracecheck
// is started from PowerShell 7 it points at modules Windows PowerShell cannot
// load, and cmdlets such as Get-Acl fail.
func childEnv(name string, env []string) []string {
	if !strings.EqualFold(name, "powershell.exe") {
		return nil
	}
	out := []string{}
	for _, kv := range env {
		if k, _, _ := strings.Cut(kv, "="); !strings.EqualFold(k, "PSModulePath") {
			out = append(out, kv)
		}
	}
	return out
}

// Have reports whether a program is on PATH.
func Have(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// Call records one invocation made through a Fake.
type Call struct {
	Name string
	Args []string
}

// Fake returns canned output keyed by "name arg1 arg2..." and records calls.
type Fake struct {
	Out   map[string]string
	Err   map[string]error
	Calls []Call
}

func key(name string, args []string) string {
	k := name
	for _, a := range args {
		k += " " + a
	}
	return k
}

func (f *Fake) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.Calls = append(f.Calls, Call{name, append([]string(nil), args...)})
	k := key(name, args)
	if e, ok := f.Err[k]; ok {
		return []byte(f.Out[k]), e
	}
	return []byte(f.Out[k]), nil
}
