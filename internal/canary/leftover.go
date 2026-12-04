package canary

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Leftover is an object a full-level run created and did not remove, which
// happens when the process is killed or the machine loses power. The names
// are the ones the canaries give their objects, so only those are found.
type Leftover struct {
	Kind   string // what it is, for the report
	Name   string // its name or path
	Remove func() error
}

var (
	userName   = regexp.MustCompile(`(?m)(?:^|[\s\\"])(tc[0-9a-f]{10})(?:$|[\s",])`)
	taskName   = regexp.MustCompile(`(?m)(?:^|[\s\\"])(tctc[0-9a-f]{10})(?:$|[\s",])`)
	canaryFile = regexp.MustCompile(`^tc-tc[0-9a-f]{10}(\.service|\.sh)?$`)
	systemUser = regexp.MustCompile(`^(tc[0-9a-f]{10}):[^:]*:(\d+):\d+:[^:]*:[^:]*:(/usr/sbin/nologin|/sbin/nologin|/bin/false)$`)
)

// FindLeftovers looks for objects left by earlier full-level runs on this
// host. root is the file system root to look under on Linux ("/" on a real
// host); goos picks the platform.
func FindLeftovers(ctx context.Context, e *Env, goos, root string) ([]Leftover, error) {
	if goos == "windows" {
		return windowsLeftovers(ctx, e), nil
	}
	return linuxLeftovers(e, root), nil
}

func linuxLeftovers(e *Env, root string) []Leftover {
	var out []Leftover
	for _, dir := range []string{"etc/cron.d", "etc/systemd/system", "etc/profile.d"} {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			continue
		}
		for _, ent := range entries {
			path := filepath.Join(root, dir, ent.Name())
			if !canaryFile.MatchString(ent.Name()) || !ent.Type().IsRegular() {
				continue
			}
			// Only a file the canary wrote: it holds nothing but a comment saying so.
			if data, err := os.ReadFile(path); err != nil || !strings.Contains(string(data), "tracecheck canary") {
				continue
			}
			out = append(out, Leftover{Kind: "file", Name: path, Remove: func() error { return os.Remove(path) }})
		}
	}
	if data, err := os.ReadFile(filepath.Join(root, "etc/passwd")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			m := systemUser.FindStringSubmatch(line)
			// A system account without a login shell, as the canary creates; never an ordinary user.
			if m == nil {
				continue
			}
			if uid, err := strconv.Atoi(m[2]); err != nil || uid >= 1000 {
				continue
			}
			name := m[1]
			out = append(out, Leftover{Kind: "account", Name: name, Remove: func() error { return e.mutate("userdel", name) }})
		}
	}
	return out
}

func windowsLeftovers(ctx context.Context, e *Env) []Leftover {
	var out []Leftover
	query := func(name string, args ...string) string {
		b, _ := e.R.Run(ctx, name, args...)
		return string(b)
	}
	for _, m := range taskName.FindAllStringSubmatch(query("schtasks.exe", "/query", "/fo", "csv", "/nh"), -1) {
		name := m[1]
		out = append(out, Leftover{Kind: "scheduled task", Name: name, Remove: func() error {
			return e.mutate("schtasks.exe", "/delete", "/tn", name, "/f")
		}})
	}
	for _, m := range userName.FindAllStringSubmatch(query("net.exe", "user"), -1) {
		name := m[1]
		out = append(out, Leftover{Kind: "account", Name: name, Remove: func() error { return e.mutate("net.exe", "user", name, "/delete") }})
	}
	const key = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
	for _, line := range strings.Split(query("reg.exe", "query", key), "\n") {
		f := strings.Fields(line)
		// the canary's value runs `cmd.exe /c exit`; one with any other data is not ours
		if len(f) >= 3 && userName.MatchString(f[0]) && f[0] == userName.FindStringSubmatch(f[0])[1] && strings.Join(f[2:], " ") == "cmd.exe /c exit" {
			name := f[0]
			out = append(out, Leftover{Kind: "Run-key value", Name: name, Remove: func() error {
				return e.mutate("reg.exe", "delete", key, "/v", name, "/f")
			}})
		}
	}
	for _, m := range regexp.MustCompile(`(?m)^SERVICE_NAME:\s*(tctc[0-9a-f]{10})\s*$`).FindAllStringSubmatch(
		strings.ReplaceAll(query("sc.exe", "query", "state=", "all"), "\r", ""), -1) {
		name := m[1]
		out = append(out, Leftover{Kind: "service", Name: name, Remove: func() error { return e.mutate("sc.exe", "delete", name) }})
	}
	return out
}
