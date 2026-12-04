package hostcfg

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/0xM44k/tracecheck/internal/auditfile"
	"github.com/0xM44k/tracecheck/internal/runner"
)

// Env abstracts the few file system reads collectors need, for tests.
type Env struct {
	ReadFile func(string) ([]byte, error)
	Exists   func(string) bool
	Comms    func() []string // names of running processes (Linux)
	Resolve  func(string) string
	IsDir    func(string) bool
	Process  func() Process // identity of this process (without the audit fields)
}

// resolvePath follows symbolic links as far as the path exists, because the
// kernel matches the file a rule or a call really leads to.
func resolvePath(p string) string {
	p = filepath.Clean(p)
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	dir := filepath.Dir(p)
	if dir == p {
		return p
	}
	return filepath.Join(resolvePath(dir), filepath.Base(p))
}

// RealEnv reads the actual host.
func RealEnv() Env {
	return Env{
		ReadFile: os.ReadFile,
		Exists:   func(p string) bool { _, err := os.Stat(p); return err == nil },
		Resolve:  resolvePath,
		IsDir:    func(p string) bool { st, err := os.Stat(p); return err == nil && st.IsDir() },
		Process: func() Process {
			arch := "b32"
			if strconv.IntSize == 64 {
				arch = "b64"
			}
			return Process{UID: os.Getuid(), EUID: os.Geteuid(), GID: os.Getgid(), EGID: os.Getegid(), Arch: arch}
		},
		Comms: func() []string {
			var out []string
			ents, _ := filepath.Glob("/proc/[0-9]*/comm")
			for _, e := range ents {
				if b, err := os.ReadFile(e); err == nil {
					out = append(out, strings.TrimSpace(string(b)))
				}
			}
			return out
		},
	}
}

// Collect reads the configuration of the host for the given GOOS.
func Collect(ctx context.Context, r runner.Runner, env Env, goos string) *Config {
	c := &Config{OS: goos}
	switch goos {
	case "linux":
		c.Linux = collectLinux(ctx, r, env, c)
	case "windows":
		c.Windows = collectWindows(ctx, r, c)
	default:
		c.Notes = append(c.Notes, "unsupported platform "+goos+": only linux and windows are implemented")
	}
	return c
}

func collectLinux(ctx context.Context, r runner.Runner, env Env, c *Config) *Linux {
	l := &Linux{AuditEnabled: -1, AuditLogPath: "/var/log/audit/audit.log", resolve: env.Resolve, isDir: env.IsDir}
	if env.Process != nil {
		l.Proc = env.Process()
	}
	if b, err := env.ReadFile("/proc/self/loginuid"); err == nil {
		if n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32); err == nil {
			l.Proc.AUID, l.Proc.AUIDKnown = uint32(n), true
		}
	}
	if env.Exists("/sys/fs/selinux/enforce") {
		l.Proc.SELinux = true
		if b, err := env.ReadFile("/proc/self/attr/current"); err == nil {
			// user:role:type:level
			if p := strings.Split(strings.TrimRight(string(b), "\x00\n"), ":"); len(p) > 2 {
				l.Proc.SELinuxType = p[2]
			}
		}
	}
	if out, err := r.Run(ctx, "auditctl", "-s"); err == nil {
		l.AuditctlPresent = true
		ParseAuditctlStatus(string(out), l)
		if rules, err := r.Run(ctx, "auditctl", "-l"); err == nil {
			l.Rules = ParseAuditRules(string(rules))
			checkExeOperators(ctx, r, c, l)
		}
	} else {
		c.Notes = append(c.Notes, "auditctl could not be run (not installed, or not root): audit state is unknown")
	}
	if b, err := env.ReadFile("/etc/audit/auditd.conf"); err == nil {
		l.AuditLogPath = ParseAuditdConf(string(b))
	}
	// A real open: readability is what matters. Any failure other than "not
	// found" means the log is there and this user cannot read it.
	f, err := auditfile.Open(l.AuditLogPath)
	if err == nil {
		f.Close()
		l.AuditLogReadable = true
	}
	l.AuditLogExists = !errors.Is(err, fs.ErrNotExist)
	l.JournalctlPresent = runner.Have("journalctl")
	l.JournaldPersistent = env.Exists("/var/log/journal")
	for _, name := range env.Comms() {
		if name == "rsyslogd" || name == "syslog-ng" {
			l.SyslogDaemon = name
		}
	}
	return l
}

var winChannels = []string{
	"Security",
	"Microsoft-Windows-Sysmon/Operational",
	"Microsoft-Windows-PowerShell/Operational",
	"Microsoft-Windows-TaskScheduler/Operational",
	"System",
}

func regDword(ctx context.Context, r runner.Runner, key, name string) bool {
	out, err := r.Run(ctx, "reg", "query", key, "/v", name)
	if err != nil {
		return false
	}
	v, ok := ParseRegDWORD(string(out))
	return ok && v != 0
}

func collectWindows(ctx context.Context, r runner.Runner, c *Config) *Windows {
	w := &Windows{AuditPol: map[string]string{}, Channels: map[string]bool{}}
	if out, err := r.Run(ctx, "auditpol", "/get", "/category:*", "/r"); err == nil {
		w.AuditPol = ParseAuditPolCSV(string(out))
		w.AuditPolRead = len(w.AuditPol) > 0
	} else {
		c.Notes = append(c.Notes, "auditpol could not be run (needs an elevated prompt): audit policy is unknown")
	}
	w.ProcCmdLine = regDword(ctx, r, `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`, "ProcessCreationIncludeCmdLine_Enabled")
	w.ScriptBlock = regDword(ctx, r, `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`, "EnableScriptBlockLogging")
	w.ModuleLogging = regDword(ctx, r, `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging`, "EnableModuleLogging")
	for _, svc := range []string{"Sysmon64", "Sysmon"} {
		if out, _ := r.Run(ctx, "sc", "query", svc); out != nil {
			inst, run := ParseScState(string(out))
			if inst {
				w.SysmonInstalled, w.SysmonRunning = true, run
				break
			}
		}
	}
	for _, ch := range winChannels {
		if out, err := r.Run(ctx, "wevtutil", "gl", ch); err == nil {
			w.Channels[ch] = ParseWevtutilEnabled(string(out))
		}
	}
	return w
}

var readKernelExe = kernelExeFilters

// checkExeOperators makes sure the `exe` operators of the listed rules can be believed.
func checkExeOperators(ctx context.Context, r runner.Runner, c *Config, l *Linux) {
	if !needsExeCheck(l.Rules) {
		return
	}
	if version, err := r.Run(ctx, "auditctl", "-v"); err == nil && listsOperators(string(version)) {
		return
	}
	filters, err := readKernelExe()
	if err == nil && correctExe(l.Rules, filters) {
		c.Notes = append(c.Notes, "this auditctl can list `exe!=` rules as `exe=`, so those operators were read from the kernel")
		return
	}
	l.ExeUnreliable = true
	c.Notes = append(c.Notes, "this auditctl can list `exe!=` rules as `exe=` and the kernel's rules could not be read: predictions that depend on an `exe` filter are unknown")
}
