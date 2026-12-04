package canary

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/0xM44k/tracecheck/internal/hostcfg"
	"github.com/0xM44k/tracecheck/internal/match"
)

// execEvent describes the execve of a program as an audit rule sees it.
func execEvent(name string) hostcfg.Event {
	path := name
	if p, err := exec.LookPath(name); err == nil {
		path = p
	}
	if p, err := filepath.EvalSymlinks(path); err == nil {
		path = p
	}
	paths := []string{path}
	// The kernel also opens the program's ELF interpreter during execve.
	if f, err := elf.Open(path); err == nil {
		for _, p := range f.Progs {
			if p.Type != elf.PT_INTERP {
				continue
			}
			if b, err := io.ReadAll(p.Open()); err == nil {
				paths = append(paths, strings.TrimRight(string(b), "\x00"))
			}
		}
		f.Close()
	}
	return hostcfg.Event{Syscall: "execve", Paths: paths, Perm: 'x', Success: true, HasExit: true,
		Exe: path, Records: []string{"SYSCALL"}, AnyOf: []string{"EXECVE", "PROCTITLE"}}
}

// ownEvent is a system call made by tracecheck itself.
func ownEvent(syscall string, perm byte, path string) hostcfg.Event {
	exe, _ := os.Executable()
	ev := hostcfg.Event{Syscall: syscall, Perm: perm, Success: true, Exe: exe, Records: []string{"SYSCALL"}}
	if path != "" {
		ev.Paths, ev.Records = []string{path}, append(ev.Records, "PATH")
	}
	return ev
}

// openFlags are the flags Go passes to openat, which rules can test as a2.
func openFlags(flags int) map[int]uint64 {
	return map[int]uint64{2: uint64(flags | closeOnExec)}
}

// createEvent is the call writeAndRemove makes before the evidence is looked
// for. The removal comes after the result is known, so it cannot count.
func createEvent(path string) []hostcfg.Event {
	ev := ownEvent("openat", 'w', path)
	ev.Args = openFlags(os.O_WRONLY | os.O_CREATE | os.O_TRUNC)
	return []hostcfg.Event{ev}
}

func linuxPredict(l *hostcfg.Linux, events func() []hostcfg.Event) (hostcfg.Prediction, string) {
	if l == nil {
		return hostcfg.PredUnknown, "no Linux configuration was read"
	}
	// Journal or syslog may still carry an action the audit trail does not. A
	// prediction is about the audit trail, and says "unknown" rather than
	// "blind" when this user is not allowed to see its state.
	if l.AuditEnabled < 0 {
		if l.AuditLogExists {
			return hostcfg.PredUnknown, "audit state could not be read (not root, or auditctl is unavailable)"
		}
		return hostcfg.PredBlind, "auditctl could not be run and " + l.AuditLogPath + " does not exist"
	}
	if live, why := l.AuditLive(); !live {
		if l.AuditEnabled > 0 && l.AuditDaemonPID > 0 && l.AuditLogExists {
			return hostcfg.PredUnknown, why // recording, but not readable here
		}
		return hostcfg.PredBlind, why
	}
	ev := events()
	if ev == nil {
		return l.Decide(hostcfg.Event{Records: []string{"ADD_GROUP"}, Syscall: hostcfg.AccountChange})
	}
	return l.DecideAny(ev...)
}

func needRoot(what string) error {
	if os.Geteuid() != 0 {
		return ErrSkip{"needs root to " + what}
	}
	return nil
}

func writeAndRemove(path, content string) (func() error, error) {
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		_ = os.Remove(path) // a partly written file must not stay behind
		return noCleanup, ErrSkip{"writing " + path + " failed: " + err.Error()}
	}
	return func() error {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}, nil
}

func archFlags() string {
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" {
		return "-F arch=b64"
	}
	return "-F arch=b32"
}

// chmodRuleCalls names the chmod system calls for an audit rule. Architectures
// without the legacy chmod call (arm64, riscv64, loong64) reject a rule that names it.
func chmodRuleCalls(arch string) string {
	switch arch {
	case "arm64", "riscv64", "loong64":
		return "fchmod,fchmodat"
	}
	return "chmod,fchmod,fchmodat"
}

// chmodSyscalls returns the numbers of chmod, fchmod, fchmodat and fchmodat2
// as audit records them. An unknown architecture gets no syscall filter.
func chmodSyscalls(arch string) []int {
	switch arch {
	case "amd64":
		return []int{90, 91, 268, 452}
	case "arm64", "riscv64", "loong64":
		return []int{52, 53, 452}
	case "arm":
		return []int{15, 94, 333, 452}
	case "386":
		return []int{15, 94, 306, 452}
	}
	return nil
}

// execSyscalls returns the numbers of execve and execveat. Without them, any
// other audited call of the new program would count, because its record repeats
// the command line even when program execution itself is not logged.
func execSyscalls(arch string) []int {
	switch arch {
	case "amd64":
		return []int{59, 322}
	case "arm64", "riscv64", "loong64":
		return []int{221, 281}
	case "arm":
		return []int{11, 387}
	case "386":
		return []int{11, 358}
	}
	return nil
}

// connectSyscalls returns the numbers of the call that connects a socket (on 386
// also socketcall, which carries it). Other calls on the same sockets, such as
// getsockname, log the same address and must not count as the connection.
func connectSyscalls(arch string) []int {
	switch arch {
	case "amd64":
		return []int{42}
	case "arm64", "riscv64", "loong64":
		return []int{203}
	case "arm":
		return []int{283}
	case "386":
		return []int{102, 362}
	}
	return nil
}

// openSyscalls returns the numbers of the calls that open a file. Looking a path
// up, which tracecheck itself does while predicting, must not count as using it.
func openSyscalls(arch string) []int {
	switch arch {
	case "amd64":
		return []int{2, 257, 437}
	case "arm64", "riscv64", "loong64":
		return []int{56, 437}
	case "arm":
		return []int{5, 322, 437}
	case "386":
		return []int{5, 295, 437}
	}
	return nil
}

func linuxCanaries() []Canary {
	arch := archFlags()
	return []Canary{
		{
			ID: "lin-exec-shell", Name: "Run a shell command", Technique: "T1059.004", Tactic: "Execution",
			Platform: "linux", Level: Safe,
			Description: "Runs /bin/sh with a harmless command and the nonce as an argument.",
			Predict: func(c *hostcfg.Config) (hostcfg.Prediction, string) {
				return linuxPredict(c.Linux, func() []hostcfg.Event { return []hostcfg.Event{execEvent("/bin/sh")} })
			},
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				_, err := e.R.Run(ctx, "/bin/sh", "-c", "exit 0", nonce)
				return match.Spec{Needles: []string{nonce}, AuditSyscalls: execSyscalls(runtime.GOARCH)}, noCleanup, ran(err)
			},
			Fix: Fix{Auditd: []string{"-a always,exit " + arch + " -S execve,execveat -k tracecheck_exec"},
				Note: "Logs every program execution. Add -F auid>=1000 -F auid!=-1 to limit it to real users."},
		},
		{
			ID: "lin-discovery-uname", Name: "System information discovery", Technique: "T1082", Tactic: "Discovery",
			Platform: "linux", Level: Safe,
			Description: "Runs uname with a bogus extra operand carrying the nonce (it exits with an error and prints nothing useful).",
			Predict: func(c *hostcfg.Config) (hostcfg.Prediction, string) {
				return linuxPredict(c.Linux, func() []hostcfg.Event { return []hostcfg.Event{execEvent("uname")} })
			},
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				_, err := e.R.Run(ctx, "uname", "-a", nonce) // exits 1 on purpose; only the execve matters
				return match.Spec{Needles: []string{nonce}, AuditSyscalls: execSyscalls(runtime.GOARCH)}, noCleanup, ran(err)
			},
			Fix: Fix{Auditd: []string{"-a always,exit " + arch + " -S execve,execveat -k tracecheck_exec"}},
		},
		{
			ID: "lin-cred-shadow-read", Name: "Read the password hash file", Technique: "T1003.008", Tactic: "Credential Access",
			// Only the audit trail ties an access to a process. Text logs that
			// merely mention the path prove nothing.
			Platform: "linux", Level: Safe, Sinks: []string{"auditd"},
			Description: "Opens /etc/shadow for reading and closes it again without reading any content.",
			Predict: func(c *hostcfg.Config) (hostcfg.Prediction, string) {
				return linuxPredict(c.Linux, func() []hostcfg.Event {
					ev := ownEvent("openat", 'r', "/etc/shadow")
					ev.Args = openFlags(os.O_RDONLY)
					if c.Linux.Proc.EUID != 0 {
						ev.Success, ev.Exit, ev.HasExit = false, -13, true // EACCES
					}
					return []hostcfg.Event{ev}
				})
			},
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				f, err := os.Open("/etc/shadow") // EACCES for non-root is still an audited attempt
				if err == nil {
					f.Close()
				} else if errors.Is(err, os.ErrNotExist) {
					return match.Spec{}, noCleanup, ErrSkip{"/etc/shadow does not exist here"}
				}
				return match.Spec{Needles: []string{"/etc/shadow"}, PID: e.PID, Syscalls: openSyscalls(runtime.GOARCH)}, noCleanup, nil
			},
			Fix: Fix{Auditd: []string{"-w /etc/shadow -p r -k tracecheck_shadow"}},
		},
		{
			ID: "lin-perm-chmod", Name: "Change a file's permissions", Technique: "T1222.002", Tactic: "Defense Evasion",
			Platform: "linux", Level: Safe, Sinks: []string{"auditd"},
			Description: "Creates a temporary file named with the nonce, changes its mode, deletes it.",
			Predict: func(c *hostcfg.Config) (hostcfg.Prediction, string) {
				return linuxPredict(c.Linux, func() []hostcfg.Event {
					ev := ownEvent("fchmodat", 'a', filepath.Join(os.TempDir(), "tracecheck-canary", "f"))
					ev.HasExit = true
					return []hostcfg.Event{ev}
				})
			},
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				dir, err := os.MkdirTemp(e.TmpDir, "tracecheck-"+nonce+"-")
				if err != nil {
					return match.Spec{}, noCleanup, err
				}
				cleanup := func() error { return os.RemoveAll(dir) }
				p := filepath.Join(dir, "f")
				if err := os.WriteFile(p, nil, 0o600); err != nil {
					return match.Spec{}, cleanup, err
				}
				if err := os.Chmod(p, 0o640); err != nil {
					return match.Spec{}, cleanup, err
				}
				// Creating the file also names the nonce, so require the chmod
				// syscall itself.
				return match.Spec{Needles: []string{nonce}, PID: e.PID, Syscalls: chmodSyscalls(runtime.GOARCH)}, cleanup, nil
			},
			Fix: Fix{Auditd: []string{"-a always,exit " + arch + " -S " + chmodRuleCalls(runtime.GOARCH) + " -k tracecheck_perm"},
				Note: "fchmodat2 (Linux 6.6+) is not known to older audit userspace; add it by hand if your auditctl accepts it."},
		},
		{
			ID: "lin-net-connect", Name: "Open a network connection", Technique: "T1046", Tactic: "Discovery",
			Platform: "linux", Level: Safe, Sinks: []string{"auditd"},
			Description: "Connects to a temporary listener on 127.0.0.1 and closes it (nothing leaves the machine).",
			Predict: func(c *hostcfg.Config) (hostcfg.Prediction, string) {
				return linuxPredict(c.Linux, func() []hostcfg.Event {
					ev := ownEvent("connect", 0, "")
					ev.HasExit, ev.Records = true, append(ev.Records, "SOCKADDR")
					ev.Args = map[int]uint64{2: 16} // size of an IPv4 socket address
					return []hostcfg.Event{ev}
				})
			},
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				port, err := loopbackConnect()
				if err != nil {
					return match.Spec{}, noCleanup, ErrSkip{"the loopback connection could not be made: " + err.Error()}
				}
				// auditd writes saddr as hex: family 0200, port, then 127.0.0.1.
				needle := fmt.Sprintf("0200%04X7F000001", port)
				return match.Spec{Needles: []string{needle}, PID: e.PID, Syscalls: connectSyscalls(runtime.GOARCH)}, noCleanup, nil
			},
			Fix: Fix{Auditd: []string{"-a always,exit " + arch + " -S connect -k tracecheck_net"},
				Note: "Very noisy on busy hosts. Filter by user, exe or destination in production."},
		},
		{
			ID: "lin-persist-cron", Name: "Create a cron job file", Technique: "T1053.003", Tactic: "Persistence",
			Platform: "linux", Level: Full,
			Description: "Writes /etc/cron.d/tc-<nonce> containing only a comment, then deletes it. No job is scheduled.",
			Predict: func(c *hostcfg.Config) (hostcfg.Prediction, string) {
				return linuxPredict(c.Linux, func() []hostcfg.Event { return createEvent("/etc/cron.d/tc-canary") })
			},
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				if err := needRoot("write /etc/cron.d"); err != nil {
					return match.Spec{}, noCleanup, err
				}
				p := "/etc/cron.d/tc-" + nonce
				cl, err := writeAndRemove(p, "# tracecheck canary, no job. Removed automatically.\n")
				return match.Spec{Needles: []string{"tc-" + nonce}, AuditSyscalls: openSyscalls(runtime.GOARCH)}, cl, err
			},
			Fix: Fix{Auditd: []string{"-w /etc/cron.d/ -p wa -k tracecheck_cron"}},
		},
		{
			ID: "lin-persist-systemd", Name: "Create a systemd unit file", Technique: "T1543.002", Tactic: "Persistence",
			Platform: "linux", Level: Full,
			Description: "Writes a unit file that is never enabled or started, then deletes it.",
			Predict: func(c *hostcfg.Config) (hostcfg.Prediction, string) {
				return linuxPredict(c.Linux, func() []hostcfg.Event { return createEvent("/etc/systemd/system/tc-canary.service") })
			},
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				if err := needRoot("write /etc/systemd/system"); err != nil {
					return match.Spec{}, noCleanup, err
				}
				p := "/etc/systemd/system/tc-" + nonce + ".service"
				cl, err := writeAndRemove(p, "[Unit]\nDescription=tracecheck canary (never started)\n")
				return match.Spec{Needles: []string{"tc-" + nonce}, AuditSyscalls: openSyscalls(runtime.GOARCH)}, cl, err
			},
			Fix: Fix{Auditd: []string{"-w /etc/systemd/system/ -p wa -k tracecheck_systemd"}},
		},
		{
			ID: "lin-persist-profile", Name: "Create a login-shell script", Technique: "T1546.004", Tactic: "Persistence",
			Platform: "linux", Level: Full,
			Description: "Writes /etc/profile.d/tc-<nonce>.sh containing only a comment, then deletes it.",
			Predict: func(c *hostcfg.Config) (hostcfg.Prediction, string) {
				return linuxPredict(c.Linux, func() []hostcfg.Event { return createEvent("/etc/profile.d/tc-canary.sh") })
			},
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				if err := needRoot("write /etc/profile.d"); err != nil {
					return match.Spec{}, noCleanup, err
				}
				p := "/etc/profile.d/tc-" + nonce + ".sh"
				cl, err := writeAndRemove(p, "# tracecheck canary, does nothing. Removed automatically.\n")
				return match.Spec{Needles: []string{"tc-" + nonce}, AuditSyscalls: openSyscalls(runtime.GOARCH)}, cl, err
			},
			Fix: Fix{Auditd: []string{"-w /etc/profile.d/ -p wa -k tracecheck_profile"}},
		},
		{
			ID: "lin-account-create", Name: "Create a local account", Technique: "T1136.001", Tactic: "Persistence",
			Platform: "linux", Level: Full,
			Description: "Creates a system account with no home and no login shell, then deletes it.",
			Predict: func(c *hostcfg.Config) (hostcfg.Prediction, string) {
				return linuxPredict(c.Linux, func() []hostcfg.Event {
					// useradd reports the change to the audit daemon itself; no rule is needed.
					return nil
				})
			},
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				if err := needRoot("create an account"); err != nil {
					return match.Spec{}, noCleanup, err
				}
				name := "tc" + strings.TrimPrefix(nonce, "tc")
				if len(name) > 30 {
					name = name[:30]
				}
				cleanup, err := e.create("useradd",
					[]string{"useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", name},
					[]string{"userdel", name})
				return match.Spec{Needles: []string{name}}, cleanup, err
			},
			Fix: Fix{Auditd: []string{"-w /etc/passwd -p wa -k tracecheck_identity", "-w /etc/shadow -p wa -k tracecheck_identity"},
				Note: "USER_ADD records come from auditd itself. If they are missing, auditd is not running or its log is not readable."},
		},
	}
}
