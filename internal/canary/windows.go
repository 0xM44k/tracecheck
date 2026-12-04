package canary

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"

	"github.com/0xM44k/tracecheck/internal/hostcfg"
	"github.com/0xM44k/tracecheck/internal/match"
	"github.com/0xM44k/tracecheck/internal/sysmon"
)

func winPredict(w *hostcfg.Windows, parts ...func(*hostcfg.Windows) (bool, bool, string)) (hostcfg.Prediction, string) {
	if w == nil {
		return hostcfg.PredUnknown, "no Windows configuration was read"
	}
	unknown, reason := false, "audit policy could not be read (run from an elevated prompt)"
	for _, p := range parts {
		seen, known, why := p(w)
		if seen {
			return hostcfg.PredSeen, why
		}
		if !known {
			unknown = true
			if why != "" {
				reason = why
			}
		}
	}
	if unknown {
		return hostcfg.PredUnknown, reason
	}
	return hostcfg.PredBlind, "no enabled setting records this"
}

// sysmonPart predicts from Sysmon: from its configuration file when one was given, and otherwise
// only from the service running.
func sysmonPart(id string) func(*hostcfg.Windows) (bool, bool, string) {
	return func(w *hostcfg.Windows) (bool, bool, string) {
		if !w.SysmonRunning || w.SysmonRules == nil {
			return w.SysmonRunning, true, "Sysmon is running (whether it logs this depends on its configuration)"
		}
		exe, _ := os.Executable()
		switch r := SysmonVerdict(w.SysmonRules, id, exe); r.Logged {
		case sysmon.Yes:
			return true, true, fmt.Sprintf("the Sysmon configuration records event %d: %s", r.Event, r.Reason)
		case sysmon.Maybe:
			return false, false, "the Sysmon configuration may or may not record it: " + r.Reason
		}
		return false, true, ""
	}
}

func auditPart(guid, name, why string, extra func(*hostcfg.Windows) bool) func(*hostcfg.Windows) (bool, bool, string) {
	return func(w *hostcfg.Windows) (bool, bool, string) {
		ok, known := w.AuditsSuccess(guid, name)
		if ok && extra != nil && !extra(w) {
			return false, true, ""
		}
		if !known {
			return ok, known, ""
		}
		return ok, known, why
	}
}

// randPassword returns a 14-character password. Anything longer makes
// `net user /add` stop and ask for confirmation.
func randPassword() string {
	const set = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
	b := make([]byte, 11)
	rand.Read(b)
	for i := range b {
		b[i] = set[int(b[i])%len(set)]
	}
	return string(b) + "#1a"
}

func windowsCanaries() []Canary {
	procFix := Fix{Windows: []string{
		`auditpol /set /subcategory:"Process Creation" /success:enable`,
		`reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f`,
	}, Note: "Event 4688 with the command line. Sysmon event 1 is an alternative."}
	procPredict := func(id string) func(*hostcfg.Config) (hostcfg.Prediction, string) {
		return func(c *hostcfg.Config) (hostcfg.Prediction, string) {
			return winPredict(c.Windows,
				auditPart(hostcfg.GUIDProcessCreation, "Process Creation", "Process Creation auditing and command-line logging are on",
					func(w *hostcfg.Windows) bool { return w.ProcCmdLine }),
				sysmonPart(id))
		}
	}
	return []Canary{
		{
			ID: "win-exec-cmd", Name: "Run a command prompt command", Technique: "T1059.003", Tactic: "Execution",
			Platform: "windows", Level: Safe, Sinks: []string{"Security", "Sysmon"},
			Description: "Runs cmd.exe /c echo with the nonce.",
			Predict:     procPredict("win-exec-cmd"),
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				_, err := e.R.Run(ctx, "cmd.exe", "/c", "echo", nonce)
				return match.Spec{Needles: []string{nonce}, EventID: []int{4688, 1}}, noCleanup, ran(err)
			},
			Fix: procFix,
		},
		{
			ID: "win-exec-powershell", Name: "Run a PowerShell command", Technique: "T1059.001", Tactic: "Execution",
			Platform: "windows", Level: Safe, Sinks: []string{"Security", "Sysmon", "PowerShell"},
			Description: "Runs powershell.exe with Write-Output and the nonce.",
			Predict: func(c *hostcfg.Config) (hostcfg.Prediction, string) {
				return winPredict(c.Windows,
					auditPart(hostcfg.GUIDProcessCreation, "Process Creation", "Process Creation auditing and command-line logging are on",
						func(w *hostcfg.Windows) bool { return w.ProcCmdLine }),
					func(w *hostcfg.Windows) (bool, bool, string) {
						return w.ScriptBlock, true, "PowerShell script block logging is on"
					},
					sysmonPart("win-exec-powershell"))
			},
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				_, err := e.R.Run(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Write-Output "+nonce)
				return match.Spec{Needles: []string{nonce}, EventID: []int{4688, 1, 4104, 4103}}, noCleanup, ran(err)
			},
			Fix: Fix{Windows: append(append([]string{}, procFix.Windows...),
				`reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f`),
				Note: "Script block logging writes event 4104 to Microsoft-Windows-PowerShell/Operational."},
		},
		{
			ID: "win-discovery-whoami", Name: "Account discovery", Technique: "T1033", Tactic: "Discovery",
			Platform: "windows", Level: Safe, Sinks: []string{"Security", "Sysmon"},
			Description: "Runs whoami.exe with a bogus argument carrying the nonce (it prints an error).",
			Predict:     procPredict("win-discovery-whoami"),
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				_, err := e.R.Run(ctx, "whoami.exe", nonce) // exits with an error on purpose
				return match.Spec{Needles: []string{nonce}, EventID: []int{4688, 1}}, noCleanup, ran(err)
			},
			Fix: procFix,
		},
		{
			ID: "win-net-connect", Name: "Open a network connection", Technique: "T1046", Tactic: "Discovery",
			Platform: "windows", Level: Safe, Sinks: []string{"Sysmon", "Security"},
			Description: "Connects to a listener on 127.0.0.1 opened by tracecheck itself.",
			Predict: func(c *hostcfg.Config) (hostcfg.Prediction, string) {
				return winPredict(c.Windows,
					auditPart(hostcfg.GUIDFilteringConnection, "Filtering Platform Connection", "Filtering Platform Connection auditing is on (event 5156)", nil),
					sysmonPart("win-net-connect"))
			},
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return match.Spec{}, noCleanup, err
				}
				port := ln.Addr().(*net.TCPAddr).Port
				go func() {
					if c, err := ln.Accept(); err == nil {
						c.Close()
					}
				}()
				if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
					c.Close()
				}
				// Event 5156 and Sysmon event 3 name the destination in separate
				// fields. A bare port number would also match process IDs, other
				// ports and so on, so require both fields exactly.
				spec := match.Spec{EventID: []int{3, 5156}, Require: []*regexp.Regexp{
					regexp.MustCompile(fmt.Sprintf(`(?im)^\s*Destination ?Port:\s*%d\s*$`, port)),
					regexp.MustCompile(`(?im)^\s*Destination ?(?:Address|Ip):\s*127\.0\.0\.1\s*$`),
				}}
				return spec, func() error { return ln.Close() }, nil
			},
			Fix: Fix{Windows: []string{`auditpol /set /subcategory:"Filtering Platform Connection" /success:enable`},
				Note: "Event 5156 is very noisy. Sysmon event 3 with a filtered configuration is the usual choice."},
		},
		{
			ID: "win-persist-schtask", Name: "Create a scheduled task", Technique: "T1053.005", Tactic: "Persistence",
			Platform: "windows", Level: Full, Sinks: []string{"Security", "TaskScheduler", "Sysmon"},
			Description: "Creates a one-time task named with the nonce that runs `cmd /c exit`, then deletes it.",
			Predict: func(c *hostcfg.Config) (hostcfg.Prediction, string) {
				return winPredict(c.Windows,
					auditPart(hostcfg.GUIDOtherObjectAccess, "Other Object Access Events", "Other Object Access Events auditing is on (event 4698)", nil),
					func(w *hostcfg.Windows) (bool, bool, string) {
						return w.Channels["Microsoft-Windows-TaskScheduler/Operational"], true, "the Task Scheduler operational log is enabled"
					},
					sysmonPart("win-persist-schtask"))
			},
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				name := "tc" + nonce
				cleanup, err := e.create("schtasks /create",
					[]string{"schtasks.exe", "/create", "/tn", name, "/tr", "cmd.exe /c exit", "/sc", "once", "/st", "23:59", "/f"},
					[]string{"schtasks.exe", "/delete", "/tn", name, "/f"})
				return match.Spec{Needles: []string{name}, EventID: []int{4698, 106, 11, 12, 13}}, cleanup, err
			},
			Fix: Fix{Windows: []string{
				`auditpol /set /subcategory:"Other Object Access Events" /success:enable`,
				`wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true`,
			}},
		},
		{
			ID: "win-account-create", Name: "Create a local account", Technique: "T1136.001", Tactic: "Persistence",
			Platform: "windows", Level: Full, Sinks: []string{"Security"},
			Description: "Creates a local user with a random password, then deletes it. The password exists for a moment and appears in the process command line.",
			Predict: func(c *hostcfg.Config) (hostcfg.Prediction, string) {
				return winPredict(c.Windows,
					auditPart(hostcfg.GUIDUserAccountMgmt, "User Account Management", "User Account Management auditing is on (event 4720)", nil))
			},
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				name := "tc" + strings.TrimPrefix(nonce, "tc")
				cleanup, err := e.create("net user /add",
					[]string{"net.exe", "user", name, randPassword(), "/add"},
					[]string{"net.exe", "user", name, "/delete"})
				return match.Spec{Needles: []string{name}, EventID: []int{4720}}, cleanup, err
			},
			Fix: Fix{Windows: []string{`auditpol /set /subcategory:"User Account Management" /success:enable`}},
		},
		{
			ID: "win-persist-runkey", Name: "Add a Run-key autostart value", Technique: "T1547.001", Tactic: "Persistence",
			Platform: "windows", Level: Full, Sinks: []string{"Sysmon", "Security"},
			Description: "Adds a value under HKCU Run that runs `cmd /c exit`, then deletes it.",
			Predict: func(c *hostcfg.Config) (hostcfg.Prediction, string) {
				return winPredict(c.Windows, sysmonPart("win-persist-runkey"))
			},
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				key := `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
				cleanup, err := e.create("reg add",
					[]string{"reg.exe", "add", key, "/v", nonce, "/t", "REG_SZ", "/d", "cmd.exe /c exit", "/f"},
					[]string{"reg.exe", "delete", key, "/v", nonce, "/f"})
				return match.Spec{Needles: []string{nonce}, EventID: []int{13, 12, 4657}}, cleanup, err
			},
			Fix: Fix{Note: "Run keys are normally logged by Sysmon registry events (12/13) with a maintained configuration. Native auditing needs a SACL on the key."},
		},
		{
			ID: "win-persist-service", Name: "Create a service", Technique: "T1543.003", Tactic: "Persistence",
			Platform: "windows", Level: Full, Sinks: []string{"System", "Security"},
			Description: "Creates a disabled service pointing at `cmd.exe /c exit`, then deletes it.",
			Predict: func(c *hostcfg.Config) (hostcfg.Prediction, string) {
				return winPredict(c.Windows, func(w *hostcfg.Windows) (bool, bool, string) {
					return true, true, "the Service Control Manager writes event 7045 to the System log by default"
				})
			},
			Run: func(ctx context.Context, e *Env, nonce string) (match.Spec, func() error, error) {
				name := "tc" + nonce
				cleanup, err := e.create("sc create",
					[]string{"sc.exe", "create", name, "binPath=", "cmd.exe /c exit", "start=", "disabled"},
					[]string{"sc.exe", "delete", name})
				return match.Spec{Needles: []string{name}, EventID: []int{7045, 4697}}, cleanup, err
			},
			Fix: Fix{Windows: []string{`auditpol /set /subcategory:"Security System Extension" /success:enable`}},
		},
	}
}
