package canary

import "github.com/0xM44k/tracecheck/internal/sysmon"

const system32 = `C:\Windows\System32\`

// sampleMarker stands for the marker of a run, which is not known in advance.
const sampleMarker = "tc0000000000"

// sysmonEvents describes the Sysmon events a Windows check should cause, with the field values that
// are known before it runs. *exe* is the path tracecheck runs from.
func sysmonEvents(id, exe string) []sysmon.Event {
	process := func(image, commandLine string) []sysmon.Event {
		return []sysmon.Event{{Tag: "ProcessCreate", ID: 1, Fields: map[string]string{
			"Image": system32 + image, "CommandLine": commandLine, "ParentImage": exe},
			// tracecheck's own level, which it passes on: it is not run inside an app container
			OneOf: map[string][]string{
				"IntegrityLevel": {"Medium", "High", "System"},
				// the usual ways of starting it
				"ParentCommandLine": {"tracecheck.exe verify", `.\tracecheck.exe verify`, "tracecheck verify",
					exe + " verify", `"` + exe + `" verify`}}}}
	}
	registry := func(id int, kind, image, target string) sysmon.Event {
		return sysmon.Event{Tag: "RegistryEvent", ID: id, Fields: map[string]string{
			"EventType": kind, "Image": system32 + image, "TargetObject": target}}
	}
	switch id {
	case "win-exec-cmd":
		return process("cmd.exe", "cmd.exe /c echo "+sampleMarker)
	case "win-exec-powershell":
		return process(`WindowsPowerShell\v1.0\powershell.exe`,
			`powershell.exe -NoProfile -NonInteractive -Command "Write-Output `+sampleMarker+`"`)
	case "win-discovery-whoami":
		return process("whoami.exe", "whoami.exe "+sampleMarker)
	case "win-net-connect":
		return []sysmon.Event{{Tag: "NetworkConnect", ID: 3, DynamicPorts: []string{"DestinationPort", "SourcePort"},
			Fields: map[string]string{"Image": exe, "Protocol": "tcp", "Initiated": "true",
				"SourceIsIpv6": "false", "SourceIp": "127.0.0.1", "DestinationIsIpv6": "false", "DestinationIp": "127.0.0.1"}}}
	case "win-persist-schtask":
		name := "tc" + sampleMarker
		tree := `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\` + name
		return []sysmon.Event{
			{Tag: "FileCreate", ID: 11, Fields: map[string]string{
				"Image": system32 + "svchost.exe", "TargetFilename": system32 + `Tasks\` + name}},
			registry(12, "CreateKey", "svchost.exe", tree),
			registry(13, "SetValue", "svchost.exe", tree+`\Id`),
		}
	case "win-persist-runkey":
		e := registry(13, "SetValue", "reg.exe",
			`HKU\S-1-5-21-1000000000-1000000000-1000000000-1001\Software\Microsoft\Windows\CurrentVersion\Run\`+sampleMarker)
		e.Fields["Details"] = "cmd.exe /c exit"
		return []sysmon.Event{e}
	}
	return nil
}

// SysmonResult is what a Sysmon configuration does with one check.
type SysmonResult struct {
	ID     string        `json:"id"`
	Event  int           `json:"event_id"`
	Logged sysmon.Answer `json:"logged"`
	Reason string        `json:"reason"`
}

// SysmonVerdict says whether the configuration records at least one of the events a check causes.
// Checks that tracecheck does not look for in Sysmon give an empty result with Event 0.
func SysmonVerdict(c *sysmon.Config, id, exe string) SysmonResult {
	out := SysmonResult{ID: id}
	for _, e := range sysmonEvents(id, exe) {
		r := c.Logs(e)
		if out.Event == 0 || r.Logged > out.Logged {
			out.Event, out.Logged, out.Reason = e.ID, r.Logged, r.Reason
		}
	}
	return out
}
