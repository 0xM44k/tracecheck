package canary

import (
	"strings"
	"testing"

	"github.com/0xM44k/tracecheck/internal/hostcfg"
	"github.com/0xM44k/tracecheck/internal/sysmon"
)

func rules(t *testing.T, body string) *sysmon.Config {
	t.Helper()
	c, err := sysmon.Parse(strings.NewReader(`<Sysmon><EventFiltering>` + body + `</EventFiltering></Sysmon>`))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEveryCheckLookedForInSysmonIsDescribed(t *testing.T) {
	for _, c := range All("windows") {
		looked := false
		for _, s := range c.Sinks {
			looked = looked || s == "Sysmon"
		}
		described := sysmonEvents(c.ID, `C:\t\tracecheck.exe`)
		if looked != (len(described) > 0) {
			t.Errorf("%s: searched in Sysmon %v, %d events described", c.ID, looked, len(described))
		}
	}
}

func TestSysmonVerdict(t *testing.T) {
	c := rules(t, `<RuleGroup groupRelation="or">
		<ProcessCreate onmatch="exclude"><Image condition="end with">whoami.exe</Image></ProcessCreate>
		<NetworkConnect onmatch="include"><DestinationPort condition="is">3389</DestinationPort></NetworkConnect>
		<FileCreate onmatch="include"/>
		<RegistryEvent onmatch="include"><TargetObject condition="contains">CurrentVersion\Run</TargetObject></RegistryEvent>
	</RuleGroup>`)
	for id, want := range map[string]sysmon.Answer{
		"win-exec-cmd": sysmon.Yes, "win-discovery-whoami": sysmon.No, "win-persist-runkey": sysmon.Yes,
		"win-persist-schtask": sysmon.No, "win-net-connect": sysmon.Maybe,
	} {
		if got := SysmonVerdict(c, id, `C:\t\tracecheck.exe`); got.Logged != want || got.Event == 0 {
			t.Errorf("%s: %+v, want %s", id, got, want)
		}
	}
	// one of several events is enough
	c = rules(t, `<FileCreate onmatch="include"/><RegistryEvent onmatch="include"><TargetObject condition="end with">\Id</TargetObject></RegistryEvent>`)
	if got := SysmonVerdict(c, "win-persist-schtask", "x"); got.Logged != sysmon.Yes || got.Event != 13 {
		t.Errorf("%+v", got)
	}
	if got := SysmonVerdict(c, "win-account-create", "x"); got.Event != 0 {
		t.Errorf("%+v", got)
	}
}

func TestPredictionUsesTheSysmonConfiguration(t *testing.T) {
	predict := func(id string, w *hostcfg.Windows) (hostcfg.Prediction, string) {
		for _, c := range All("windows") {
			if c.ID == id {
				return c.Predict(&hostcfg.Config{OS: "windows", Windows: w})
			}
		}
		t.Fatal("no such check", id)
		return "", ""
	}
	host := func(c *sysmon.Config) *hostcfg.Windows {
		return &hostcfg.Windows{AuditPolRead: true, AuditPol: map[string]string{hostcfg.GUIDProcessCreation: "No Auditing"}, SysmonRunning: true, SysmonRules: c, Channels: map[string]bool{}}
	}
	if p, why := predict("win-exec-cmd", host(nil)); p != hostcfg.PredSeen || !strings.Contains(why, "depends on its configuration") {
		t.Error(p, why)
	}
	if p, why := predict("win-exec-cmd", host(rules(t, ""))); p != hostcfg.PredSeen || !strings.Contains(why, "records event 1") {
		t.Error(p, why)
	}
	if p, why := predict("win-exec-cmd", host(rules(t, `<ProcessCreate onmatch="include"/>`))); p != hostcfg.PredBlind {
		t.Error(p, why)
	}
	if p, why := predict("win-exec-cmd", host(rules(t, `<ProcessCreate onmatch="exclude"><User condition="is">x</User></ProcessCreate>`))); p != hostcfg.PredUnknown || !strings.Contains(why, "may or may not") {
		t.Error(p, why)
	}
	// a configuration says nothing when the service is not running
	w := host(rules(t, ""))
	w.SysmonRunning = false
	if p, why := predict("win-persist-runkey", w); p != hostcfg.PredBlind {
		t.Error(p, why)
	}
}
