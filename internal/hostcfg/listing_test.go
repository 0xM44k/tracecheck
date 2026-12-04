package hostcfg

import (
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// ruleData builds a rule as the kernel sends it, from (field, operator, text) conditions.
func ruleData(conds ...[3]any) []byte {
	b := make([]byte, ruleHeader)
	put := func(word int, v uint32) { binary.NativeEndian.PutUint32(b[4*word:], v) }
	put(2, uint32(len(conds)))
	var text []byte
	for i, c := range conds {
		put(3+auditMaxFields+i, uint32(c[0].(int)))
		put(3+3*auditMaxFields+i, uint32(c[1].(int)))
		if s, ok := c[2].(string); ok {
			put(3+2*auditMaxFields+i, uint32(len(s)))
			text = append(text, s...)
		} else {
			put(3+2*auditMaxFields+i, uint32(c[2].(int)))
		}
	}
	binary.NativeEndian.PutUint32(b[ruleHeader-4:], uint32(len(text)))
	return append(b, text...)
}

func TestExeFiltersFromKernelRule(t *testing.T) {
	got, err := exeFilters(ruleData(
		[3]any{1 /* uid */, auditEqual, 0},
		[3]any{auditDir, auditEqual, "/etc"},
		[3]any{auditExe, auditNotEqual, "/usr/bin/dash"},
		[3]any{auditFilterKey, auditEqual, "k"},
		[3]any{auditExe, auditEqual, "/bin/true"},
	))
	want := []exeFilter{{"!=", "/usr/bin/dash"}, {"=", "/bin/true"}}
	if err != nil || len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, broken := range [][]byte{nil, make([]byte, ruleHeader-1), ruleData([3]any{auditExe, auditEqual, "/x"})[:ruleHeader]} {
		if _, err := exeFilters(broken); err == nil {
			t.Errorf("a cut-off rule of %d bytes was accepted", len(broken))
		}
	}
}

func TestCorrectExeNeedsEveryConditionToPair(t *testing.T) {
	rules := []string{"-a always,exit -S all -F exe=/a", "-w /etc -p w", "-a never,exit -F arch=b64 -F exe=/b -F uid=0"}
	kernel := []exeFilter{{"!=", "/a"}, {"=", "/b"}}
	for name, bad := range map[string][]exeFilter{"missing": kernel[:1], "extra": append(append([]exeFilter{}, kernel...), exeFilter{"=", "/c"}), "other order": {kernel[1], kernel[0]}} {
		got := append([]string{}, rules...)
		if correctExe(got, bad) || got[0] != rules[0] {
			t.Errorf("%s: rules were changed or accepted: %v", name, got)
		}
	}
	if !correctExe(rules, kernel) || rules[0] != "-a always,exit -S all -F exe!=/a" || !strings.Contains(rules[2], "-F exe=/b ") {
		t.Fatalf("got %v", rules)
	}
}

func TestListsOperators(t *testing.T) {
	for out, want := range map[string]bool{
		"auditctl version 3.0.7": false, "auditctl version 3.1.2": false, "auditctl version 3.1.4": false,
		"auditctl version 3.1.5": true, "auditctl version 4.0": false, "auditctl version 4.0.1": false,
		"auditctl version 4.0.2": true, "auditctl version 4.1.0": true, "": false,
	} {
		if got := listsOperators(out); got != want {
			t.Errorf("%q: %v", out, got)
		}
	}
}

type fakeAuditctl string

func (f fakeAuditctl) Run(context.Context, string, ...string) ([]byte, error) { return []byte(f), nil }

func TestExeOperatorsComeFromTheKernel(t *testing.T) {
	defer func(f func() ([]exeFilter, error)) { readKernelExe = f }(readKernelExe)
	const rule = "-a always,exit -F arch=b64 -S openat -F exe=/usr/bin/dash"
	run := func(version string) (*Config, *Linux) {
		c, l := &Config{}, &Linux{Rules: []string{rule}}
		checkExeOperators(context.Background(), fakeAuditctl(version), c, l)
		return c, l
	}
	readKernelExe = func() ([]exeFilter, error) { return []exeFilter{{"!=", "/usr/bin/dash"}}, nil }
	if _, l := run("auditctl version 3.1.2"); l.ExeUnreliable || !strings.Contains(l.Rules[0], "exe!=/usr/bin/dash") {
		t.Fatalf("not corrected: %+v", l)
	}
	if c, l := run("auditctl version 4.1.0"); l.Rules[0] != rule || len(c.Notes) != 0 {
		t.Fatalf("a reliable listing was changed: %+v", l)
	}
	readKernelExe = func() ([]exeFilter, error) { return nil, errors.New("no permission") }
	c, l := run("auditctl version 3.1.2")
	if !l.ExeUnreliable || len(c.Notes) != 1 {
		t.Fatalf("not marked unreliable: %+v %v", l, c.Notes)
	}
	l.AuditEnabled, l.AuditDaemonPID = 1, 1
	l.Proc = Process{Arch: "b64"}
	if p, why := l.Decide(Event{Syscall: "openat", Exe: "/opt/tracecheck", Success: true}); p != PredUnknown {
		t.Fatalf("prediction %s (%s), want unknown", p, why)
	}
}
