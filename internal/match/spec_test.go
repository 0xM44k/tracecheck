package match

import "testing"

// A file watch can record the creation of the chmod check's temporary file.
// That must not count as the permission change being recorded.
func TestAudit_RequiresListedSyscall(t *testing.T) {
	event := func(syscall string) []AuditEvent {
		return GroupAudit([]string{
			"type=SYSCALL msg=audit(1700000000.100:7): arch=c000003e syscall=" + syscall + " success=yes ppid=1 pid=42 comm=\"x\"",
			"type=PATH msg=audit(1700000000.100:7): item=0 name=\"/tmp/tracecheck-tcabc/f\"",
		})
	}
	s := Spec{Needles: []string{"tcabc"}, PID: 42, Syscalls: []int{90, 91, 268, 452}}
	if _, _, ok := Audit(event("257"), s); ok { // openat
		t.Error("openat event counted as chmod")
	}
	if _, _, ok := Audit(event("268"), s); !ok { // fchmodat
		t.Error("fchmodat event not matched")
	}
}

func TestText_RefusesSpecsItCannotProve(t *testing.T) {
	lines := []string{"something mentioning tcabc"}
	if _, ok := Text(lines, Spec{Needles: []string{"tcabc"}, PID: 42}); ok {
		t.Error("PID spec matched a text log")
	}
	if _, ok := Text(lines, Spec{Needles: []string{"tcabc"}, Syscalls: []int{90}}); ok {
		t.Error("syscall spec matched a text log")
	}
	if _, ok := Text(lines, Spec{Needles: []string{"tcabc"}}); !ok {
		t.Error("unique needle should match")
	}
}

func TestWindowsText_EmptySpecMatchesNothing(t *testing.T) {
	if _, _, ok := WindowsText("Event[0]:\r\n  Event ID: 3\r\n", Spec{}); ok {
		t.Error("empty spec matched")
	}
}
