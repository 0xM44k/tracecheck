package hostcfg

import "testing"

func TestAuditLive(t *testing.T) {
	cases := []struct {
		name string
		l    Linux
		live bool
	}{
		{"disabled", Linux{AuditEnabled: 0, AuditDaemonPID: 1, AuditLogExists: true, AuditLogReadable: true}, false},
		{"no daemon", Linux{AuditEnabled: 1, AuditDaemonPID: 0, AuditLogExists: true, AuditLogReadable: true}, false},
		{"log missing", Linux{AuditEnabled: 1, AuditDaemonPID: 1, AuditLogExists: false, AuditLogReadable: true}, false},
		{"log unreadable", Linux{AuditEnabled: 1, AuditDaemonPID: 1, AuditLogExists: true, AuditLogReadable: false}, false},
		{"fully live", Linux{AuditEnabled: 1, AuditDaemonPID: 1234, AuditLogExists: true, AuditLogReadable: true}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			live, reason := c.l.AuditLive()
			if live != c.live {
				t.Errorf("live = %v, want %v (reason=%q)", live, c.live, reason)
			}
			if !live && reason == "" {
				t.Error("expected a non-empty reason when not live")
			}
		})
	}
}

func TestAuditsSuccess(t *testing.T) {
	w := &Windows{
		AuditPolRead: true,
		AuditPol: map[string]string{
			GUIDProcessCreation: "Success",
		},
	}
	success, known := w.AuditsSuccess(GUIDProcessCreation, "Process Creation")
	if !success || !known {
		t.Errorf("success=%v known=%v", success, known)
	}
}

func TestAuditsSuccess_FallsBackToName(t *testing.T) {
	w := &Windows{
		AuditPolRead: true,
		AuditPol: map[string]string{
			"name:process creation": "Success and Failure",
		},
	}
	success, known := w.AuditsSuccess(GUIDProcessCreation, "Process Creation")
	if !success || !known {
		t.Errorf("success=%v known=%v", success, known)
	}
}

func TestAuditsSuccess_NotReadOrUnknown(t *testing.T) {
	w := &Windows{AuditPolRead: false}
	if success, known := w.AuditsSuccess(GUIDProcessCreation, "Process Creation"); success || known {
		t.Errorf("expected (false,false) when policy wasn't read, got (%v,%v)", success, known)
	}
	w2 := &Windows{AuditPolRead: true, AuditPol: map[string]string{}}
	if success, known := w2.AuditsSuccess(GUIDProcessCreation, "Process Creation"); success || known {
		t.Errorf("expected (false,false) for an unknown subcategory, got (%v,%v)", success, known)
	}
}
