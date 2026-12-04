package canary

import (
	"testing"

	"github.com/0xM44k/tracecheck/internal/hostcfg"
)

// A user who may not see the audit trail must not be told that it is empty.
func TestLinuxPredictWhenTheAuditStateIsHidden(t *testing.T) {
	none := func() []hostcfg.Event { return nil }
	cases := []struct {
		name string
		l    hostcfg.Linux
		want hostcfg.Prediction
	}{
		{"auditctl refused, log present", hostcfg.Linux{AuditEnabled: -1, AuditLogExists: true}, hostcfg.PredUnknown},
		{"no auditctl and no log", hostcfg.Linux{AuditEnabled: -1}, hostcfg.PredBlind},
		{"recording, log unreadable", hostcfg.Linux{AuditEnabled: 1, AuditDaemonPID: 7, AuditLogExists: true}, hostcfg.PredUnknown},
		{"disabled", hostcfg.Linux{AuditEnabled: 0, AuditLogExists: true, AuditLogReadable: true}, hostcfg.PredBlind},
		{"no daemon", hostcfg.Linux{AuditEnabled: 1, AuditLogExists: true, AuditLogReadable: true}, hostcfg.PredBlind},
		{"no log", hostcfg.Linux{AuditEnabled: 1, AuditDaemonPID: 7}, hostcfg.PredBlind},
	}
	for _, c := range cases {
		if got, why := linuxPredict(&c.l, none); got != c.want {
			t.Errorf("%s: %v (%s), want %v", c.name, got, why, c.want)
		}
	}
}
