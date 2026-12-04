package hostcfg

import "strings"

// Prediction is what the configuration says should happen for one canary.
type Prediction string

const (
	PredSeen    Prediction = "expected-seen"
	PredBlind   Prediction = "expected-blind"
	PredUnknown Prediction = "unknown"
)

// AuditLive says whether auditd can be expected to be writing to a readable log.
func (l *Linux) AuditLive() (bool, string) {
	switch {
	case l.AuditEnabled == 0:
		return false, "kernel audit is disabled"
	case l.AuditDaemonPID == 0:
		return false, "no audit daemon is attached to the kernel audit socket"
	case !l.AuditLogExists:
		return false, "audit log " + l.AuditLogPath + " does not exist (auditd not running as a daemon, or write_logs is off)"
	case !l.AuditLogReadable:
		return false, "audit log " + l.AuditLogPath + " exists but is not readable by this user"
	}
	return true, ""
}

// Audit-policy subcategory GUIDs (Microsoft documents these in auditpol output).
const (
	GUIDProcessCreation   = "{0cce922b-69ae-11d9-bed3-505054503030}"
	GUIDUserAccountMgmt   = "{0cce9235-69ae-11d9-bed3-505054503030}"
	GUIDOtherObjectAccess = "{0cce9227-69ae-11d9-bed3-505054503030}"
	GUIDSecuritySysExt    = "{0cce9211-69ae-11d9-bed3-505054503030}"
	// GUIDFilteringConnection covers event 5156, "connection permitted".
	GUIDFilteringConnection = "{0cce9226-69ae-11d9-bed3-505054503030}"
	GUIDFileSystem          = "{0cce921d-69ae-11d9-bed3-505054503030}"
	GUIDRegistry            = "{0cce921e-69ae-11d9-bed3-505054503030}"
)

// AuditsSuccess reports whether the subcategory audits success events.
func (w *Windows) AuditsSuccess(guid, englishName string) (bool, bool) {
	if !w.AuditPolRead {
		return false, false
	}
	v, ok := w.AuditPol[guid]
	if !ok {
		v, ok = w.AuditPol["name:"+strings.ToLower(englishName)]
	}
	if !ok {
		return false, false
	}
	return strings.Contains(strings.ToLower(v), "success"), true
}
