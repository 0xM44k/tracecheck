package sink

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xM44k/tracecheck/internal/match"
)

const nonce = "tc3fa91c07de"

// An auditd event for opening a cron file, as it stands in audit.log.
var opened = []string{
	`type=SYSCALL msg=audit(1790000000.123:41): arch=c000003e syscall=257 success=yes exit=3 pid=900 comm="tracecheck"`,
	`type=PATH msg=audit(1790000000.123:41): item=1 name="/etc/cron.d/tc-` + nonce + `" nametype=CREATE`,
}

// The removal of the same file: a different event that also names it.
var removed = []string{
	`type=SYSCALL msg=audit(1790000000.200:42): arch=c000003e syscall=263 success=yes exit=0 pid=900`,
	`type=PATH msg=audit(1790000000.200:42): item=1 name="/etc/cron.d/tc-` + nonce + `" nametype=DELETE`,
}

var shadow = []string{
	`type=SYSCALL msg=audit(1790000001.000:50): arch=c000003e syscall=257 success=yes exit=3 pid=900`,
	`type=PATH msg=audit(1790000001.000:50): item=0 name="/etc/shadow" nametype=NORMAL`,
}

var cron = match.Spec{Needles: []string{"tc-" + nonce}, AuditSyscalls: []int{257}}
var shadowSpec = match.Spec{Needles: []string{"/etc/shadow"}, PID: 900, Syscalls: []int{257}}

var cronHit = []Hit{{Sink: "auditd", Record: "1790000000.123:41"}}
var shadowHit = []Hit{{Sink: "auditd", Record: "1790000001.000:50"}}

func write(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "copy.log")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func find(t *testing.T, spec match.Spec, hits []Hit, lines ...string) (Delivery, string) {
	t.Helper()
	found, hit, why := Forwarded{Patterns: []string{write(t, lines...)}}.Find(spec, nonce, hits)
	if (found == Arrived) != (hit != nil) {
		t.Fatalf("delivery %q with hit %v", found, hit)
	}
	return found, why
}

func prefixed(prefix string, lines []string) []string {
	var out []string
	for _, l := range lines {
		out = append(out, prefix+l)
	}
	return out
}

func TestForwardedLinux(t *testing.T) {
	// the same syslog-wrapped and JSON-wrapped
	wrapped := prefixed("Nov 30 10:00:01 host audisp-syslog: ", shadow)
	var json []string
	for _, l := range shadow {
		json = append(json, `{"message":"`+strings.ReplaceAll(l, `"`, `\"`)+`"}`)
	}
	otherTime := []string{strings.ReplaceAll(shadow[0], "1790000001.000", "1690000001.000"),
		strings.ReplaceAll(shadow[1], "1790000001.000", "1690000001.000")}
	structured := `{"auditd.syscall":"openat","file.path":"/etc/shadow","process.pid":900}`

	cases := []struct {
		name  string
		spec  match.Spec
		hits  []Hit
		lines []string
		want  Delivery
		why   string
	}{
		{"same event", shadowSpec, shadowHit, shadow, Arrived, ""},
		{"through syslog", shadowSpec, shadowHit, wrapped, Arrived, ""},
		{"inside JSON", shadowSpec, shadowHit, json, Arrived, ""},
		{"only part of the event", shadowSpec, shadowHit, shadow[1:], Missing, "part of the audit event"},
		{"other events only", shadowSpec, shadowHit, opened, Missing, "not this event"},
		{"same serial, another day", shadowSpec, shadowHit, otherTime, Missing, "not this event"},
		{"parsed fields, no marker", shadowSpec, shadowHit, []string{structured}, Unknowable, "no raw audit records"},
		{"empty copy, no marker", shadowSpec, shadowHit, nil, Unknowable, "no raw audit records"},
		{"marker event", cron, cronHit, opened, Arrived, ""},
		{"a later event naming the file is not the action", cron, cronHit, removed, Missing, "not this event"},
		{"marker in a plain line", cron, cronHit, []string{"filewatch: created /etc/cron.d/tc-" + nonce}, Arrived, ""},
		{"parsed fields, marker", cron, cronHit, []string{`{"file.path":"/etc/cron.d/tc-` + nonce + `"}`}, Arrived, ""},
		{"empty copy, marker", cron, cronHit, nil, Missing, "marker is not in the copy"},
		{"someone else's marker", cron, cronHit, []string{"created /etc/cron.d/tc-tc0000000000"}, Missing, "marker is not"},
		{"host saw text only, copy has the audit event", cron, []Hit{{Sink: "syslog"}}, opened, Arrived, ""},
		{"host saw text only, copy has the other event", cron, []Hit{{Sink: "syslog"}}, removed, Missing, "marker is not"},
	}
	for _, c := range cases {
		got, why := find(t, c.spec, c.hits, c.lines...)
		if got != c.want || !strings.Contains(why, c.why) {
			t.Errorf("%s: got %q (%s), want %q (%s)", c.name, got, why, c.want, c.why)
		}
	}
}

func TestForwardedNothingToFollow(t *testing.T) {
	spec := match.Spec{Needles: []string{"02001F907F000001"}, PID: 900, Syscalls: []int{42}}
	if CanFollow(spec, nonce, []Hit{{Sink: "syslog"}}) {
		t.Error("a connection seen only as text cannot be followed")
	}
	if got, why := find(t, spec, nil, "anything"); got != Unknowable || !strings.Contains(why, "no unique marker") {
		t.Errorf("got %q %s", got, why)
	}
}

func TestForwardedWindows(t *testing.T) {
	name := nonce
	spec := match.Spec{Needles: []string{name}, EventID: []int{4720}}
	block := func(id, n string) []string {
		return []string{"Event[0]:", "  Log Name: Security", "  Event ID: " + id, "  Description:", "    Account Name: " + n}
	}
	cases := []struct {
		name  string
		lines []string
		want  Delivery
	}{
		{"wevtutil text", block("4720", name), Arrived},
		{"only the process that did it, text", block("4688", name), Missing},
		{"XML", []string{`<Event><System><EventID>4720</EventID></System><EventData><Data>` + name + `</Data></EventData></Event>`}, Arrived},
		{"XML with attributes", []string{`<EventID Qualifiers='0'>4720</EventID> ` + name}, Arrived},
		{"XML, other event", []string{`<EventID>4688</EventID><Data>net user ` + name + ` /add</Data>`}, Missing},
		{"JSON", []string{`{"EventID":4720,"TargetUserName":"` + name + `"}`}, Arrived},
		{"JSON string id", []string{`{"winlog":{"event_id":"4720"},"user":"` + name + `"}`}, Arrived},
		{"escaped JSON", []string{`{"raw":"{\"EventID\":4720,\"u\":\"` + name + `\"}"}`}, Arrived},
		{"key=value", []string{`EventCode=4720 Account_Name=` + name}, Arrived},
		{"longer id", []string{`EventCode=47201 Account_Name=` + name}, Missing},
		{"no id on the line", []string{`account ` + name + ` was created`}, Unknowable},
		{"absent", []string{`{"EventID":4720,"TargetUserName":"someone"}`}, Missing},
	}
	for _, c := range cases {
		got, why := find(t, spec, []Hit{{Sink: "Security", EventID: 4720}}, c.lines...)
		if got != c.want {
			t.Errorf("%s: got %q (%s), want %q", c.name, got, why, c.want)
		}
	}
}

func TestForwardedFiles(t *testing.T) {
	good, other := write(t, shadow...), write(t, opened...)
	missing := filepath.Join(t.TempDir(), "nothing-here")
	check := func(want Delivery, patterns ...string) {
		t.Helper()
		got, _, why := Forwarded{Patterns: patterns}.Find(shadowSpec, nonce, shadowHit)
		if got != want {
			t.Errorf("%v: got %q (%s), want %q", patterns, got, why, want)
		}
	}
	check(Unknowable, missing)
	check(Arrived, missing, good)
	check(Unknowable, missing, other) // the record may be in the file that could not be read
	check(Arrived, filepath.Join(filepath.Dir(good), "*.log"))
}

func TestForwardedRefusesTheHostsOwnLogs(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "audit.log")
	for _, p := range []string{local, local + ".1", filepath.Join(dir, "collector.log")} {
		if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(dir, "copy-of-nothing.log")
	if err := os.Symlink(local, link); err != nil {
		t.Skip("symlinks are not available:", err)
	}
	mine := LocalLogs(local)
	for _, p := range []string{local, local + ".1", link} {
		if got := (Forwarded{Patterns: []string{p}}).SameAsLocal(mine); got != p {
			t.Errorf("%s was accepted as a copy", p)
		}
	}
	if got := (Forwarded{Patterns: []string{filepath.Join(dir, "collector.log")}}).SameAsLocal(mine); got != "" {
		t.Errorf("a separate file was refused: %s", got)
	}
}
