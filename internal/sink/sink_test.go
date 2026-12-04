package sink

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0xM44k/tracecheck/internal/match"
	"github.com/0xM44k/tracecheck/internal/runner"
)

func TestJournal_IgnoresEntriesOlderThanTheCheck(t *testing.T) {
	f := &runner.Fake{}
	spec := match.Spec{Needles: []string{"tcabc"}, Since: time.Unix(1700000000, 0)}
	if _, err := (Journal{R: f}).Query(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	args := strings.Join(f.Calls[0].Args, " ")
	if !strings.Contains(args, "--since=@1699999999") {
		t.Errorf("args = %s", args)
	}
	if strings.Contains(args, "tcabc") {
		t.Error("the needle must never appear on a command line")
	}
}

func TestXPath(t *testing.T) {
	now := time.Unix(1700000010, 0)
	got := xpath(match.Spec{EventID: []int{3, 5156}, Since: time.Unix(1700000000, 0)}, now)
	want := "*[System[(EventID=3 or EventID=5156) and TimeCreated[timediff(@SystemTime) <= 15000]]]"
	if got != want {
		t.Errorf("got %s", got)
	}
	if xpath(match.Spec{}, now) != "" {
		t.Error("no filter expected for an unfiltered spec")
	}
}

func TestEventLog_PassesFilterAndNoNeedle(t *testing.T) {
	f := &runner.Fake{}
	spec := match.Spec{Needles: []string{"tcabc"}, EventID: []int{4720}}
	if _, err := (EventLog{R: f, Channel: "Security", Label: "Security"}).Query(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	args := strings.Join(f.Calls[0].Args, " ")
	if !strings.Contains(args, "/q:*[System[(EventID=4720)]]") || strings.Contains(args, "tcabc") {
		t.Errorf("args = %s", args)
	}
}

// auditd can rotate its log between an action and the search for it.
func TestAuditLogReadsRotatedFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	since := time.Now().Add(-time.Minute)
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	event := `type=PATH msg=audit(` + stamp + `.000:7): name="/etc/cron.d/tc-tc0123456789"` + "\n"
	if err := os.WriteFile(path+".1", []byte(event), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("type=DAEMON_ROTATE msg=audit("+stamp+".100:8): op=rotate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := match.Spec{Needles: []string{"tc-tc0123456789"}, Since: since}
	hit, err := AuditLog{Path: path}.Query(context.Background(), spec)
	if err != nil || hit == nil {
		t.Fatalf("event in the rotated file not found: %v %v", hit, err)
	}
	// A rotated file that was last written before the check started is not read.
	old := since.Add(-time.Hour)
	if err := os.Chtimes(path+".1", old, old); err != nil {
		t.Fatal(err)
	}
	if hit, _ := (AuditLog{Path: path}).Query(context.Background(), spec); hit != nil {
		t.Errorf("an old rotated file was searched: %v", hit)
	}
}

func TestAuditMarkNoticesLostRecords(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("auditd rotation renames a file that is held open, which Windows refuses")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "audit.log")
	write := func(path, body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rotate := func(from, to string) {
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
	}
	write(log, "old record\n")
	m := AuditLog{Path: log}.Mark()
	defer m.Close()
	if why := m.Lost(); why != "" {
		t.Errorf("untouched log: %s", why)
	}
	rotate(log, log+".1")
	write(log, "new\n")
	if why := m.Lost(); why != "" {
		t.Errorf("rotated once, still there: %s", why)
	}
	rotate(log+".1", log+".2")
	rotate(log, log+".1")
	write(log, "newer\n")
	if why := m.Lost(); why != "" {
		t.Errorf("rotated twice, still there: %s", why)
	}
	if err := os.Remove(log + ".2"); err != nil {
		t.Fatal(err)
	}
	if why := m.Lost(); !strings.Contains(why, "rotated away") {
		t.Errorf("marked file removed: %q", why)
	}
}

func TestAuditMarkNoticesTruncationAndFloods(t *testing.T) {
	log := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(log, []byte("a long enough first record\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := AuditLog{Path: log}.Mark()
	defer m.Close()
	if err := os.Truncate(log, 3); err != nil {
		t.Fatal(err)
	}
	if why := m.Lost(); !strings.Contains(why, "truncated") {
		t.Errorf("truncated: %q", why)
	}
	if err := os.Truncate(log, maxAuditBytes+1024); err != nil { // sparse file
		t.Fatal(err)
	}
	if why := m.Lost(); !strings.Contains(why, "more than") {
		t.Errorf("flooded: %q", why)
	}
}

func TestAHostWithoutAnAuditLogHasLostNothing(t *testing.T) {
	a := AuditLog{Path: filepath.Join(t.TempDir(), "audit.log")}
	if ok, _ := a.Available(); ok {
		t.Fatal("a missing log was reported available")
	}
	m := a.Mark()
	defer m.Close()
	if why := m.Lost(); why != "" {
		t.Errorf("Lost() = %q", why)
	}
}

func TestAuditMarkReportsAnUnreadableLog(t *testing.T) {
	m := AuditLog{Path: "audit\x00log"}.Mark() // fails with something other than "not found"
	defer m.Close()
	if why := m.Lost(); !strings.Contains(why, "could not be read") {
		t.Errorf("Lost() = %q", why)
	}
}

// When the newest events fill the whole window, the check's own event may have been pushed out,
// so "not found" must be an error and not a clean miss.
func TestEventLog_FullWindowWithoutAMatchIsAnError(t *testing.T) {
	spec := match.Spec{Needles: []string{"tcabc"}, EventID: []int{13}}
	events := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteString("Event[" + strconv.Itoa(i) + "]:\n  Event ID: 13\n  TargetObject: HKU\\x\n\n")
		}
		return b.String()
	}
	run := func(n int) (*Hit, error) {
		f := &runner.Fake{Out: map[string]string{}}
		f.Out["wevtutil qe Microsoft-Windows-Sysmon/Operational /q:*[System[(EventID=13)]] /c:"+strconv.Itoa(eventWindow)+" /rd:true /f:text"] = events(n)
		return EventLog{R: f, Channel: "Microsoft-Windows-Sysmon/Operational", Label: "Sysmon"}.Query(context.Background(), spec)
	}
	if hit, err := run(eventWindow - 1); hit != nil || err != nil {
		t.Errorf("a window with room left is a clean miss: %v %v", hit, err)
	}
	if _, err := run(eventWindow); err == nil {
		t.Error("a full window without a match must not read as a clean miss")
	}
}
