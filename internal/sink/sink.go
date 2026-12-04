// Package sink reads the places a host already sends security telemetry to.
// None of them is written to by tracecheck; they are only searched.
package sink

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/0xM44k/tracecheck/internal/auditfile"
	"github.com/0xM44k/tracecheck/internal/match"
	"github.com/0xM44k/tracecheck/internal/runner"
)

// Hit is one piece of telemetry that belongs to a canary.
type Hit struct {
	Sink     string `json:"sink"`
	Evidence string `json:"evidence"`
	EventID  int    `json:"event_id,omitempty"`
	Record   string `json:"audit_event,omitempty"` // auditd only: the event's ID
}

// Sink is one telemetry destination.
type Sink interface {
	Name() string
	Available() (bool, string)
	Query(ctx context.Context, s match.Spec) (*Hit, error)
}

// tailLines returns the lines in roughly the last max bytes of a file.
func tailLines(path string, max int64) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	lines, _, err := tail(f, max)
	return lines, err
}

// tail reads the last max bytes of an open file as lines, and returns how many
// bytes the file held.
func tail(f *os.File, max int64) ([]string, int64, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if st.Size() > max {
		if _, err := f.Seek(st.Size()-max, io.SeekStart); err != nil {
			return nil, 0, err
		}
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, 0, err
	}
	lines := strings.Split(string(b), "\n")
	if st.Size() > max && len(lines) > 0 {
		lines = lines[1:] // first line is probably cut
	}
	return lines, st.Size(), nil
}

// AuditLog searches auditd's log file.
type AuditLog struct{ Path string }

func (AuditLog) Name() string { return "auditd" }

func (a AuditLog) Available() (bool, string) {
	f, err := auditfile.Open(a.Path)
	if err != nil {
		return false, "cannot read " + a.Path + ": " + err.Error()
	}
	f.Close()
	return true, ""
}

// maxAuditBytes bounds how much audit log one search reads.
const maxAuditBytes = 64 << 20

// recentLines returns the log lines that can be newer than since, oldest first.
// auditd may rotate the log between an action and the search for it, so rotated
// files written to since then (path.1, path.2, ...) are read too.
//
// The files are all opened before any is read, newest first. Rotation only moves
// a file to a higher number, so a rotation in between can show a file twice but
// cannot step over one.
func recentLines(path string, since time.Time) ([]string, error) {
	current, err := auditfile.Open(path)
	if err != nil {
		return nil, err
	}
	if since.IsZero() {
		defer current.Close()
		lines, _, err := tail(current, maxAuditBytes)
		return lines, err
	}
	open := []*os.File{current}
	defer func() {
		for _, f := range open {
			f.Close()
		}
	}()
	seen := []os.FileInfo{}
	if st, err := current.Stat(); err == nil {
		seen = append(seen, st)
	}
	var total int64
	for i, missing := 1, 0; missing < 2 && total < maxAuditBytes; i++ {
		f, err := os.Open(path + "." + strconv.Itoa(i))
		if err != nil {
			missing++ // a number is briefly absent while the files are renamed
			continue
		}
		missing = 0
		st, err := f.Stat()
		if err != nil || st.ModTime().Before(since.Add(-time.Second)) {
			f.Close()
			break
		}
		dup := false
		for _, s := range seen {
			dup = dup || os.SameFile(s, st)
		}
		if dup {
			f.Close()
			continue
		}
		seen, open, total = append(seen, st), append(open, f), total+st.Size()
	}
	var lines []string
	budget := int64(maxAuditBytes)
	for _, f := range open { // newest first, so the budget goes to recent records
		more, size, err := tail(f, budget)
		if err != nil {
			return nil, err
		}
		lines = append(more, lines...)
		if budget -= size; budget <= 0 {
			break
		}
	}
	return lines, nil
}

// Retention is implemented by a sink whose records can be present on the host
// and still be out of a search's reach.
type Retention interface {
	// Mark notes where the records stand now.
	Mark() Mark
}

// Mark remembers a point in a sink's records.
type Mark interface {
	// Lost says why records written since the mark may not be searchable, or
	// returns "" if all of them are or the host keeps no such records.
	Lost() string
	Close()
}

type auditMark struct {
	path  string
	file  *os.File // held open so its identity cannot pass to a new file
	start os.FileInfo
	err   error // why the log could not be opened, when it exists
}

// Mark notes the current audit log file and its size.
func (a AuditLog) Mark() Mark {
	m := &auditMark{path: a.Path}
	f, err := auditfile.Open(a.Path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			m.err = err
		}
		return m
	}
	if st, err := f.Stat(); err == nil {
		m.file, m.start = f, st
	} else {
		m.err = err
		f.Close()
	}
	return m
}

func (m *auditMark) Close() {
	if m.file != nil {
		m.file.Close()
	}
}

func (m *auditMark) Lost() string {
	if m.err != nil {
		return "the audit log could not be read, so a record in it would not be seen: " + m.err.Error()
	}
	if m.start == nil {
		return "" // this host has no audit log
	}
	var written int64
	for i, missing := 0, 0; missing < 2; i++ {
		name := m.path
		if i > 0 {
			name += "." + strconv.Itoa(i)
		}
		st, err := os.Stat(name)
		if err != nil {
			missing++
			continue
		}
		missing = 0
		if !os.SameFile(m.start, st) {
			written += st.Size()
			continue
		}
		switch {
		case st.Size() < m.start.Size():
			return "the audit log was truncated during this check"
		case written+st.Size()-m.start.Size() > maxAuditBytes:
			return fmt.Sprintf("more than %d MB of audit records arrived during this check, more than is searched", maxAuditBytes>>20)
		}
		return ""
	}
	return "the audit log was rotated away during this check, so its record may be gone"
}

func (a AuditLog) Query(_ context.Context, s match.Spec) (*Hit, error) {
	lines, err := recentLines(a.Path, s.Since)
	if err != nil {
		return nil, err
	}
	if event, ev, ok := match.Audit(match.GroupAudit(lines), s); ok {
		return &Hit{Sink: a.Name(), Evidence: ev, Record: event.ID}, nil
	}
	return nil, nil
}

// Journal searches the systemd journal. The needle is never passed on the
// command line, otherwise an execve audit rule would log the search itself.
type Journal struct{ R runner.Runner }

func (Journal) Name() string { return "journald" }

func (j Journal) Available() (bool, string) {
	if !runner.Have("journalctl") {
		return false, "journalctl is not installed"
	}
	return true, ""
}

func (j Journal) Query(ctx context.Context, s match.Spec) (*Hit, error) {
	args := []string{"--no-pager", "-o", "short", "-n", "5000"}
	if !s.Since.IsZero() {
		args = append(args, "--since=@"+strconv.FormatInt(s.Since.Unix()-1, 10))
	}
	out, err := j.R.Run(ctx, "journalctl", args...)
	if err != nil {
		return nil, err
	}
	if ev, ok := match.Text(strings.Split(string(out), "\n"), s); ok {
		return &Hit{Sink: j.Name(), Evidence: ev}, nil
	}
	return nil, nil
}

// SyslogFiles searches classic syslog files.
type SyslogFiles struct{ Paths []string }

func (SyslogFiles) Name() string { return "syslog" }

func (s SyslogFiles) Available() (bool, string) {
	for _, p := range s.Paths {
		if f, err := os.Open(p); err == nil {
			f.Close()
			return true, ""
		}
	}
	return false, "no readable syslog file"
}

func (s SyslogFiles) Query(_ context.Context, sp match.Spec) (*Hit, error) {
	for _, p := range s.Paths {
		lines, err := tailLines(p, 4<<20)
		if err != nil {
			continue
		}
		if ev, ok := match.Text(lines, sp); ok {
			return &Hit{Sink: s.Name(), Evidence: ev}, nil
		}
	}
	return nil, nil
}

// EventLog searches one Windows event log channel through wevtutil.
type EventLog struct {
	R       runner.Runner
	Channel string
	Label   string
}

func (e EventLog) Name() string { return e.Label }

func (e EventLog) Available() (bool, string) { return true, "" }

func (e EventLog) Query(ctx context.Context, s match.Spec) (*Hit, error) {
	args := []string{"qe", e.Channel}
	if q := xpath(s, time.Now()); q != "" {
		args = append(args, "/q:"+q)
	}
	args = append(args, "/c:"+strconv.Itoa(eventWindow), "/rd:true", "/f:text")
	out, err := e.R.Run(ctx, "wevtutil", args...)
	if err != nil {
		return nil, err
	}
	if ev, id, ok := match.WindowsText(string(out), s); ok {
		return &Hit{Sink: e.Name(), Evidence: ev, EventID: id}, nil
	}
	// A full window means newer events of the wanted kind may have pushed the check's own event out,
	// so not finding it proves nothing. A busy registry log under a broad Sysmon rule does this.
	if len(eventStart.FindAllIndex(out, eventWindow)) >= eventWindow {
		return nil, fmt.Errorf("the %s log returned %d events of the wanted kind since the check without it; the log is busier than the window that is read", e.Channel, eventWindow)
	}
	return nil, nil
}

// eventWindow is how many of the newest matching events are read from a channel.
const eventWindow = 3000

var eventStart = regexp.MustCompile(`(?m)^Event\[\d+\]:`)

// xpath narrows an event log query to the wanted event IDs and to events newer
// than the check, so old events cannot count and busy logs cannot push the
// check's own event out of the result window.
func xpath(s match.Spec, now time.Time) string {
	var conds []string
	if len(s.EventID) > 0 {
		var ids []string
		for _, id := range s.EventID {
			ids = append(ids, "EventID="+strconv.Itoa(id))
		}
		conds = append(conds, "("+strings.Join(ids, " or ")+")")
	}
	if !s.Since.IsZero() {
		ms := now.Sub(s.Since).Milliseconds() + 5000 // allow for timestamp granularity
		conds = append(conds, "TimeCreated[timediff(@SystemTime) <= "+strconv.FormatInt(ms, 10)+"]")
	}
	if len(conds) == 0 {
		return ""
	}
	return "*[System[" + strings.Join(conds, " and ") + "]]"
}

var syslogPaths = []string{"/var/log/syslog", "/var/log/auth.log", "/var/log/messages", "/var/log/secure"}

// LocalLogs returns the log files a Linux host writes about itself, rotated ones included. None of
// them counts as a copy kept elsewhere.
func LocalLogs(auditLog string) []string {
	var out []string
	for _, p := range append([]string{"/var/log/audit/audit.log", auditLog}, syslogPaths...) {
		if p != "" {
			numbered, _ := filepath.Glob(p + ".*")
			dated, _ := filepath.Glob(p + "-*")
			out = append(append(append(out, p), numbered...), dated...)
		}
	}
	return out
}

// ForOS returns the sinks to search on this platform.
func ForOS(goos, auditLog string, r runner.Runner) []Sink {
	switch goos {
	case "linux":
		return []Sink{
			AuditLog{Path: auditLog},
			Journal{R: r},
			SyslogFiles{Paths: syslogPaths},
		}
	case "windows":
		return []Sink{
			EventLog{R: r, Channel: "Security", Label: "Security"},
			EventLog{R: r, Channel: "Microsoft-Windows-Sysmon/Operational", Label: "Sysmon"},
			EventLog{R: r, Channel: "Microsoft-Windows-PowerShell/Operational", Label: "PowerShell"},
			EventLog{R: r, Channel: "Microsoft-Windows-TaskScheduler/Operational", Label: "TaskScheduler"},
			EventLog{R: r, Channel: "System", Label: "System"},
		}
	}
	return nil
}
