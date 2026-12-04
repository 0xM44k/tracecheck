package sink

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/0xM44k/tracecheck/internal/match"
)

// Delivery says whether a record the host kept has also reached a copy of its logs somewhere else.
type Delivery string

const (
	Arrived    Delivery = "yes"          // the copy holds a record that shows the action
	Missing    Delivery = "no"           // the copy was searched and does not
	Unknowable Delivery = "unverifiable" // the copy could not answer the question
)

// maxForwardBytes bounds how much of each forwarded file one search reads.
const maxForwardBytes = 64 << 20

// Forwarded searches copies of the host's logs: a collector's output file, or search results exported
// from a SIEM. Patterns are file names, which may contain wildcards.
type Forwarded struct{ Patterns []string }

// Files returns the files the patterns name now.
func (f Forwarded) Files() []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range f.Patterns {
		names, err := filepath.Glob(p)
		if err != nil || len(names) == 0 {
			names = []string{p}
		}
		for _, n := range names {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}

// SameAsLocal returns the first forwarded file that is one of the host's own log files, which would
// make every record look delivered.
func (f Forwarded) SameAsLocal(local []string) string {
	var mine []os.FileInfo
	for _, p := range local {
		if st, err := os.Stat(p); err == nil {
			mine = append(mine, st)
		}
	}
	for _, p := range f.Files() {
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		for _, m := range mine {
			if os.SameFile(st, m) {
				return p
			}
		}
	}
	return ""
}

// marker returns the needles that carry the marker made for this run of a check. Only those cannot
// be in a log by chance.
func marker(spec match.Spec, nonce string) []string {
	tail := strings.ToLower(strings.TrimPrefix(nonce, "tc"))
	var out []string
	for _, n := range spec.Needles {
		if tail != "" && strings.Contains(strings.ToLower(n), tail) {
			out = append(out, n)
		}
	}
	return out
}

// textual reports that a plain log line carrying the marker is enough to recognise the action.
func textual(spec match.Spec, nonce string) bool {
	return len(marker(spec, nonce)) > 0 && spec.PID == 0 && len(spec.Syscalls) == 0
}

func records(hits []Hit) map[string]bool {
	out := map[string]bool{}
	for _, h := range hits {
		if h.Record != "" {
			out[h.Record] = true
		}
	}
	return out
}

// CanFollow reports whether any copy could answer for this check: it needs either an audit event to
// look up or a marker to search for.
func CanFollow(spec match.Spec, nonce string, hits []Hit) bool {
	return len(records(hits)) > 0 || textual(spec, nonce)
}

// Find looks for a check's record. *nonce* is the marker unique to this run of the check, and *hits*
// are the records the host itself holds. It returns what was found and, unless the record arrived,
// why not.
//
// A raw audit record counts only as part of an event that shows the action: the host's own event, or
// one that satisfies the check by itself. Any other line counts when it carries the check's marker,
// so a check without a marker can only be followed through its audit event. A Windows event also has
// to carry one of the event IDs the check expects.
func (f Forwarded) Find(spec match.Spec, nonce string, hits []Hit) (Delivery, *Hit, string) {
	if !CanFollow(spec, nonce, hits) {
		return Unknowable, nil, "this check has no unique marker to look for outside the host"
	}
	var lines []string
	var unread []string
	read := 0
	for _, p := range f.Files() {
		more, err := tailLines(p, maxForwardBytes)
		if err != nil {
			unread = append(unread, err.Error())
			continue
		}
		read++
		lines = append(lines, more...)
	}
	if read == 0 {
		return Unknowable, nil, "no forwarded file could be read: " + strings.Join(unread, "; ")
	}
	var found Delivery
	var hit *Hit
	var why string
	if len(spec.EventID) > 0 {
		found, hit, why = findWindows(lines, spec, nonce)
	} else {
		found, hit, why = findLinux(lines, spec, nonce, records(hits))
	}
	if found != Arrived && len(unread) > 0 {
		// the record may be in the file that could not be read
		return Unknowable, nil, "a forwarded file could not be read: " + strings.Join(unread, "; ")
	}
	return found, hit, why
}

func findLinux(lines []string, spec match.Spec, nonce string, wanted map[string]bool) (Delivery, *Hit, string) {
	events := match.GroupAudit(lines)
	candidates := events
	if len(wanted) > 0 {
		candidates = nil
		for _, e := range events {
			if wanted[e.ID] {
				candidates = append(candidates, e)
			}
		}
	}
	if ev, line, ok := match.Audit(candidates, spec); ok {
		return Arrived, &Hit{Sink: "forwarded", Evidence: line, Record: ev.ID}, ""
	}
	if textual(spec, nonce) {
		var plain []string
		for _, l := range lines {
			if len(match.GroupAudit([]string{l})) == 0 {
				plain = append(plain, l)
			}
		}
		if line, ok := match.Text(plain, match.Spec{Needles: marker(spec, nonce)}); ok {
			return Arrived, &Hit{Sink: "forwarded", Evidence: line}, ""
		}
	}
	switch {
	case len(wanted) > 0 && len(candidates) > 0:
		return Missing, nil, "part of the audit event arrived, without the record that shows the action"
	case len(wanted) > 0 && len(events) > 0:
		return Missing, nil, "the copy holds audit records, but not this event"
	case textual(spec, nonce):
		return Missing, nil, "the marker is not in the copy"
	}
	return Unknowable, nil, "the copy holds no raw audit records, and this check can only be followed through them"
}

// An event ID written on one line, as XML, JSON or key=value exports write it.
var lineEventID = regexp.MustCompile(`(?i)(?:<EventID(?:\s[^>]*)?>|\b(?:event_?id|eventcode)\\?["']?\s*[:=]\s*\\?["']?)(\d{1,5})\b`)

func findWindows(lines []string, spec match.Spec, nonce string) (Delivery, *Hit, string) {
	needles := marker(spec, nonce)
	if len(needles) == 0 {
		return Unknowable, nil, "this check has no unique marker to look for outside the host"
	}
	only := spec
	only.Needles, only.Require = needles, nil
	// `wevtutil qe /f:text` output, where one event spans many lines
	if ev, id, ok := match.WindowsText(strings.Join(lines, "\n"), only); ok {
		return Arrived, &Hit{Sink: "forwarded", Evidence: ev, EventID: id}, ""
	}
	blocks := slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, "Event[") })
	elsewhere, unnamed := false, false
	for _, l := range lines {
		if _, ok := match.Text([]string{l}, match.Spec{Needles: needles}); !ok {
			continue
		}
		m := lineEventID.FindStringSubmatch(l)
		switch {
		case m != nil:
			id, _ := strconv.Atoi(m[1])
			if slices.Contains(spec.EventID, id) {
				return Arrived, &Hit{Sink: "forwarded", Evidence: match.Trim(l, 220), EventID: id}, ""
			}
			elsewhere = true
		case blocks:
			elsewhere = true
		default:
			unnamed = true
		}
	}
	switch {
	case unnamed:
		return Unknowable, nil, "the marker is in the copy, on a line that does not say which event it is"
	case elsewhere:
		return Missing, nil, fmt.Sprintf("the marker arrived only in other events, not in event %s", ids(spec.EventID))
	}
	return Missing, nil, "the marker is not in the copy"
}

func ids(list []int) string {
	var s []string
	for _, n := range list {
		s = append(s, strconv.Itoa(n))
	}
	return strings.Join(s, " or ")
}
