// Package watch places decoy files and raises an alert when something touches
// them. On Linux it uses fanotify permission events, so the kernel tells
// tracecheck which process is opening the file before the open completes. That
// is what makes optional containment possible: the open can be refused.
//
// Decoys contain no real secret. They are marked as decoys inside the file so
// a person who finds one is not misled.
package watch

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Alert is one touch of a decoy.
type Alert struct {
	Time    time.Time `json:"time"`
	Decoy   string    `json:"decoy"`
	Event   string    `json:"event"` // open, modify, access
	PID     int       `json:"pid"`
	PPID    int       `json:"ppid"`
	UID     int       `json:"uid"`
	Comm    string    `json:"comm,omitempty"`
	Exe     string    `json:"exe,omitempty"`
	Cmdline string    `json:"cmdline,omitempty"`
	Chain   []string  `json:"chain,omitempty"` // ancestors, nearest first, as pid:name
	Action  string    `json:"action"`          // allowed, denied, suspended, killed
	Note    string    `json:"note,omitempty"`
}

// Options control watching.
type Options struct {
	Paths     []string
	Contain   string   // alert, deny, suspend, kill
	AllowComm []string // process names that may touch decoys silently
	Emit      func(Alert)
	Ready     func() // called once touches are being reported; may be nil
}

// withAncestors returns pid and every ancestor of it, from a map of process ID
// to parent process ID. Containment never acts on these.
func withAncestors(parents map[int]int, pid int) map[int]bool {
	out := map[int]bool{}
	for pid > 0 && !out[pid] {
		out[pid] = true
		pid = parents[pid]
	}
	return out
}

// protection says why a process that touched a decoy must not be signalled, or
// "" if it may be. The Linux kernel reports process 0 for a process outside the
// watcher's PID namespace, and signalling 0 would hit our own process group.
func protection(pid int, ancestors map[int]bool) string {
	switch {
	case pid <= 0:
		return "the process is outside this PID namespace and cannot be signalled"
	case pid == 1 || ancestors[pid]:
		return "process is protected (init, or an ancestor of tracecheck): alert only"
	}
	return ""
}

// parseProcessTable reads "pid,parent" lines.
func parseProcessTable(s string) map[int]int {
	m := map[int]int{}
	for _, l := range strings.Split(s, "\n") {
		a, b, ok := strings.Cut(strings.TrimSpace(l), ",")
		if !ok {
			continue
		}
		p, e1 := strconv.Atoi(a)
		pp, e2 := strconv.Atoi(b)
		if e1 == nil && e2 == nil {
			m[p] = pp
		}
	}
	return m
}

// allowedNames builds the lookup set for --allow-comm on a platform. Linux
// reports at most 15 bytes of a process name; Windows names end in ".exe",
// which the user may leave out.
func allowedNames(goos string, names []string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		switch goos {
		case "windows":
			n = strings.ToLower(n)
			m[n] = true
			if !strings.HasSuffix(n, ".exe") {
				m[n+".exe"] = true
			}
		default:
			if len(n) > 15 {
				n = n[:15]
			}
			m[n] = true
		}
	}
	return m
}

// Contain modes.
const (
	ContainAlert   = "alert"
	ContainDeny    = "deny"
	ContainSuspend = "suspend"
	ContainKill    = "kill"
)

// ValidContain reports whether s is a known mode.
func ValidContain(s string) bool {
	switch s {
	case ContainAlert, ContainDeny, ContainSuspend, ContainKill:
		return true
	}
	return false
}

type decoySpec struct {
	Name    string
	Content string
}

var decoys = []decoySpec{
	{"aws_credentials.bak", "# tracecheck decoy: not a real credential\n[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"},
	{"id_rsa.old", "# tracecheck decoy: not a real key\n-----BEGIN OPENSSH PRIVATE KEY-----\ndHJhY2VjaGVjayBkZWNveSwgbm90IGEgcmVhbCBrZXk=\n-----END OPENSSH PRIVATE KEY-----\n"},
	{"passwords.txt", "# tracecheck decoy: not real passwords\nvpn-admin: decoy-not-a-password\nbackup-db: decoy-not-a-password\n"},
	{"kubeconfig.old", "# tracecheck decoy: not a real cluster\napiVersion: v1\nkind: Config\nclusters:\n- name: decoy\n  cluster:\n    server: https://decoy.invalid:6443\nusers:\n- name: decoy\n  user:\n    token: decoy-not-a-token\n"},
	{".env.backup", "# tracecheck decoy: not real settings\nDATABASE_URL=postgres://decoy:decoy@decoy.invalid:5432/decoy\nAPI_KEY=decoy-not-a-key\n"},
}

// Deploy writes the decoy files into dir and returns their paths. Existing
// files are never overwritten.
func Deploy(dir string) ([]string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	var out, created []string
	fail := func(err error) ([]string, error) {
		Remove(created) // leave nothing half deployed
		return nil, err
	}
	for _, d := range decoys {
		p := filepath.Join(dir, d.Name)
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			if os.IsExist(err) {
				if sameDecoy(p, d.Content) {
					out = append(out, p) // our own decoy from an earlier run
					continue
				}
				return fail(fmt.Errorf("%s already exists and is not a tracecheck decoy; refusing to touch it", p))
			}
			return fail(err)
		}
		_, werr := f.WriteString(d.Content)
		cerr := f.Close()
		if werr == nil {
			werr = cerr
		}
		if werr != nil {
			os.Remove(p)
			return fail(werr)
		}
		out = append(out, p)
		created = append(created, p)
	}
	return out, nil
}

// sameDecoy reports whether p is a regular file (not a link) holding exactly
// the decoy we would have written, so watching never lands on someone else's
// file.
func sameDecoy(p, content string) bool {
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != int64(len(content)) {
		return false
	}
	b, err := os.ReadFile(p)
	return err == nil && string(b) == content
}

// Remove deletes decoy files that still carry the decoy marker.
func Remove(paths []string) {
	for _, p := range paths {
		if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), "tracecheck decoy") {
			os.Remove(p)
		}
	}
}

// Emitter writes alerts as JSON lines to a file and a human line to out.
type Emitter struct {
	mu     sync.Mutex
	file   *os.File
	out    io.Writer
	extra  func(Alert)
	Count  int
	Denied int
}

// NewEmitter opens logPath for appending (empty = no file).
func NewEmitter(logPath string, out io.Writer, extra func(Alert)) (*Emitter, error) {
	e := &Emitter{out: out, extra: extra}
	if logPath != "" {
		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		e.file = f
	}
	return e, nil
}

// Emit records one alert.
func (e *Emitter) Emit(a Alert) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Count++
	if a.Action != "allowed" {
		e.Denied++
	}
	if e.file != nil {
		b, _ := json.Marshal(a)
		e.file.Write(append(b, '\n'))
	}
	if e.out != nil {
		fmt.Fprintf(e.out, "%s ALERT decoy=%s event=%s pid=%d uid=%d exe=%s action=%s chain=%s\n",
			a.Time.Format(time.RFC3339), filepath.Base(a.Decoy), a.Event, a.PID, a.UID, a.Exe, a.Action, strings.Join(a.Chain, " < "))
	}
	if e.extra != nil {
		e.extra(a)
	}
}

// Close closes the log file.
func (e *Emitter) Close() {
	if e.file != nil {
		e.file.Close()
	}
}
