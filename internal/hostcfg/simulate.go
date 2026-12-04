package hostcfg

// This file walks the loaded audit rules the way the kernel's filter does, for
// one system call a check is about to make. Anything it cannot evaluate makes
// the answer "unknown"; it is never assumed.

import (
	"fmt"
	slashpath "path" // audit rules name Linux paths, whatever this is built for
	"strconv"
	"strings"
)

// Process describes the tracecheck process as audit rule fields see it.
type Process struct {
	AUID        uint32 `json:"auid"` // login uid; 4294967295 when unset
	AUIDKnown   bool   `json:"auid_known"`
	UID         int    `json:"uid"`
	EUID        int    `json:"euid"`
	GID         int    `json:"gid"`
	EGID        int    `json:"egid"`
	Arch        string `json:"arch"` // b64 or b32
	SELinux     bool   `json:"selinux"`
	SELinuxType string `json:"selinux_type,omitempty"`
}

const auidUnset = 4294967295

// AccountChange marks an event that a program reports to audit itself, so no
// system call rule is involved.
const AccountChange = "account-change"

// Event is one system call a check makes.
type Event struct {
	Syscall string
	Paths   []string       // files the call acts on, if any
	Perm    byte           // access class: 'r', 'w', 'a' or 'x'; 0 for none
	Success bool           //
	Exit    int64          // return value when it is known
	HasExit bool           //
	Args    map[int]uint64 // arguments with known values, by position
	Exe     string         // program the process runs when the call returns
	Records []string       // record types the evidence needs, all of them
	AnyOf   []string       // record types of which one must be kept
}

type tri int

const (
	no tri = iota
	maybe
	yes
)

type field struct{ name, op, value string }

type auditRule struct {
	index    int // position in the loaded list
	text     string
	action   string // always, never
	list     string // exit, task, exclude, ...
	syscalls []string
	fields   []field
	compares []field
	watch    string // path of a -w rule
}

func splitExpr(s string) (field, bool) {
	i := strings.IndexAny(s, "!<>=&")
	if i <= 0 {
		return field{}, false
	}
	for _, op := range []string{"!=", ">=", "<=", "&=", "=", ">", "<", "&"} {
		if strings.HasPrefix(s[i:], op) {
			return field{s[:i], op, s[i+len(op):]}, true
		}
	}
	return field{}, false
}

// parseRule reads one line of `auditctl -l` output (or of a rules file).
func parseRule(text string) (auditRule, bool) {
	r := auditRule{text: text}
	f := strings.Fields(text)
	perm := ""
	for i := 0; i+1 < len(f); i++ {
		v := f[i+1]
		switch f[i] {
		case "-w":
			r.watch, r.action, r.list = v, "always", "exit"
		case "-p":
			perm = v
		case "-a", "-A":
			for _, p := range strings.Split(v, ",") {
				if p == "always" || p == "never" {
					r.action = p
				} else {
					r.list = p
				}
			}
		case "-S":
			r.syscalls = append(r.syscalls, strings.Split(v, ",")...)
		case "-F":
			if e, ok := splitExpr(v); ok {
				r.fields = append(r.fields, e)
			}
		case "-C":
			if e, ok := splitExpr(v); ok {
				r.compares = append(r.compares, e)
			}
		default:
			continue
		}
		i++
	}
	if r.watch != "" && perm != "" {
		r.fields = append(r.fields, field{"perm", "=", perm})
	}
	return r, r.action != "" && r.list != ""
}

func (l *Linux) real(p string) string {
	if l.resolve != nil {
		return l.resolve(p)
	}
	return slashpath.Clean(p)
}

// target returns the path a rule is tied to and whether it covers a whole tree.
// A rule on a single file is kept by the kernel in a separate list.
func (l *Linux) target(r auditRule) (path string, tree, ok bool) {
	if r.watch != "" {
		p := l.real(r.watch)
		return p, l.isDir == nil || l.isDir(p) || strings.HasSuffix(r.watch, "/"), true
	}
	for _, f := range r.fields {
		switch f.name {
		case "path":
			return l.real(f.value), false, true
		case "dir":
			return l.real(f.value), true, true
		}
	}
	return "", false, false
}

func under(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/")
}

func truth(b bool) tri {
	if b {
		return yes
	}
	return no
}

func compare(have uint64, op string, want uint64) tri {
	switch op {
	case "=":
		return truth(have == want)
	case "!=":
		return truth(have != want)
	case ">":
		return truth(have > want)
	case ">=":
		return truth(have >= want)
	case "<":
		return truth(have < want)
	case "<=":
		return truth(have <= want)
	case "&":
		return truth(have&want != 0)
	case "&=":
		return truth(have&want == want)
	}
	return maybe
}

var errnos = map[string]int64{"EPERM": 1, "ENOENT": 2, "EIO": 5, "ENXIO": 6, "EBADF": 9, "EAGAIN": 11,
	"ENOMEM": 12, "EACCES": 13, "EFAULT": 14, "EBUSY": 16, "EEXIST": 17, "EXDEV": 18, "ENODEV": 19,
	"ENOTDIR": 20, "EISDIR": 21, "EINVAL": 22, "EROFS": 30, "ENOSYS": 38, "ECONNREFUSED": 111, "EINPROGRESS": 115}

func parseExit(s string) (int64, bool) {
	neg := strings.HasPrefix(s, "-")
	if n, ok := errnos[strings.TrimPrefix(s, "-")]; ok {
		if neg {
			return -n, true
		}
		return n, true
	}
	n, err := strconv.ParseInt(s, 0, 64)
	return n, err == nil
}

func parseID(s string) (uint64, bool) {
	if s == "unset" || s == "-1" {
		return auidUnset, true
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil
}

func (p Process) id(name string) (uint64, bool) {
	switch name {
	case "auid", "loginuid":
		return uint64(p.AUID), p.AUIDKnown
	case "uid":
		return uint64(p.UID), true
	case "euid", "suid", "fsuid":
		return uint64(p.EUID), true
	case "gid":
		return uint64(p.GID), true
	case "egid", "sgid", "fsgid":
		return uint64(p.EGID), true
	}
	return 0, false
}

var permLetter = map[byte]string{'r': "r", 'w': "w", 'a': "a", 'x': "x"}

func (l *Linux) matchField(r auditRule, f field, ev Event) tri {
	p := l.Proc
	switch f.name {
	case "arch":
		if f.value != "b64" && f.value != "b32" {
			return maybe
		}
		if p.Arch == "" {
			return maybe
		}
		return truth((f.value == p.Arch) == (f.op != "!="))
	case "path", "dir":
		want, tree, _ := l.target(r)
		hit := false
		for _, path := range ev.Paths {
			got := l.real(path)
			// Creating or removing a file also names the directory it is in.
			if (tree && under(got, want)) || got == want || (ev.Perm == 'w' && slashpath.Dir(got) == want) {
				hit = true
			}
		}
		return truth(hit)
	case "perm":
		return truth(ev.Perm != 0 && strings.Contains(f.value, permLetter[ev.Perm]))
	case "auid", "loginuid", "uid", "euid", "suid", "fsuid", "gid", "egid", "sgid", "fsgid":
		have, known := p.id(f.name)
		want, ok := parseID(f.value)
		if !known || !ok {
			return maybe
		}
		return compare(have, f.op, want)
	case "success":
		got := uint64(0)
		if ev.Success {
			got = 1
		}
		want, err := strconv.ParseUint(f.value, 10, 64)
		if err != nil {
			return maybe
		}
		return compare(got, f.op, want)
	case "exit":
		want, ok := parseExit(f.value)
		if !ok {
			return maybe
		}
		if ev.HasExit && (f.op == "=" || f.op == "!=") {
			return truth((ev.Exit == want) == (f.op == "="))
		}
		// A successful call never returns an error number.
		if ev.Success && want < 0 && f.op == "=" {
			return no
		}
		return maybe
	case "a0", "a1", "a2", "a3":
		have, known := ev.Args[int(f.name[1]-'0')]
		want, err := strconv.ParseInt(f.value, 0, 64)
		if !known || err != nil {
			return maybe
		}
		return compare(have, f.op, uint64(want))
	case "exe":
		if ev.Exe == "" || (f.op == "=" && l.ExeUnreliable) {
			return maybe
		}
		return truth((l.real(f.value) == l.real(ev.Exe)) == (f.op != "!="))
	case "key", "filterkey":
		return yes
	}
	if strings.HasPrefix(f.name, "subj_") || strings.HasPrefix(f.name, "obj_") {
		switch {
		case !p.SELinux:
			return no // without a security module that labels processes, such a field matches nothing
		case f.name == "subj_type" && p.SELinuxType != "" && (f.op == "=" || f.op == "!="):
			return truth((p.SELinuxType == f.value) == (f.op == "="))
		}
	}
	return maybe
}

// match returns whether the rule applies to the event, and the first condition
// that rules it out or cannot be decided.
func (l *Linux) match(r auditRule, ev Event) (tri, string) {
	if len(r.syscalls) > 0 {
		res := no
		for _, s := range r.syscalls {
			switch {
			case s == "all" || s == ev.Syscall:
				res = yes
			case res == no && s != "" && s[0] >= '0' && s[0] <= '9':
				res = maybe // a bare system call number
			}
		}
		if res != yes {
			return res, "-S " + strings.Join(r.syscalls, ",")
		}
	}
	fields := r.fields
	if r.watch != "" {
		fields = append([]field{{"path", "=", r.watch}}, fields...)
	}
	result, why := yes, ""
	for _, f := range fields {
		switch m := l.matchField(r, f, ev); m {
		case no:
			return no, f.name + f.op + f.value
		case maybe:
			result, why = maybe, f.name+f.op+f.value
		}
	}
	for _, c := range r.compares {
		a, aok := l.Proc.id(c.name)
		b, bok := l.Proc.id(c.value)
		m := maybe
		if aok && bok {
			m = compare(a, c.op, b)
		}
		switch m {
		case no:
			return no, c.name + c.op + c.value
		case maybe:
			result, why = maybe, c.name+c.op+c.value
		}
	}
	return result, why
}

type outcome struct {
	action string // always, never, or "" for no match
	text   string // the rule
	doubt  string // the condition that could not be decided
	index  int    // position of the rule in the loaded list
}

// first returns every outcome the first matching rule of a list can have.
func (l *Linux) first(rules []auditRule, ev Event) []outcome {
	var out []outcome
	for _, r := range rules {
		switch m, why := l.match(r, ev); m {
		case yes:
			return append(out, outcome{r.action, r.text, "", r.index})
		case maybe:
			out = append(out, outcome{r.action, r.text, why, r.index})
		}
	}
	return append(out, outcome{})
}

// dropped reports whether the exclude rules remove one record type.
func (l *Linux) dropped(rules []auditRule, record string) (tri, string) {
	result, text := no, ""
	for _, r := range rules {
		m := yes
		for _, f := range r.fields {
			v := maybe
			if f.name == "msgtype" && (f.op == "=" || f.op == "!=") {
				v = truth(strings.EqualFold(f.value, record) == (f.op == "="))
			}
			if v < m {
				m = v
			}
		}
		if m > result {
			result, text = m, r.text
		}
	}
	return result, text
}

// userRule says whether a rule on the user list can apply to the record another
// program sends. That program's identity is not known, so only the record type
// and security labels can rule it out.
func (l *Linux) userRule(r auditRule, ev Event) tri {
	result := yes
	for _, f := range r.fields {
		m := maybe
		switch {
		case f.name == "msgtype" && (f.op == "=" || f.op == "!="):
			m = no
			for _, rec := range ev.Records {
				if strings.EqualFold(f.value, rec) == (f.op == "=") {
					m = yes
				}
			}
		case strings.HasPrefix(f.name, "subj_") && !l.Proc.SELinux:
			m = no
		}
		if m < result {
			result = m
		}
	}
	return result
}

// excluded reports whether exclude rules leave the event without its evidence:
// one of the needed record types is dropped, or every one of the alternatives.
func (l *Linux) excluded(rules []auditRule, ev Event) (tri, string) {
	result, text := no, ""
	for _, rec := range ev.Records {
		if m, by := l.dropped(rules, rec); m > result {
			result, text = m, by
		}
	}
	if len(ev.AnyOf) > 0 {
		all, by := yes, ""
		for _, rec := range ev.AnyOf {
			if m, t := l.dropped(rules, rec); m < all {
				all = m
			} else if t != "" {
				by = t
			}
		}
		if all > result {
			result, text = all, by
		}
	}
	return result, text
}

// Decide says whether the loaded rules make the kernel record the event.
func (l *Linux) Decide(ev Event) (Prediction, string) {
	var task, excl, user, other, file []auditRule
	for i, text := range l.Rules {
		r, ok := parseRule(text)
		if !ok {
			continue
		}
		r.index = i // `auditctl -l` lists rules in the order the kernel ranks them
		switch r.list {
		case "task":
			task = append(task, r)
		case "exclude":
			excl = append(excl, r)
		case "user":
			user = append(user, r)
		case "exit":
			if _, isTree, tied := l.target(r); tied && !isTree {
				file = append(file, r)
			} else {
				other = append(other, r)
			}
		}
	}
	for _, r := range task {
		if ev.Syscall == AccountChange {
			break
		}
		if r.action == "never" && len(r.fields) == 0 {
			return PredBlind, fmt.Sprintf("`%s` turns off system call auditing for new processes", r.text)
		}
		if r.action == "never" {
			return PredUnknown, fmt.Sprintf("`%s` may turn off system call auditing for this process", r.text)
		}
		if len(r.fields) == 0 {
			break
		}
	}
	dropped, by := l.excluded(excl, ev)
	if ev.Syscall == AccountChange {
		// Other rules can still record the command line, so a filter that drops
		// the account record leaves the answer open.
		if dropped != no {
			return PredUnknown, fmt.Sprintf("`%s` may drop the account record", by)
		}
		for _, r := range user {
			if r.action == "never" && l.userRule(r, ev) != no {
				return PredUnknown, fmt.Sprintf("`%s` may suppress the account record", r.text)
			}
		}
		return PredSeen, "useradd reports account changes to the audit daemon without any rule"
	}
	if dropped == yes {
		return PredBlind, fmt.Sprintf("`%s` drops a record type this check relies on", by)
	}

	seen, unseen := "", outcome{}
	canSee, canMiss := false, false
	doubt := ""
	note := func(o outcome) {
		if o.doubt != "" {
			doubt = fmt.Sprintf("depends on %s in `%s`", o.doubt, o.text)
		}
	}
	finish := func(o outcome) {
		if o.action == "always" {
			canSee, seen = true, o.text
		} else {
			canMiss = true
			if unseen.action == "" {
				unseen = o
			}
		}
	}
	// A rule on a single file beats the other rules only if it comes earlier in
	// the list. Where a call names several files, the first of them with such a
	// rule decides.
	for _, o := range l.first(other, ev) {
		note(o)
		limit := len(l.Rules)
		if o.action != "" {
			limit = o.index
		}
		paths := ev.Paths
		var walk func(int)
		walk = func(i int) {
			if i == len(paths) {
				finish(o)
				return
			}
			one := ev
			one.Paths = paths[i : i+1]
			var earlier []auditRule
			for _, r := range file {
				if r.index < limit {
					earlier = append(earlier, r)
				}
			}
			for _, f := range l.first(earlier, one) {
				note(f)
				if f.action == "" {
					walk(i + 1)
				} else {
					finish(f)
				}
			}
		}
		walk(0)
	}
	switch {
	case canSee && canMiss:
		return PredUnknown, doubt
	case canSee && dropped == maybe:
		return PredUnknown, fmt.Sprintf("`%s` may drop a record type this check relies on", by)
	case canSee:
		return PredSeen, fmt.Sprintf("`%s` records %s", seen, ev.Syscall)
	case unseen.action == "never":
		return PredBlind, fmt.Sprintf("`%s` suppresses it", unseen.text)
	}
	return PredBlind, l.nearest(append(file, other...), ev)
}

// nearest explains a miss: the first recording rule that names this system call
// or file but has a condition this process does not meet.
func (l *Linux) nearest(rules []auditRule, ev Event) string {
	for _, r := range rules {
		if r.action != "always" {
			continue
		}
		_, _, tied := l.target(r)
		named := false
		for _, s := range r.syscalls {
			named = named || s == ev.Syscall
		}
		if !named && !tied {
			continue
		}
		_, why := l.match(r, ev)
		if strings.HasPrefix(why, "path") || strings.HasPrefix(why, "dir") || strings.HasPrefix(why, "-S") ||
			strings.HasPrefix(why, "arch") || strings.HasPrefix(why, "perm") {
			continue
		}
		note := ""
		if strings.HasPrefix(why, "auid") && l.Proc.AUID == auidUnset {
			note = " (this process has no login uid)"
		}
		return fmt.Sprintf("no loaded audit rule matches; `%s` needs %s%s", r.text, why, note)
	}
	return "no loaded audit rule matches this " + ev.Syscall + " call"
}

// DecideAny combines the calls one check makes: recording any of them is enough.
func (l *Linux) DecideAny(events ...Event) (Prediction, string) {
	best, why := PredBlind, ""
	for _, ev := range events {
		p, reason := l.Decide(ev)
		switch {
		case p == PredSeen:
			return p, reason
		case p == PredUnknown && best != PredUnknown, why == "":
			best, why = p, reason
		}
	}
	return best, why
}
