package hostcfg

import (
	"strings"
	"testing"
)

const unset = uint32(auidUnset)

// host is a root tracecheck process on a 64-bit machine with these rules loaded.
func host(auid uint32, rules ...string) *Linux {
	files := map[string]bool{"/etc/shadow": true, "/usr/bin/dash": true, "/bin/dash": true, "/lib/ld.so": true}
	return &Linux{Rules: rules, Proc: Process{AUID: auid, AUIDKnown: true, Arch: "b64"},
		isDir: func(p string) bool { return !files[p] }}
}

func execve() Event {
	return Event{Syscall: "execve", Paths: []string{"/usr/bin/dash"}, Perm: 'x', Success: true, HasExit: true,
		Records: []string{"SYSCALL", "EXECVE"}}
}

// execLoader is an exec that names the program and then its loader, as the
// kernel does for a dynamically linked program.
func execLoader() Event {
	e := execve()
	e.Paths = []string{"/usr/bin/dash", "/lib/ld.so"}
	return e
}

func openAt(path string, perm byte, flags uint64) Event {
	return Event{Syscall: "openat", Paths: []string{path}, Perm: perm, Success: true,
		Args: map[int]uint64{2: flags}, Records: []string{"SYSCALL", "PATH"}}
}

func connect() Event {
	return Event{Syscall: "connect", Success: true, HasExit: true, Args: map[int]uint64{2: 0x10},
		Records: []string{"SYSCALL", "SOCKADDR"}}
}

// The expected answers about rule order were observed on a live 6.18 kernel.
func TestDecide(t *testing.T) {
	shadowRead := openAt("/etc/shadow", 'r', 0x80000)
	cronWrite := openAt("/etc/cron.d/tc-1", 'w', 0x80241)
	chmod := Event{Syscall: "fchmodat", Paths: []string{"/tmp/x/f"}, Perm: 'a', Success: true, HasExit: true,
		Records: []string{"SYSCALL", "PATH"}}
	cases := []struct {
		name  string
		auid  uint32
		rules []string
		ev    Event
		want  Prediction
	}{
		{"no rules", unset, nil, execve(), PredBlind},
		{"exec rule", unset, []string{"-a always,exit -F arch=b64 -S execve,execveat -F key=tracecheck_exec"}, execve(), PredSeen},
		{"other syscall", unset, []string{"-a always,exit -F arch=b64 -S execve -F key=x"}, connect(), PredBlind},
		{"32-bit only", unset, []string{"-a always,exit -F arch=b32 -S execve,execveat"}, execve(), PredBlind},
		{"every syscall", unset, []string{"-a always,exit -S all -F key=everything"}, connect(), PredSeen},
		{"-S all limited to a file", unset, []string{"-a always,exit -F arch=b64 -S all -F path=/etc/sudoers -F perm=wa"}, connect(), PredBlind},
		{"-S all limited to a program", unset, []string{"-a always,exit -F arch=b64 -S all -F path=/usr/bin/pkexec -F perm=x"}, execve(), PredBlind},
		{"program watch", unset, []string{"-a always,exit -F arch=b64 -S all -F path=/usr/bin/dash -F perm=x"}, execve(), PredSeen},
		{"failures only", unset, []string{"-a always,exit -F arch=b64 -S execve -F exit=-EPERM"}, execve(), PredBlind},
		{"success only", unset, []string{"-a always,exit -F arch=b64 -S connect -F a2=0x10 -F success=1"}, connect(), PredSeen},
		{"other address size", unset, []string{"-a always,exit -F arch=b64 -S connect -F a2=0x1C"}, connect(), PredBlind},
		{"never alone", unset, []string{"-a never,exit -S execve"}, execve(), PredBlind},
		{"never first", unset, []string{"-a never,exit -S execve", "-a always,exit -S execve"}, execve(), PredBlind},
		{"never last", unset, []string{"-a always,exit -S execve", "-a never,exit -S execve"}, execve(), PredSeen},
		{"task never", unset, []string{"-a never,task", "-a always,exit -S execve"}, execve(), PredBlind},
		{"record excluded", unset, []string{"-a always,exclude -F msgtype=EXECVE", "-a always,exit -S execve"}, execve(), PredBlind},
		{"other record excluded", unset, []string{"-a always,exclude -F msgtype=CWD", "-a always,exit -S execve"}, execve(), PredSeen},
		{"login uid unset", unset, []string{"-a always,exit -F arch=b64 -S fchmodat -F auid>=1000 -F auid!=-1"}, chmod, PredBlind},
		{"login uid set", 1000, []string{"-a always,exit -F arch=b64 -S fchmodat -F auid>=1000 -F auid!=-1"}, chmod, PredSeen},
		{"compare fields", 1000, []string{"-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0"}, execve(), PredBlind},
		{"read watch", unset, []string{"-w /etc/shadow -p r -k tracecheck_shadow"}, shadowRead, PredSeen},
		{"write watch does not see a read", unset, []string{"-w /etc/shadow -p wa -k x"}, shadowRead, PredBlind},
		{"bare watch", unset, []string{"-w /etc/shadow"}, shadowRead, PredSeen},
		{"path rule with perm", unset, []string{"-a always,exit -F arch=b64 -S all -F path=/etc/shadow -F perm=r"}, shadowRead, PredSeen},
		{"write bits not set", 1000, []string{"-a always,exit -F arch=b64 -S openat -F a2&0x3 -F path=/etc/shadow"}, shadowRead, PredBlind},
		{"directory watch", unset, []string{"-w /etc/cron.d -p wa -k x"}, cronWrite, PredSeen},
		{"unrelated directory", unset, []string{"-w /etc/cron.daily -p wa -k x"}, cronWrite, PredBlind},
		{"parent directory rule", unset, []string{"-a always,exit -F arch=b64 -S all -F dir=/etc/ -F perm=wa"}, cronWrite, PredSeen},

		// A rule on one file ranks by its place in the list, like any other.
		{"earlier file rule wins", unset, []string{"-a never,exit -S all -F path=/etc/shadow", "-a always,exit -S openat"}, shadowRead, PredBlind},
		{"later file rule loses", unset, []string{"-a always,exit -S openat", "-a never,exit -S all -F path=/etc/shadow"}, shadowRead, PredSeen},
		{"watch before a never rule", unset, []string{"-w /usr/bin/dash -p x", "-a never,exit -S execve"}, execve(), PredSeen},
		{"watch after a never rule", unset, []string{"-a never,exit -S execve", "-w /usr/bin/dash -p x"}, execve(), PredBlind},
		{"watch after a never tree rule", unset, []string{"-a never,exit -S all -F dir=/usr/bin -F perm=x", "-w /usr/bin/dash -p x"}, execve(), PredBlind},
		{"never file before a watch", unset, []string{"-a never,exit -S all -F path=/usr/bin/dash -F perm=x", "-w /usr/bin/dash -p x"}, execve(), PredBlind},
		{"program file decides before its loader", unset, []string{"-a never,exit -S all -F path=/lib/ld.so -F perm=x", "-w /usr/bin/dash -p x"}, execLoader(), PredSeen},
		{"program file decides before its loader, never", unset, []string{"-w /lib/ld.so -p x", "-a never,exit -S all -F path=/usr/bin/dash -F perm=x"}, execLoader(), PredBlind},
		{"loader rule alone", unset, []string{"-w /lib/ld.so -p x"}, execLoader(), PredSeen},
		{"loader rule after a never rule", unset, []string{"-a never,exit -S execve", "-w /lib/ld.so -p x"}, execLoader(), PredBlind},
		{"never on the loader before a system call rule", unset, []string{"-a never,exit -S all -F path=/lib/ld.so -F perm=x", "-a always,exit -S execve"}, execLoader(), PredBlind},
		{"undecided rule before a watch", unset, []string{"-a never,exit -S execve -F ppid=1", "-w /usr/bin/dash -p x"}, execve(), PredUnknown},
		{"undecided file rule before a never rule", unset, []string{"-a always,exit -S all -F path=/usr/bin/dash -F ppid=1", "-a never,exit -S execve"}, execve(), PredUnknown},

		{"unevaluated field", unset, []string{"-a always,exit -S execve -F sessionid=4"}, execve(), PredUnknown},
		{"unevaluated field, later certain rule", unset, []string{"-a always,exit -S execve -F sessionid=4", "-a always,exit -S execve"}, execve(), PredSeen},
		{"unevaluated never", unset, []string{"-a never,exit -S execve -F ppid=1", "-a always,exit -S execve"}, execve(), PredUnknown},
		{"no security labels", unset, []string{"-a never,exit -S all -F subj_type=crond_t", "-a always,exit -S execve"}, execve(), PredSeen},
		{"account change needs no rule", unset, nil, Event{Syscall: AccountChange, Records: []string{"ADD_USER"}}, PredSeen},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, why := host(c.auid, c.rules...).Decide(c.ev)
			if p != c.want {
				t.Errorf("got %s (%s), want %s", p, why, c.want)
			}
			if why == "" {
				t.Error("no reason given")
			}
		})
	}
}

func TestDecideExplainsALoginUIDMiss(t *testing.T) {
	l := host(unset, "-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=-1")
	if _, why := l.Decide(execve()); !strings.Contains(why, "auid!=-1") || !strings.Contains(why, "no login uid") {
		t.Errorf("reason = %q", why)
	}
}

func TestDecideFollowsLinks(t *testing.T) {
	l := host(unset, "-w /bin/dash -p x")
	l.resolve = func(p string) string {
		if p == "/bin/dash" {
			return "/usr/bin/dash"
		}
		return p
	}
	l.isDir = func(string) bool { return false }
	if p, why := l.Decide(execve()); p != PredSeen {
		t.Errorf("got %s (%s)", p, why)
	}
}

func TestDecideAny(t *testing.T) {
	l := host(unset, "-a always,exit -S connect")
	if p, why := l.DecideAny(execve(), connect()); p != PredSeen {
		t.Errorf("got %s (%s)", p, why)
	}
	if p, why := l.DecideAny(execve()); p != PredBlind {
		t.Errorf("got %s (%s)", p, why)
	}
}

func TestDecideExcludedAlternatives(t *testing.T) {
	e := execve()
	e.Records, e.AnyOf = []string{"SYSCALL"}, []string{"EXECVE", "PROCTITLE"}
	rules := []string{"-a always,exclude -F msgtype=EXECVE", "-a always,exit -S execve"}
	if p, why := host(unset, rules...).Decide(e); p != PredSeen {
		t.Errorf("one alternative left: got %s (%s)", p, why)
	}
	rules = append(rules, "-a always,exclude -F msgtype=PROCTITLE")
	if p, why := host(unset, rules...).Decide(e); p != PredBlind {
		t.Errorf("no alternative left: got %s (%s)", p, why)
	}
}

func TestDecideAccountChangeAndUserRules(t *testing.T) {
	e := Event{Syscall: AccountChange, Records: []string{"ADD_GROUP"}}
	if p, why := host(unset, "-a never,user -F subj_type=crond_t").Decide(e); p != PredSeen {
		t.Errorf("label rule on a host without labels: got %s (%s)", p, why)
	}
	if p, why := host(unset, "-a never,user -F msgtype=ADD_GROUP").Decide(e); p != PredUnknown {
		t.Errorf("rule naming the record: got %s (%s)", p, why)
	}
}
