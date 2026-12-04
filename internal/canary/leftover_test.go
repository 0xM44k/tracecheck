package canary

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type scripted struct {
	answers map[string]string
	calls   []string
}

func (s *scripted) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	s.calls = append(s.calls, line)
	for prefix, out := range s.answers {
		if strings.HasPrefix(line, prefix) {
			return []byte(out), nil
		}
	}
	return nil, nil
}

func TestLinuxLeftoversAreOnlyWhatTheCanaryWrote(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/cron.d/tc-tc0123456789", "# tracecheck canary, no job. Removed automatically.\n")
	write("etc/systemd/system/tc-tcabcdef0123.service", "[Unit]\nDescription=tracecheck canary (never started)\n")
	write("etc/profile.d/tc-tc0123456789.sh", "# tracecheck canary, does nothing. Removed automatically.\n")
	write("etc/cron.d/tc-tc0123456789x", "# tracecheck canary\n")   // wrong name
	write("etc/cron.d/tc-tc9999999999", "# somebody else's file\n") // right name, not ours
	write("etc/passwd", "root:x:0:0:r:/root:/bin/bash\n"+
		"tc0123456789:x:998:998::/:/usr/sbin/nologin\n"+
		"tcabcdef0123:x:1001:1001::/home/x:/bin/bash\n"+ // an ordinary user with a similar name
		"tc0123456789x:x:998:998::/:/usr/sbin/nologin\n")
	r := &scripted{}
	found, err := FindLeftovers(context.Background(), &Env{R: r}, "linux", root)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, l := range found {
		names = append(names, l.Kind+":"+filepath.Base(l.Name))
	}
	want := "file:tc-tc0123456789 file:tc-tcabcdef0123.service file:tc-tc0123456789.sh account:tc0123456789"
	if got := strings.Join(names, " "); got != want && !sameSet(names, strings.Fields(want)) {
		t.Fatalf("found %v, want %s", names, want)
	}
	for _, l := range found {
		if err := l.Remove(); err != nil && l.Kind == "file" {
			t.Errorf("%s: %v", l.Name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "etc/cron.d/tc-tc0123456789")); !os.IsNotExist(err) {
		t.Error("the cron file was not removed")
	}
	if _, err := os.Stat(filepath.Join(root, "etc/cron.d/tc-tc9999999999")); err != nil {
		t.Error("a file that is not the canary's was removed")
	}
	if len(r.calls) != 1 || r.calls[0] != "userdel tc0123456789" {
		t.Errorf("calls %q", r.calls)
	}
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]int{}
	for _, x := range a {
		seen[x]++
	}
	for _, x := range b {
		seen[x]--
	}
	for _, n := range seen {
		if n != 0 {
			return false
		}
	}
	return true
}

func TestWindowsLeftovers(t *testing.T) {
	r := &scripted{answers: map[string]string{
		"schtasks.exe /query": "\"\\tctc0123456789\",\"N/A\",\"Ready\"\r\n\"\\Other\",\"N/A\",\"Ready\"\r\n\"\\tc0123456789\",\"x\",\"y\"\r\n",
		"net.exe user":        "User accounts for \\\\HOST\r\n---\r\nAdministrator   tc0123456789   tctc0123456789\r\nGuest\r\n",
		"reg.exe query": "HKEY_CURRENT_USER\\...\\Run\r\n    tc0123456789    REG_SZ    cmd.exe /c exit\r\n" +
			"    tcaaaaaaaaaa    REG_SZ    C:\\real\\app.exe\r\n    OneDrive    REG_SZ    x\r\n",
		"sc.exe query": "SERVICE_NAME: tctcabcdef0123\r\nDISPLAY_NAME: x\r\n\r\nSERVICE_NAME: Spooler\r\n\r\nSERVICE_NAME: tctcabcdef01234\r\n",
	}}
	found, _ := FindLeftovers(context.Background(), &Env{R: r}, "windows", "")
	var got []string
	for _, l := range found {
		got = append(got, l.Kind+":"+l.Name)
		_ = l.Remove()
	}
	want := []string{"scheduled task:tctc0123456789", "account:tc0123456789", "Run-key value:tc0123456789", "service:tctcabcdef0123"}
	if !sameSet(got, want) {
		t.Fatalf("found %q, want %q", got, want)
	}
	joined := strings.Join(r.calls, "\n")
	for _, c := range []string{"schtasks.exe /delete /tn tctc0123456789 /f", "net.exe user tc0123456789 /delete", "sc.exe delete tctcabcdef0123"} {
		if !strings.Contains(joined, c) {
			t.Errorf("missing call %q in\n%s", c, joined)
		}
	}
}
