package canary

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/0xM44k/tracecheck/internal/hostcfg"
	"github.com/0xM44k/tracecheck/internal/match"
)

// ctxRunner records whether the context was already cancelled on each call.
type ctxRunner struct {
	calls  []string
	deadAt []bool
}

func (r *ctxRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	r.deadAt = append(r.deadAt, ctx.Err() != nil)
	return nil, ctx.Err()
}

func byID(t *testing.T, goos, id string) Canary {
	t.Helper()
	for _, c := range All(goos) {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no canary %s", id)
	return Canary{}
}

// An interrupt (Ctrl-C) cancels the run's context. Whatever a check created
// must still be removed.
func TestCleanupSurvivesInterrupt(t *testing.T) {
	for _, id := range []string{"win-persist-schtask", "win-account-create", "win-persist-runkey", "win-persist-service"} {
		r := &ctxRunner{}
		ctx, cancel := context.WithCancel(context.Background())
		_, cleanup, err := byID(t, "windows", id).Run(ctx, &Env{R: r, TmpDir: t.TempDir()}, "tc0123456789")
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		cancel()
		if err := cleanup(); err != nil {
			t.Errorf("%s: cleanup after interrupt failed: %v", id, err)
		}
		if n := len(r.deadAt); n != 2 || r.deadAt[n-1] {
			t.Errorf("%s: removal ran with a cancelled context: %q %v", id, r.calls, r.deadAt)
		}
	}
}

// /etc/shadow is not a unique marker, so a text log that merely mentions it
// must never count as coverage.
func TestShadowReadIgnoresUnrelatedLogLines(t *testing.T) {
	if _, err := os.Stat("/etc/shadow"); err != nil {
		t.Skip("the check needs /etc/shadow")
	}
	spec, _, err := byID(t, "linux", "lin-cred-shadow-read").Run(context.Background(), &Env{PID: os.Getpid()}, "tc0123456789")
	if err != nil {
		t.Fatal(err)
	}
	old := []string{"Jan  1 00:00:00 host passwd[99]: could not lock /etc/shadow"}
	if ev, ok := match.Text(old, spec); ok {
		t.Errorf("unrelated line counted as evidence: %q", ev)
	}
}

func TestWindowsNetConnectMatchesOnlyTheDestinationPort(t *testing.T) {
	spec, cleanup, err := byID(t, "windows", "win-net-connect").Run(context.Background(), &Env{}, "tc0123456789")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	port := portOf(t, spec)
	unrelated := "Event[0]:\r\n  Event ID: 5156\r\n\tProcess ID:\t\t" + port + "\r\n\tDestination Address:\t10.0.0.9\r\n\tDestination Port:\t\t443\r\n"
	if ev, _, ok := match.WindowsText(unrelated, spec); ok {
		t.Errorf("a process ID equal to the port counted as evidence: %q", ev)
	}
	longer := "Event[0]:\r\n  Event ID: 5156\r\n\tDestination Address:\t127.0.0.1\r\n\tDestination Port:\t\t" + port + "1\r\n"
	if ev, _, ok := match.WindowsText(longer, spec); ok {
		t.Errorf("a longer port number counted as evidence: %q", ev)
	}
	for name, ev := range map[string]string{
		"5156":     "Event[0]:\r\n  Event ID: 5156\r\n\tDestination Address:\t127.0.0.1\r\n\tDestination Port:\t\t" + port + "\r\n\tProtocol:\t\t6\r\n",
		"sysmon 3": "Event[0]:\r\n  Event ID: 3\r\n  Description:\r\nDestinationIp: 127.0.0.1\r\nDestinationPort: " + port + "\r\nDestinationPortName: -\r\n",
	} {
		if _, _, ok := match.WindowsText(ev, spec); !ok {
			t.Errorf("%s: real connection event not matched", name)
		}
	}
}

func portOf(t *testing.T, s match.Spec) string {
	t.Helper()
	m := regexp.MustCompile(`\*(\d+)`).FindStringSubmatch(s.Require[0].String())
	if m == nil {
		t.Fatalf("no port in %v", s.Require[0])
	}
	return m[1]
}

func TestRandPassword_NoNetUserPrompt(t *testing.T) {
	if n := len(randPassword()); n > 14 {
		t.Errorf("length %d: net user would ask for confirmation", n)
	}
}

// The fix tracecheck suggests for this check is enabling event 5156, so the
// prediction must take that setting into account.
func TestWindowsNetConnectPredictionHonoursFilteringPlatformAuditing(t *testing.T) {
	w := &hostcfg.Windows{AuditPolRead: true, AuditPol: map[string]string{hostcfg.GUIDFilteringConnection: "Success"}}
	if p, why := byID(t, "windows", "win-net-connect").Predict(&hostcfg.Config{Windows: w}); p != hostcfg.PredSeen {
		t.Errorf("prediction = %s (%s)", p, why)
	}
	w.AuditPol[hostcfg.GUIDFilteringConnection] = "No Auditing"
	if p, _ := byID(t, "windows", "win-net-connect").Predict(&hostcfg.Config{Windows: w}); p != hostcfg.PredBlind {
		t.Errorf("prediction = %s, want blind", p)
	}
}
