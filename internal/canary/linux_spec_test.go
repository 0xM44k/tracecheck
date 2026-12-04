//go:build linux

package canary

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/0xM44k/tracecheck/internal/match"
)

// The listening socket's getsockname record carries the same address as the
// connection, so only a connect record may count.
func TestConnectionIsProvedByAConnectRecordOnly(t *testing.T) {
	c := byID(t, "linux", "lin-net-connect")
	spec, _, err := c.Run(context.Background(), &Env{PID: os.Getpid()}, "tc0123456789")
	if err != nil {
		t.Skipf("no loopback here: %v", err)
	}
	want := connectSyscalls("amd64")
	if len(spec.Syscalls) == 0 || len(want) != 1 || want[0] != 42 {
		t.Fatalf("spec = %+v", spec)
	}
	event := func(syscall int) []match.AuditEvent {
		stamp := fmt.Sprintf("msg=audit(%d.000:7):", time.Now().Unix())
		return match.GroupAudit([]string{
			fmt.Sprintf("type=SYSCALL %s syscall=%d success=yes pid=%d", stamp, syscall, os.Getpid()),
			fmt.Sprintf("type=SOCKADDR %s saddr=%s", stamp, spec.Needles[0]),
		})
	}
	if _, _, ok := match.Audit(event(spec.Syscalls[0]), spec); !ok {
		t.Error("the connect record was not accepted")
	}
	if _, _, ok := match.Audit(event(51), spec); ok { // getsockname on amd64
		t.Error("a getsockname record was accepted as the connection")
	}
}

func TestChmodRuleOnlyNamesCallsTheArchitectureHas(t *testing.T) {
	for arch, want := range map[string]string{"amd64": "chmod,fchmod,fchmodat", "386": "chmod,fchmod,fchmodat",
		"arm": "chmod,fchmod,fchmodat", "arm64": "fchmod,fchmodat", "riscv64": "fchmod,fchmodat", "loong64": "fchmod,fchmodat"} {
		if got := chmodRuleCalls(arch); got != want {
			t.Errorf("%s: %q, want %q", arch, got, want)
		}
	}
}
