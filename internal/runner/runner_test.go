package runner

import (
	"context"
	"runtime"
	"strings"
	"testing"
)

func TestReal_ErrorCarriesStderr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
	_, err := Real{}.Run(context.Background(), "/bin/sh", "-c", "echo why it failed >&2; exit 3")
	if err == nil || !strings.Contains(err.Error(), "why it failed") {
		t.Errorf("err = %v", err)
	}
}

// Windows PowerShell started from PowerShell 7 inherits a module path it cannot
// load from, which breaks cmdlets such as Get-Acl.
func TestChildEnv_DropsModulePathForWindowsPowerShell(t *testing.T) {
	in := []string{"Path=x", "PSMODULEPATH=C:\\pwsh7\\Modules", "PSModulePathExtra=keep"}
	got := childEnv("powershell.exe", in)
	if strings.Join(got, ";") != "Path=x;PSModulePathExtra=keep" {
		t.Errorf("env = %v", got)
	}
	if childEnv("auditpol", in) != nil {
		t.Error("other programs keep the inherited environment")
	}
}
