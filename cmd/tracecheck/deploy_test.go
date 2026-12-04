package main

import (
	"encoding/xml"
	"io"
	"os"
	"strings"
	"testing"
)

// The shipped service definitions must only use flags that monitor accepts;
// an unknown flag makes the service exit immediately.
func TestDeployFilesUseRealMonitorFlags(t *testing.T) {
	for _, path := range []string{"../../deploy/tracecheck-monitor.service", "../../deploy/tracecheck-monitor-task.xml"} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		fs, _ := monitorFlags()
		seen := 0
		for _, line := range strings.Split(string(b), "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "#") || !(strings.HasPrefix(l, "--") || strings.HasPrefix(l, "<Arguments>")) {
				continue
			}
			for _, f := range strings.Fields(strings.NewReplacer("<Arguments>", "", "</Arguments>", "").Replace(l)) {
				if !strings.HasPrefix(f, "--") || f == "-->" {
					continue
				}
				seen++
				if fs.Lookup(strings.TrimPrefix(f, "--")) == nil {
					t.Errorf("%s: monitor has no flag %s", path, f)
				}
			}
		}
		if seen == 0 {
			t.Errorf("%s: found no flags to check", path)
		}
	}
}

// An XML declaration is only legal as the very first thing in a document.
func TestScheduledTaskXMLIsWellFormed(t *testing.T) {
	b, err := os.ReadFile("../../deploy/tracecheck-monitor-task.xml")
	if err != nil {
		t.Fatal(err)
	}
	if i := strings.Index(string(b), "<?xml"); i != 0 {
		t.Errorf("XML declaration at offset %d, want 0", i)
	}
	if strings.Contains(strings.ToUpper(string(b)), "UTF-16") {
		t.Error("file is not UTF-16 but says it is")
	}
	d := xml.NewDecoder(strings.NewReader(string(b)))
	for {
		if _, err := d.Token(); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("parse: %v", err)
		}
	}
}
