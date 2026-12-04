package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"

	"github.com/0xM44k/tracecheck/internal/canary"
	"github.com/0xM44k/tracecheck/internal/hostcfg"
	"github.com/0xM44k/tracecheck/internal/sysmon"
)

const sysmonConfigHelp = "the Sysmon configuration file in use, to predict what Sysmon records (Windows)"

func readSysmon(path string) (*sysmon.Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c, err := sysmon.Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// hostSysmon reads the file given with --sysmon-config, before anything runs on the host.
func hostSysmon(path, goos string) (*sysmon.Config, error) {
	if path == "" {
		return nil, nil
	}
	if goos != "windows" {
		return nil, errors.New("--sysmon-config describes a Windows host; `tracecheck sysmon --config FILE` reads a file on any system")
	}
	return readSysmon(path)
}

func useSysmon(cfg *hostcfg.Config, rules *sysmon.Config, path string) {
	if rules != nil && cfg.Windows != nil {
		cfg.Windows.SysmonRules, cfg.Windows.SysmonFile = rules, filepath.Base(path)
		cfg.Notes = append(cfg.Notes, "Sysmon predictions assume that "+filepath.Base(path)+" is the configuration Sysmon has loaded")
	}
}

// The path assumed for tracecheck.exe when the file is read on another system.
const assumedExe = `C:\Program Files\tracecheck\tracecheck.exe`

func cmdSysmon(args []string) int {
	fs := flag.NewFlagSet("sysmon", flag.ExitOnError)
	file := fs.String("config", "", "Sysmon configuration XML file")
	only := fs.String("only", "", "comma-separated check IDs")
	exe := fs.String("exe", "", "path tracecheck.exe runs from on the host (rules may name it)")
	format := fs.String("format", "text", "text or json")
	strict := fs.Bool("fail-on-unlogged", false, "exit 1 unless the configuration certainly records every listed check")
	if err := parse(fs, args); err != nil {
		return fail("%v", err)
	}
	if *file == "" {
		return fail("sysmon needs --config FILE")
	}
	if *format != "text" && *format != "json" {
		return fail("unknown format %q", *format)
	}
	if err := checkIDs("windows", splitList(*only), canary.Full); err != nil {
		return fail("%v", err)
	}
	if *exe == "" {
		*exe = assumedExe
		if runtime.GOOS == "windows" {
			if p, err := os.Executable(); err == nil {
				*exe = p
			}
		}
	}
	rules, err := readSysmon(*file)
	if err != nil {
		return fail("%v", err)
	}
	selected := map[string]bool{}
	for _, id := range splitList(*only) {
		selected[strings.ToLower(id)] = true
	}
	var results []canary.SysmonResult
	var names []string
	for _, c := range canary.All("windows") {
		if len(selected) > 0 && !selected[c.ID] {
			continue
		}
		if r := canary.SysmonVerdict(rules, c.ID, *exe); r.Event != 0 {
			results = append(results, r)
			names = append(names, c.Name)
		}
	}
	if len(results) == 0 {
		return fail("none of the selected checks is looked for in Sysmon")
	}
	if *format == "json" {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		e.SetEscapeHTML(false)
		if err := e.Encode(map[string]any{"assumed_exe": *exe, "schema_version": rules.SchemaVersion, "checks": results}); err != nil {
			return fail("%v", err)
		}
	} else {
		fmt.Printf("Sysmon configuration %s (schema %s), tracecheck assumed at %s\n\n", filepath.Base(*file), rules.SchemaVersion, *exe)
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "LOGGED\tEVENT\tCHECK\tNAME")
		for i, r := range results {
			fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", strings.ToUpper(r.Logged.String()), r.Event, r.ID, names[i])
		}
		tw.Flush()
		fmt.Println()
		for _, r := range results {
			fmt.Printf("%s: %s\n", r.ID, r.Reason)
		}
		fmt.Println("\nThis reads the file only. `tracecheck verify --sysmon-config FILE` compares it with the events the host writes.")
	}
	if *strict {
		for _, r := range results {
			if r.Logged != sysmon.Yes {
				return 1
			}
		}
	}
	return 0
}
