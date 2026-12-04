package sysmon

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

func parse(t *testing.T, body string) *Config {
	t.Helper()
	c, err := Parse(strings.NewReader(`<Sysmon schemaversion="4.90"><EventFiltering>` + body + `</EventFiltering></Sysmon>`))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func proc(image, commandLine string) Event {
	return Event{Tag: "ProcessCreate", ID: 1, Fields: map[string]string{"Image": image, "CommandLine": commandLine}}
}

var timeout = proc(`C:\Windows\System32\timeout.exe`, "timeout.exe 100")

func TestFiltering(t *testing.T) {
	image := `<Image condition="end with">timeout.exe</Image>`
	other := `<Image condition="end with">ping.exe</Image>`
	arg := `<CommandLine condition="contains">100</CommandLine>`
	wrong := `<CommandLine condition="contains">999</CommandLine>`
	unknown := `<User condition="is">NT AUTHORITY\SYSTEM</User>`
	include := func(s string) string { return `<ProcessCreate onmatch="include">` + s + `</ProcessCreate>` }
	exclude := func(s string) string { return `<ProcessCreate onmatch="exclude">` + s + `</ProcessCreate>` }
	group := func(rel, s string) string {
		return `<RuleGroup name="" groupRelation="` + rel + `">` + s + `</RuleGroup>`
	}
	ruleOf := func(rel, s string) string { return `<Rule name="r" groupRelation="` + rel + `">` + s + `</Rule>` }

	cases := []struct {
		name, body string
		want       Answer
	}{
		{"nothing configured", "", Yes},
		{"empty include", include(""), No},
		{"empty exclude", exclude(""), Yes},
		{"include matches", include(image), Yes},
		{"include misses", include(other), No},
		{"exclude matches", exclude(image), No},
		{"exclude misses", exclude(other), Yes},
		{"exclude wins", group("or", include(image)) + group("or", exclude(image)), No},
		{"both, exclude misses", include(image) + exclude(other), Yes},
		{"both, include misses", include(other) + exclude(wrong), No},
		{"group and, all hold", group("and", include(image+arg)), Yes},
		{"group and, one fails", group("and", include(image+wrong)), No},
		{"group or, one holds", group("or", include(other+arg)), Yes},
		{"group without relation is and", `<RuleGroup>` + include(image+wrong) + `</RuleGroup>`, No},
		{"two groups are alternatives", group("or", include(other)) + group("and", include(arg)), Yes},
		{"no group, same field is or", include(other + image), Yes},
		{"no group, different fields are and", include(image + wrong), No},
		{"no group, both rules of thumb", include(other + image + arg), Yes},
		{"rule and", group("or", include(ruleOf("and", image+wrong))), No},
		{"rule or", group("or", include(ruleOf("or", image+wrong))), Yes},
		{"rules are alternatives", group("or", include(ruleOf("and", other)+ruleOf("and", image))), Yes},
		{"rules without a group", include(ruleOf("and", other) + ruleOf("and", image)), Yes},
		{"empty rule matches nothing", group("and", include(ruleOf("and", ""))), No},
		{"unknown field", include(unknown), Maybe},
		{"unknown but another holds", group("or", include(unknown+image)), Yes},
		{"unknown and another fails", group("and", include(unknown+other)), No},
		{"unknown exclusion", exclude(unknown), Maybe},
		{"unknown exclusion of an event not included", include(other) + exclude(unknown), No},
		{"mixed without a group, both readings agree", include(ruleOf("and", image) + arg), Yes},
		{"mixed without a group, readings differ", include(ruleOf("and", image) + wrong), Maybe},
		{"unknown condition", include(`<Image condition="sounds like">x</Image>`), Maybe},
		{"another event's filter does not count", `<FileCreate onmatch="include"/>`, Yes},
	}
	for _, c := range cases {
		if got := parse(t, c.body).Logs(timeout); got.Logged != c.want || got.Reason == "" {
			t.Errorf("%s: got %s (%s), want %s", c.name, got.Logged, got.Reason, c.want)
		}
	}
}

func TestDefaultsForUnmentionedEvents(t *testing.T) {
	c := parse(t, "")
	for tag, want := range map[string]Answer{"ProcessCreate": Yes, "NetworkConnect": No, "ImageLoad": No, "FileCreate": Maybe, "RegistryEvent": Maybe} {
		if got := c.Logs(Event{Tag: tag}).Logged; got != want {
			t.Errorf("%s: %s, want %s", tag, got, want)
		}
	}
}

func TestConditions(t *testing.T) {
	const v = `c:\windows\system32\cmd.exe`
	cases := []struct {
		how, want string
		result    bool
	}{
		{"is", v, true}, {"is", "cmd.exe", false},
		{"is any", "a;" + v, true}, {"is any", "a;b", false},
		{"is not", "a", true}, {"is not", v, false},
		{"contains", "system32", true}, {"contains", "syswow", false},
		{"contains any", "zzz;cmd", true}, {"contains any", "zzz;yyy", false},
		{"contains all", "windows;cmd", true}, {"contains all", "windows;zzz", false},
		{"excludes", "zzz", true}, {"excludes", "cmd", false},
		{"excludes any", "cmd;zzz", true}, {"excludes any", "cmd;windows", false},
		{"excludes all", "zzz;yyy", true}, {"excludes all", "zzz;cmd", false},
		{"begin with", `c:\windows`, true}, {"begin with", "cmd", false},
		{"end with", "cmd.exe", true}, {"end with", "windows", false},
		{"not begin with", "cmd", true}, {"not begin with", "c:", false},
		{"not end with", "windows", true}, {"not end with", ".exe", false},
		{"less than", "d", true}, {"less than", "b", false},
		{"more than", "b", true}, {"more than", "d", false},
		{"image", "cmd.exe", true}, {"image", v, true}, {"image", "md.exe", false},
	}
	for _, c := range cases {
		result, understood := compare(c.how, v, c.want)
		if !understood || result != c.result {
			t.Errorf("%q %q: got %v (understood %v), want %v", c.how, c.want, result, understood, c.result)
		}
	}
}

func TestCaseIsIgnored(t *testing.T) {
	c := parse(t, `<processcreate onmatch="Include"><image condition="End With">TIMEOUT.EXE</image></processcreate>`)
	if got := c.Logs(timeout); got.Logged != Yes {
		t.Fatal(got)
	}
}

func TestValuesKnownOnlyInPart(t *testing.T) {
	net := Event{Tag: "NetworkConnect", DynamicPorts: []string{"DestinationPort"}}
	level := Event{Tag: "ProcessCreate", OneOf: map[string][]string{"IntegrityLevel": {"Medium", "High"}}}
	check := func(e Event, field, how, value string, want Answer) {
		t.Helper()
		c := parse(t, "<"+e.Tag+` onmatch="include"><`+field+` condition="`+how+`">`+value+"</"+field+"></"+e.Tag+">")
		if got := c.Logs(e); got.Logged != want {
			t.Errorf("%s %s %q: %s, want %s", field, how, value, got.Logged, want)
		}
	}
	check(net, "DestinationPort", "is", "22", No)
	check(net, "DestinationPort", "is any", "22;3389", Maybe)
	check(net, "DestinationPort", "is any", "22;443", No)
	check(net, "DestinationPort", "is", "50000", Maybe)
	check(net, "DestinationPort", "begin with", "4", Maybe)
	check(net, "SourcePort", "is", "22", Maybe)
	check(level, "IntegrityLevel", "is", "AppContainer", No)
	check(level, "IntegrityLevel", "is not", "Low", Yes)
	check(level, "IntegrityLevel", "is", "High", Maybe)
}

func TestUTF16(t *testing.T) {
	text := `<?xml version="1.0" encoding="UTF-16"?><Sysmon schemaversion="4.90"><EventFiltering><ProcessCreate onmatch="include"/></EventFiltering></Sysmon>`
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		var b bytes.Buffer
		binary.Write(&b, order, uint16(0xfeff))
		binary.Write(&b, order, utf16.Encode([]rune(text)))
		c, err := Parse(&b)
		if err != nil {
			t.Fatal(err)
		}
		if got := c.Logs(timeout); got.Logged != No || c.SchemaVersion != "4.90" {
			t.Fatal(got, c.SchemaVersion)
		}
	}
}

func TestRefused(t *testing.T) {
	for name, text := range map[string]string{
		"not XML":        "hello",
		"cut off":        `<Sysmon><EventFiltering>`,
		"another file":   `<Event/>`,
		"no onmatch":     `<Sysmon><EventFiltering><ProcessCreate/></EventFiltering></Sysmon>`,
		"bad onmatch":    `<Sysmon><EventFiltering><ProcessCreate onmatch="log"/></EventFiltering></Sysmon>`,
		"bad relation":   `<Sysmon><EventFiltering><RuleGroup groupRelation="xor"/></EventFiltering></Sysmon>`,
		"bad rule":       `<Sysmon><EventFiltering><ProcessCreate onmatch="include"><Rule groupRelation="x"/></ProcessCreate></EventFiltering></Sysmon>`,
		"too large":      strings.Repeat(" ", maxFile+1),
		"outside entity": `<!DOCTYPE s [<!ENTITY x SYSTEM "file:///etc/passwd">]><Sysmon>&x;</Sysmon>`,
	} {
		if _, err := Parse(strings.NewReader(text)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
