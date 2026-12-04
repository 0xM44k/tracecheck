package sysmon

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Event describes an event before it happens.
type Event struct {
	Tag string // the configuration's name for it, such as ProcessCreate
	ID  int
	// Fields holds the values that are known in advance. A test on any other field is "maybe".
	Fields map[string]string
	// OneOf holds fields that will have one of a few values. A test is "yes" or "no" only if it
	// gives that answer for all of them.
	OneOf map[string][]string
	// DynamicPorts names fields that will hold a port the system picks. Such a port is above 1024.
	DynamicPorts []string
}

func (e Event) field(name string) (string, bool) {
	for k, v := range e.Fields {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

// Result says whether the configuration records an event, and why.
type Result struct {
	Logged Answer `json:"logged"`
	Reason string `json:"reason"`
}

type outcome struct {
	a   Answer
	why string // the test that produced it
}

func combine(and bool, parts []outcome) outcome {
	if len(parts) == 0 {
		return outcome{a: No} // an empty filter or rule matches nothing
	}
	best := parts[0]
	for _, p := range parts[1:] {
		if and && p.a < best.a || !and && p.a > best.a {
			best = p
		}
	}
	return best
}

func (c condition) String() string {
	return fmt.Sprintf("%s %s %q", c.field, c.how, c.value)
}

func (c condition) test(e Event) outcome {
	actual, known := e.field(c.field)
	if !known {
		for name, values := range e.OneOf {
			if strings.EqualFold(name, c.field) {
				return c.testEach(values)
			}
		}
		if c.neverDynamic(e) {
			return outcome{No, c.String() + " (a system-chosen port is above 1024)"}
		}
		return outcome{Maybe, c.String() + " (the value is not known in advance)"}
	}
	ok, understood := compare(c.how, strings.ToLower(actual), strings.ToLower(c.value))
	switch {
	case !understood:
		return outcome{Maybe, c.String() + " (unknown condition)"}
	case ok:
		return outcome{Yes, c.String()}
	}
	return outcome{No, c.String()}
}

// testEach applies the condition to every value a field may take.
func (c condition) testEach(values []string) outcome {
	var first Answer
	for i, v := range values {
		out := c.test(Event{Fields: map[string]string{c.field: v}})
		if i == 0 {
			first = out.a
		} else if out.a != first {
			return outcome{Maybe, c.String() + " (depends on " + c.field + ", which is not known in advance)"}
		}
	}
	return outcome{first, c.String()}
}

// neverDynamic reports an equality test that no system-chosen port can satisfy.
func (c condition) neverDynamic(e Event) bool {
	if c.how != "is" && c.how != "is any" || !slices.ContainsFunc(e.DynamicPorts, func(f string) bool { return strings.EqualFold(f, c.field) }) {
		return false
	}
	values := []string{c.value}
	if c.how == "is any" {
		values = strings.Split(c.value, ";")
	}
	for _, v := range values {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); v != "" && (err != nil || n > 1024) {
			return false
		}
	}
	return true
}

// compare applies one condition. Both values are already lower-case.
func compare(how, actual, want string) (result, understood bool) {
	list := strings.Split(want, ";")
	any := func(f func(string) bool) bool {
		for _, v := range list {
			if v != "" && f(v) {
				return true
			}
		}
		return false
	}
	has := func(v string) bool { return strings.Contains(actual, v) }
	lacks := func(v string) bool { return !strings.Contains(actual, v) }
	switch how {
	case "is":
		return actual == want, true
	case "is any":
		return any(func(v string) bool { return actual == v }), true
	case "is not":
		return actual != want, true
	case "contains":
		return has(want), true
	case "contains any":
		return any(has), true
	case "contains all":
		return !any(lacks), true
	case "excludes":
		return lacks(want), true
	case "excludes any": // at least one of the values is absent
		return any(lacks), true
	case "excludes all": // none of the values is present
		return !any(has), true
	case "begin with":
		return strings.HasPrefix(actual, want), true
	case "end with":
		return strings.HasSuffix(actual, want), true
	case "not begin with":
		return !strings.HasPrefix(actual, want), true
	case "not end with":
		return !strings.HasSuffix(actual, want), true
	case "less than":
		return actual < want, true
	case "more than":
		return actual > want, true
	case "image": // a full path, or just the file name
		return actual == want || strings.HasSuffix(actual, `\`+want), true
	}
	return false, false
}

func (r rule) test(e Event) outcome {
	var parts []outcome
	for _, c := range r.conditions {
		parts = append(parts, c.test(e))
	}
	out := combine(r.and, parts)
	if r.name != "" {
		out.why = fmt.Sprintf("rule %q: %s", r.name, out.why)
	}
	return out
}

func (f filter) test(e Event) outcome {
	var loose, rules []outcome
	for _, c := range f.loose {
		loose = append(loose, c.test(e))
	}
	for _, r := range f.rules {
		rules = append(rules, r.test(e))
	}
	switch f.relation {
	case "and":
		return combine(true, append(loose, rules...))
	case "or":
		return combine(false, append(loose, rules...))
	}
	// Without a rule group, conditions on the same field are alternatives and different fields must
	// all hold.
	var order []string
	byField := map[string][]outcome{}
	for i, c := range f.loose {
		k := strings.ToLower(c.field)
		if byField[k] == nil {
			order = append(order, k)
		}
		byField[k] = append(byField[k], loose[i])
	}
	var fields []outcome
	for _, k := range order {
		fields = append(fields, combine(false, byField[k]))
	}
	switch {
	case len(rules) == 0:
		return combine(true, fields)
	case len(fields) == 0:
		return combine(false, rules)
	}
	// The documentation does not say how <Rule> elements and bare conditions combine here.
	either := combine(false, append(rules, combine(true, fields)))
	both := combine(true, append(rules, combine(true, fields)))
	if either.a == both.a {
		return either
	}
	return outcome{Maybe, "rules and bare conditions are mixed outside a rule group"}
}

// Events the documentation describes when the configuration does not mention them.
var defaults = map[string]outcome{
	"processcreate":  {Yes, "process creation is recorded unless the configuration filters it"},
	"networkconnect": {No, "network connections are off unless the configuration turns them on"},
	"imageload":      {No, "image loading is off unless the configuration turns it on"},
}

// Logs says whether the configuration records the event.
func (c *Config) Logs(e Event) Result {
	filters := c.filters[strings.ToLower(e.Tag)]
	if len(filters) == 0 {
		if d, ok := defaults[strings.ToLower(e.Tag)]; ok {
			return Result{d.a, d.why}
		}
		return Result{Maybe, "the configuration has no " + e.Tag + " filter, and the documentation does not give the default"}
	}
	var include, exclude []outcome
	for _, f := range filters {
		if f.include {
			include = append(include, f.test(e))
		} else {
			exclude = append(exclude, f.test(e))
		}
	}
	in := outcome{Yes, "no exclude filter matches"}
	if len(include) > 0 {
		in = combine(false, include)
		switch {
		case in.a == No:
			in.why = "no include filter matches"
		default:
			in.why = "include: " + in.why
		}
	}
	out := combine(false, exclude) // "no" when there is no exclude filter
	switch {
	case out.a == Yes:
		return Result{No, "excluded by " + out.why}
	case in.a == No:
		return Result{No, in.why}
	case out.a == Maybe:
		return Result{Maybe, "may be excluded by " + out.why}
	}
	return Result{in.a, in.why}
}
