package hostcfg

// auditctl before 3.1.5 (and 4.0.0 and 4.0.1) lists a rule on `exe!=` as `exe=`
// (linux-audit/audit-userspace, "Correct output when displaying rules with
// exe/path/dir"). The kernel keeps the operator, so it is read from there.
// `path` and `dir` rules were printed the same way, but the kernel accepts only
// `=` for them.

import (
	"encoding/binary"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// Values from linux/audit.h.
const (
	auditMaxFields = 64
	auditSubjUser  = 13
	auditPPID      = 18
	auditObjLast   = 23
	auditWatch     = 105
	auditDir       = 107
	auditExe       = 112
	auditFilterKey = 210
	auditOperators = 0x78000000
	auditNotEqual  = 0x30000000
	auditEqual     = 0x40000000

	ruleHeader = 4 * (3 + 4*auditMaxFields + 1) // everything before the string buffer
)

// exeFilter is one `exe` condition as the kernel holds it.
type exeFilter struct{ op, path string }

// exeFilters returns the `exe` conditions of one rule in the form the kernel
// sends it (struct audit_rule_data).
func exeFilters(b []byte) ([]exeFilter, error) {
	bad := errors.New("unreadable audit rule")
	if len(b) < ruleHeader {
		return nil, bad
	}
	word := func(i int) uint32 { return binary.NativeEndian.Uint32(b[4*i:]) }
	count := int(word(2))
	if count > auditMaxFields {
		return nil, bad
	}
	const fields, values, flags = 3 + auditMaxFields, 3 + 2*auditMaxFields, 3 + 3*auditMaxFields
	text := b[ruleHeader:]
	var out []exeFilter
	for i := 0; i < count; i++ {
		f := word(fields + i)
		isString := (f >= auditSubjUser && f <= auditObjLast && f != auditPPID) ||
			f == auditWatch || f == auditDir || f == auditExe || f == auditFilterKey
		if !isString {
			continue
		}
		n := int(word(values + i))
		if n < 0 || n > len(text) {
			return nil, bad
		}
		s := string(text[:n])
		text = text[n:]
		if f != auditExe {
			continue
		}
		switch word(flags+i) & auditOperators {
		case auditEqual:
			out = append(out, exeFilter{"=", s})
		case auditNotEqual:
			out = append(out, exeFilter{"!=", s})
		default:
			return nil, bad
		}
	}
	return out, nil
}

var listedExe = regexp.MustCompile(`(-F exe)(!=|=)(\S+)`)

// correctExe gives the listed rules the `exe` operators the kernel holds. Both
// lists are in the kernel's order. It changes nothing and reports false unless
// every listed condition pairs with one from the kernel.
func correctExe(rules []string, kernel []exeFilter) bool {
	i := 0
	out := make([]string, len(rules))
	paired := true
	for n, r := range rules {
		out[n] = listedExe.ReplaceAllStringFunc(r, func(m string) string {
			p := listedExe.FindStringSubmatch(m)
			if i >= len(kernel) || kernel[i].path != p[3] {
				paired = false
				return m
			}
			op := kernel[i].op
			i++
			return p[1] + op + p[3]
		})
	}
	if !paired || i != len(kernel) {
		return false
	}
	copy(rules, out)
	return true
}

var auditctlVersion = regexp.MustCompile(`version (\d+)\.(\d+)(?:\.(\d+))?`)

// listsOperators reports whether this auditctl is known to print `exe!=` as it is.
func listsOperators(versionOutput string) bool {
	m := auditctlVersion.FindStringSubmatch(versionOutput)
	if m == nil {
		return false
	}
	num := func(s string) int { n, _ := strconv.Atoi(s); return n }
	major, minor, patch := num(m[1]), num(m[2]), num(m[3])
	switch {
	case major < 3:
		return false
	case major == 3:
		return minor > 1 || minor == 1 && patch >= 5
	case major == 4:
		return minor > 0 || patch >= 2
	}
	return true
}

// needsExeCheck reports whether a listed rule has an `exe=` condition.
func needsExeCheck(rules []string) bool {
	for _, r := range rules {
		if strings.Contains(r, "-F exe=") {
			return true
		}
	}
	return false
}
