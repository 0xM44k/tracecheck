// Package sysmon reads a Sysmon configuration file and says whether it would record an event.
//
// It follows the filtering rules in Microsoft's Sysmon documentation: an include filter records only
// what it matches, an exclude filter records everything it does not match, and where both exist for
// an event the exclude filter wins. Conditions ignore case. Where the answer depends on something
// that is not known in advance, or that the documentation leaves open, the answer is "maybe".
package sysmon

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
)

// Answer is a three-valued result.
type Answer int

// The answers, ordered so that "or" takes the largest and "and" the smallest.
const (
	No Answer = iota
	Maybe
	Yes
)

func (a Answer) String() string { return [...]string{"no", "maybe", "yes"}[a] }

// MarshalText writes the answer as a word.
func (a Answer) MarshalText() ([]byte, error) { return []byte(a.String()), nil }

type node struct {
	XMLName xml.Name
	Attrs   []xml.Attr `xml:",any,attr"`
	Text    string     `xml:",chardata"`
	Nodes   []node     `xml:",any"`
}

func (n node) attr(name string) string {
	for _, a := range n.Attrs {
		if strings.EqualFold(a.Name.Local, name) {
			return a.Value
		}
	}
	return ""
}

// condition is one field test, such as <Image condition="end with">cmd.exe</Image>.
type condition struct {
	field, how, value, name string
}

// rule combines conditions: a <Rule> element.
type rule struct {
	name       string
	and        bool
	conditions []condition
}

// filter is one event tag with an onmatch attribute.
type filter struct {
	include  bool
	relation string // "and", "or", or "" when no RuleGroup surrounds it
	loose    []condition
	rules    []rule
}

// Config is a parsed configuration.
type Config struct {
	SchemaVersion string
	filters       map[string][]filter // by lower-case event tag
}

// maxFile bounds how much is read: published configurations are well under 1 MB.
const maxFile = 16 << 20

// Parse reads a configuration. It accepts UTF-8 and UTF-16 with a byte order mark.
func Parse(r io.Reader) (*Config, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("the file is larger than %d MB", maxFile>>20)
	}
	b = toUTF8(b)
	var root node
	dec := xml.NewDecoder(bytes.NewReader(b))
	// the bytes are UTF-8 by now, whatever the XML declaration says
	dec.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("not readable XML: %w", err)
	}
	if !strings.EqualFold(root.XMLName.Local, "Sysmon") {
		return nil, fmt.Errorf("not a Sysmon configuration: the top element is <%s>", root.XMLName.Local)
	}
	c := &Config{SchemaVersion: root.attr("schemaversion"), filters: map[string][]filter{}}
	for _, n := range root.Nodes {
		if !strings.EqualFold(n.XMLName.Local, "EventFiltering") {
			continue
		}
		for _, child := range n.Nodes {
			if !strings.EqualFold(child.XMLName.Local, "RuleGroup") {
				if err := c.add(child, ""); err != nil {
					return nil, err
				}
				continue
			}
			relation, err := parseRelation(child.attr("groupRelation"))
			if err != nil {
				return nil, err
			}
			for _, tag := range child.Nodes {
				if err := c.add(tag, relation); err != nil {
					return nil, err
				}
			}
		}
	}
	return c, nil
}

func toUTF8(b []byte) []byte {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(b, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(b, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	}
	u := make([]uint16, (len(b)-2)/2)
	for i := range u {
		u[i] = order.Uint16(b[2+2*i:])
	}
	return []byte(string(utf16.Decode(u)))
}

// A rule group or rule without groupRelation combines with "and".
func parseRelation(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "and":
		return "and", nil
	case "or":
		return "or", nil
	}
	return "", fmt.Errorf("unknown groupRelation %q", s)
}

func (c *Config) add(n node, relation string) error {
	tag := strings.ToLower(n.XMLName.Local)
	f := filter{relation: relation}
	switch strings.ToLower(n.attr("onmatch")) {
	case "include":
		f.include = true
	case "exclude":
	default:
		return fmt.Errorf("<%s> needs onmatch=\"include\" or \"exclude\"", n.XMLName.Local)
	}
	for _, child := range n.Nodes {
		if !strings.EqualFold(child.XMLName.Local, "Rule") {
			f.loose = append(f.loose, asCondition(child))
			continue
		}
		rel, err := parseRelation(child.attr("groupRelation"))
		if err != nil {
			return err
		}
		r := rule{name: child.attr("name"), and: rel == "and"}
		for _, field := range child.Nodes {
			r.conditions = append(r.conditions, asCondition(field))
		}
		f.rules = append(f.rules, r)
	}
	c.filters[tag] = append(c.filters[tag], f)
	return nil
}

func asCondition(n node) condition {
	how := strings.ToLower(strings.TrimSpace(n.attr("condition")))
	if how == "" {
		how = "is"
	}
	return condition{field: n.XMLName.Local, how: how, value: n.Text, name: n.attr("name")}
}
