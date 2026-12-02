package catalogue

import (
	"regexp"
	"slices"
	"strings"
)

var fieldNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$`)

// Field is one name in the normal record form (P6). The set is defined here,
// not adopted from a schema: "names only known fields" (P10) can only be
// checked against a list that is owned. Names follow ECS where ECS has a leaf
// of the same meaning, so a hit can be exported under ECS names; where it has
// none the field says so.
type Field struct {
	Name  string   `json:"name"`            // a dotted, lower-case name such as process.command_line
	Type  string   `json:"type"`            // string, int or time
	ECS   string   `json:"ecs,omitempty"`   // the ECS field of the same meaning, if there is one
	Sigma []string `json:"sigma,omitempty"` // the Sigma field names that mean this field
	Means string   `json:"means"`
}

// FieldMap says which native field of a source's records carries a normal field.
type FieldMap struct {
	Field  string `json:"field"`  // a normal field
	Native string `json:"native"` // the name the parser gives it
}

// Mapping declares, in one place and as data, how one shape of source record
// carries the normal fields (P8). A mapping is stated, never guessed: a rule
// that names a field no shape of its class maps does not run, and says so.
type Mapping struct {
	Shape    string              `json:"shape"`    // a name for this shape of record
	Parsers  []string            `json:"parsers"`  // the parsers whose records have this shape
	Class    string              `json:"class"`    // from the classes vocabulary: what the records are about
	Platform string              `json:"platform"` // the host platform they come from
	From     string              `json:"from"`     // where this declaration was taken from
	When     map[string][]string `json:"when"`     // native field -> the values that make a record of this shape
	Fields   []FieldMap          `json:"fields"`
}

// Coverage is whether a rule that reads records can run on one shape of
// record, or why it cannot (P8, P19).
type Coverage struct {
	Shape  string // empty when no shape of the rule's class and platform exists
	Runs   bool
	Reason string   // a not_run_reasons term, when it does not run
	Fields []string // the fields no mapping of this shape carries
}

// NotRun is the row the scanner writes for a rule that did not run on a shape
// of record: absence of a hit is evidence only where the rule ran (P19).
type NotRun struct {
	Kind    string   `json:"kind"` // always "not-run"
	Rule    string   `json:"rule"`
	Version string   `json:"version"`
	Shape   string   `json:"shape,omitempty"`
	Reason  string   `json:"reason"`
	Fields  []string `json:"fields,omitempty"`
}

func fieldType(t string) bool { return t == "string" || t == "int" || t == "time" }

// checkFields holds the field set to P6: each name is owned, typed and
// unique, and each Sigma spelling means one field.
func (c Catalogue) checkFields(p *problems) map[string]Field {
	set := make(map[string]Field, len(c.Fields))
	alias := map[string]string{}
	if len(c.Fields) == 0 {
		p.addf("fields: empty")
	}
	for _, f := range c.Fields {
		where := "field " + f.Name
		switch {
		case !fieldNamePattern.MatchString(f.Name):
			p.addf("field %q: a name is lower-case words joined by dots (P6)", f.Name)
		case set[f.Name].Name != "":
			p.addf("%s: defined twice", where)
		}
		set[f.Name] = f
		if !fieldType(f.Type) {
			p.addf("%s: type %q is not string, int or time", where, f.Type)
		}
		if strings.TrimSpace(f.Means) == "" {
			p.addf("%s: has no definition", where)
		}
		for _, a := range f.Sigma {
			if strings.TrimSpace(a) == "" {
				p.addf("%s: an empty Sigma alias", where)
			}
			if other, dup := alias[a]; dup && other != f.Name {
				p.addf("%s: Sigma name %s already means %s", where, a, other)
			}
			alias[a] = f.Name
		}
	}
	return set
}

// checkMappings holds the declarations to P8: each shape is named once, reads
// a known class on a known platform, and maps only known fields, each once.
func (c Catalogue) checkMappings(p *problems, v vocabIndex, fields map[string]Field) {
	shapes := map[string]bool{}
	if len(c.Mappings) == 0 {
		p.addf("mappings: empty")
	}
	for i := range c.Mappings {
		m := &c.Mappings[i]
		where := "mapping " + m.Shape
		switch {
		case !keyPattern.MatchString(m.Shape):
			p.addf("mapping #%d: shape %q must be lowercase words joined by hyphens", i+1, m.Shape)
		case shapes[m.Shape]:
			p.addf("%s: declared twice: a mapping is declared in one place (P8)", where)
		}
		shapes[m.Shape] = true
		if _, ok := v.classes[m.Class]; !ok {
			p.addf("%s: class %q is not in the closed vocabulary", where, m.Class)
		}
		if _, ok := v.platforms[m.Platform]; !ok || m.Platform == "any" {
			p.addf("%s: platform %q must be a named platform in the vocabulary", where, m.Platform)
		}
		if strings.TrimSpace(m.From) == "" {
			p.addf("%s: says where the declaration was taken from (P8: stated, never guessed)", where)
		}
		if len(m.Parsers) == 0 {
			p.addf("%s: names no parser", where)
		}
		if len(m.When) == 0 {
			p.addf("%s: says nothing of which records have this shape", where)
		}
		for k, vals := range m.When {
			if strings.TrimSpace(k) == "" || len(vals) == 0 || slices.Contains(vals, "") {
				p.addf("%s: when %q needs a field name and at least one value", where, k)
			}
		}
		if len(m.Fields) == 0 {
			p.addf("%s: maps no field", where)
		}
		seen := map[string]bool{}
		for _, fm := range m.Fields {
			if _, ok := fields[fm.Field]; !ok {
				p.addf("%s: maps %q, which is not a known field (P6)", where, fm.Field)
			}
			if seen[fm.Field] {
				p.addf("%s: maps %s twice", where, fm.Field)
			}
			seen[fm.Field] = true
			if strings.TrimSpace(fm.Native) == "" {
				p.addf("%s: maps %s to no native field", where, fm.Field)
			}
		}
	}
}

// Coverage reports, for each shape of record of the rule's class and
// platform, whether the rule can run on it. A rule runs on a shape only if the
// shape maps every field the rule names: filters included, because a rule
// half-matched is a rule wrong (P8). A rule that reads no records has no
// coverage to report.
func (c Catalogue) Coverage(r *Rule) []Coverage {
	n := r.Logic.Normal
	if n == nil || n.Over != "records" || n.Match == nil {
		return nil
	}
	need := n.Match.fields()
	var out []Coverage
	for i := range c.Mappings {
		m := &c.Mappings[i]
		if m.Class != n.Class || m.Platform != n.Platform {
			continue
		}
		have := map[string]bool{}
		for _, fm := range m.Fields {
			have[fm.Field] = true
		}
		var missing []string
		for _, f := range need {
			if !have[f] {
				missing = append(missing, f)
			}
		}
		if len(missing) == 0 {
			out = append(out, Coverage{Shape: m.Shape, Runs: true})
			continue
		}
		out = append(out, Coverage{Shape: m.Shape, Reason: "unmapped-field", Fields: missing})
	}
	if len(out) == 0 {
		return []Coverage{{Reason: "no-records-of-class"}}
	}
	slices.SortFunc(out, func(a, b Coverage) int { return strings.Compare(a.Shape, b.Shape) })
	return out
}

// NotRuns returns the not-run rows for a rule, one for each shape it cannot
// run on, in shape order.
func (c Catalogue) NotRuns(r *Rule) []NotRun {
	var rows []NotRun
	for _, cv := range c.Coverage(r) {
		if cv.Runs {
			continue
		}
		rows = append(rows, NotRun{Kind: "not-run", Rule: r.Key, Version: r.Version(), Shape: cv.Shape, Reason: cv.Reason, Fields: cv.Fields})
	}
	return rows
}

// runsSomewhere reports whether a records rule has a mapping on at least one
// shape: the third condition of P10.
func (c Catalogue) runsSomewhere(r *Rule) bool {
	for _, cv := range c.Coverage(r) {
		if cv.Runs {
			return true
		}
	}
	return false
}
