package catalogue

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func bytesRule() Rule {
	r := validRule()
	r.Key, r.Form = "rule-bytes", "yara"
	r.Origins[0].ID = "RuleBytes"
	r.Artefacts, r.Platforms = []string{"file-content"}, []string{"any"}
	r.Logic.Normal = &Normal{
		Over: "bytes",
		Strings: []Str{
			{ID: "$a", Kind: "text", Value: "alpha", Mods: []string{"ascii"}},
			{ID: "$b1", Kind: "text", Value: "beta one"},
			{ID: "$b2", Kind: "text", Value: "beta two", Mods: []string{"wide", "nocase"}},
		},
		Condition: &Cond{And: []Cond{
			{Size: &Size{Op: "<", Value: "150MB"}},
			{Str: "$a"},
			{Of: &Of{Min: 1, Set: []string{"$b*"}}},
		}},
	}
	return r
}

func packetsRule() Rule {
	r := validRule()
	r.Key, r.Form = "rule-packets", "suricata"
	r.Origins[0].ID = "3800001"
	r.Artefacts, r.Platforms = []string{"network-capture"}, []string{"network"}
	r.Logic.Normal = &Normal{
		Over: "packets", Action: "alert", Proto: "http", Src: []string{"any", "any"}, Dir: "->", Dst: []string{"any", "any"},
		Options: []Option{{K: "flow", V: "established,to_server"}, {K: "http.user_agent"}, {K: "content", V: `"artex-"`}, {K: "nocase"}},
	}
	return r
}

func TestNormalFixturesAreValid(t *testing.T) {
	c := withRule()
	c.Rules = append(c.Rules, bytesRule(), packetsRule())
	if got := c.Problems(); len(got) != 0 {
		t.Fatalf("the three methods' fixtures must be valid, got:\n%s", strings.Join(got, "\n"))
	}
}

func TestNormalProblems(t *testing.T) {
	tests := []struct {
		name   string
		rule   func() Rule
		mutate func(*Rule)
		want   string
	}{
		// the shape of the whole
		{"no normal form", validRule, func(r *Rule) { r.Logic.Normal = nil }, "logic.normal is missing: a rule that cannot be checked is not held (P5, P10)"},
		{"over disagrees with the form", validRule, func(r *Rule) { r.Form = "yara" }, `the form yara runs over "bytes" and its normal form over "records"`},
		{"over unknown", validRule, func(r *Rule) { r.Logic.Normal.Over = "vibes" }, `normal form over "vibes" is not records, bytes or packets`},
		{"fields of another kind", validRule, func(r *Rule) { r.Logic.Normal.Action = "alert" }, "belongs to a normal form that is not over records"},

		// records
		{"unknown class", validRule, func(r *Rule) { r.Logic.Normal.Class = "vibes" }, `class "vibes" is not in the closed vocabulary (P4)`},
		{"platform any", validRule, func(r *Rule) { r.Logic.Normal.Platform = "any" }, "must be a named platform in the vocabulary"},
		{"platform not the rule's", validRule, func(r *Rule) { r.Logic.Normal.Platform = "linux" }, "reads linux records but the rule's platforms are"},
		{"no match", validRule, func(r *Rule) { r.Logic.Normal.Match = nil }, "a rule over records has a match"},
		{"unknown field", validRule, func(r *Rule) { r.Logic.Normal.Match = &Node{Field: "process.vibes", Op: "equals", Value: "x"} }, `names the field "process.vibes", which is not in the field set (P6, P10)`},
		{"known field no source maps", validRule, func(r *Rule) {
			r.Logic.Normal.Match = &Node{Field: "process.parent.executable", Op: "endswith", Value: "/ares"}
		}, "no source maps every field this rule names, or none has records of its class: it could run nowhere (P8, P10)"},
		{"class no source reads", validRule, func(r *Rule) {
			r.Logic.Normal.Platform, r.Platforms = "linux", []string{"linux"}
		}, "it could run nowhere (P8, P10)"},
		{"unknown op", validRule, func(r *Rule) { r.Logic.Normal.Match = &Node{Field: "process.command_line", Op: "like", Value: "x"} }, `op "like" is not equals, contains, startswith, endswith or re`},
		{"empty value", validRule, func(r *Rule) { r.Logic.Normal.Match = &Node{Field: "process.command_line", Op: "contains", Value: ""} }, "a test of"},
		{"expression does not compile", validRule, func(r *Rule) {
			r.Logic.Normal.Match = &Node{Field: "process.command_line", Op: "re", Value: "(unclosed"}
		}, "does not compile as RE2"},
		{"cased regular expression", validRule, func(r *Rule) {
			r.Logic.Normal.Match = &Node{Field: "process.command_line", Op: "re", Value: "x", Cased: true}
		}, "cased is for text ops"},
		{"contains on an int", validRule, func(r *Rule) { r.Logic.Normal.Match = &Node{Field: "process.pid", Op: "contains", Value: "1"} }, "which only equals suits"},
		{"int that is not a number", validRule, func(r *Rule) { r.Logic.Normal.Match = &Node{Field: "process.pid", Op: "equals", Value: "one"} }, `"one" is not a number`},
		{"an int equals is fine", validRule, func(r *Rule) { r.Logic.Normal.Match = &Node{Field: "process.pid", Op: "equals", Value: "1"} }, ""},
		{"a group of one", validRule, func(r *Rule) {
			r.Logic.Normal.Match = &Node{All: []Node{{Field: "process.command_line", Op: "contains", Value: "x"}}}
		}, "an all of one is not a group"},
		{"a node that is two things", validRule, func(r *Rule) {
			r.Logic.Normal.Match = &Node{Field: "process.command_line", Op: "contains", Value: "x", Not: &Node{Field: "process.command_line", Op: "contains", Value: "y"}}
		}, "exactly one of all, any, not or a test of a field"},
		{"a negation is fine", validRule, func(r *Rule) {
			r.Logic.Normal.Match = &Node{Not: &Node{Field: "process.command_line", Op: "contains", Value: "x"}}
		}, ""},
		{"records over a non-log artefact", validRule, func(r *Rule) { r.Artefacts = []string{"file-content"} }, "reads an event log, endpoint telemetry or a cloud log"},

		// bytes
		{"bytes: no strings", bytesRule, func(r *Rule) { r.Logic.Normal.Strings = nil }, "has at least one string"},
		{"bytes: bad id", bytesRule, func(r *Rule) { r.Logic.Normal.Strings[0].ID = "a" }, `string id "a" is not $`},
		{"bytes: id twice", bytesRule, func(r *Rule) { r.Logic.Normal.Strings[1].ID = "$a" }, "string $a is defined twice"},
		{"bytes: regex string", bytesRule, func(r *Rule) { r.Logic.Normal.Strings[0].Kind = "regex" }, `only text is in the subset`},
		{"bytes: unknown modifier", bytesRule, func(r *Rule) { r.Logic.Normal.Strings[0].Mods = []string{"xor"} }, `the modifier "xor", which is not in the subset`},
		{"bytes: empty string", bytesRule, func(r *Rule) { r.Logic.Normal.Strings[0].Value = "" }, "string $a is empty"},
		{"bytes: no condition", bytesRule, func(r *Rule) { r.Logic.Normal.Condition = nil }, "a rule over bytes has a condition"},
		{"bytes: undefined string", bytesRule, func(r *Rule) {
			r.Logic.Normal.Condition = &Cond{And: []Cond{{Str: "$a"}, {Str: "$zz"}, {Of: &Of{Min: 1, Set: []string{"$b*"}}}}}
		}, "the condition uses $zz, which is not defined"},
		{"bytes: unused string", bytesRule, func(r *Rule) {
			r.Logic.Normal.Condition = &Cond{And: []Cond{{Str: "$a"}, {Of: &Of{Min: 1, Set: []string{"$b1"}}}}}
		}, "string $b2 is defined and never used in the condition"},
		{"bytes: wildcard that matches nothing", bytesRule, func(r *Rule) {
			r.Logic.Normal.Condition = &Cond{And: []Cond{{Str: "$a"}, {Of: &Of{Min: 1, Set: []string{"$b*", "$q*"}}}}}
		}, "the set item $q* matches no defined string"},
		{"bytes: all of them is fine", bytesRule, func(r *Rule) {
			r.Logic.Normal.Condition = &Cond{Of: &Of{All: true, Set: []string{"them"}}}
		}, ""},
		{"bytes: of says both", bytesRule, func(r *Rule) {
			r.Logic.Normal.Condition = &Cond{Of: &Of{Min: 1, All: true, Set: []string{"them"}}}
		}, "not both or neither"},
		{"bytes: of with an odd item", bytesRule, func(r *Rule) {
			r.Logic.Normal.Condition = &Cond{And: []Cond{{Str: "$a"}, {Of: &Of{Min: 1, Set: []string{"$b*", "pe.imports"}}}}}
		}, `"pe.imports" is not a string id`},
		{"bytes: a size with a bad unit", bytesRule, func(r *Rule) {
			r.Logic.Normal.Condition.And[0].Size = &Size{Op: "<", Value: "150GB"}
		}, "is not a comparison with digits and KB or MB"},
		{"bytes: a condition node that is two things", bytesRule, func(r *Rule) { r.Logic.Normal.Condition.And[1].Size = &Size{Op: "<", Value: "1KB"} }, "exactly one of and, or, not, str, of or filesize"},
		{"bytes: reads the wrong artefact", bytesRule, func(r *Rule) { r.Artefacts = []string{"event-log"} }, "a rule over bytes reads file-content"},

		// packets
		{"packets: action drop", packetsRule, func(r *Rule) { r.Logic.Normal.Action = "drop" }, `action "drop" is not alert`},
		{"packets: protocol outside the subset", packetsRule, func(r *Rule) { r.Logic.Normal.Proto = "smb" }, `protocol "smb" is not in the subset`},
		{"packets: direction", packetsRule, func(r *Rule) { r.Logic.Normal.Dir = "<-" }, `direction "<-" is not -> or <>`},
		{"packets: an endpoint with no port", packetsRule, func(r *Rule) { r.Logic.Normal.Src = []string{"any"} }, "src is an address and a port"},
		{"packets: no options", packetsRule, func(r *Rule) { r.Logic.Normal.Options = nil }, "has at least one option"},
		{"packets: an option outside the subset", packetsRule, func(r *Rule) {
			r.Logic.Normal.Options = append(r.Logic.Normal.Options, Option{K: "threshold", V: "type limit"})
		}, `the option "threshold" is not in the subset`},
		{"packets: a valued option with no value", packetsRule, func(r *Rule) { r.Logic.Normal.Options[0].V = "" }, "the option flow takes a value"},
		{"packets: a flag with a value", packetsRule, func(r *Rule) { r.Logic.Normal.Options[3].V = "x" }, "the option nocase takes no value"},
		{"packets: reads the wrong artefact", packetsRule, func(r *Rule) { r.Artefacts = []string{"event-log"} }, "a rule over packets reads a network-capture"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := valid()
			r := tc.rule()
			tc.mutate(&r)
			c.Rules = []Rule{r}
			got := joined(c)
			if tc.want == "" {
				if got != "" {
					t.Errorf("want no problems, got:\n%s", got)
				}
				return
			}
			if !strings.Contains(got, tc.want) {
				t.Errorf("want a problem containing %q, got:\n%s", tc.want, got)
			}
		})
	}
}

func TestFieldAndMappingProblems(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Catalogue)
		want   string
	}{
		{"field name not dotted lower case", func(c *Catalogue) { c.Fields[0].Name = "ProcessCommandLine" }, "a name is lower-case words joined by dots (P6)"},
		{"field defined twice", func(c *Catalogue) { c.Fields = append(c.Fields, c.Fields[0]) }, "defined twice"},
		{"field type unknown", func(c *Catalogue) { c.Fields[0].Type = "blob" }, `type "blob" is not string, int or time`},
		{"field without a definition", func(c *Catalogue) { c.Fields[0].Means = "" }, "has no definition"},
		{"a Sigma name that means two fields", func(c *Catalogue) { c.Fields[1].Sigma = []string{"CommandLine"} }, "Sigma name CommandLine already means process.command_line"},
		{"an empty alias", func(c *Catalogue) { c.Fields[0].Sigma = []string{""} }, "an empty Sigma alias"},
		{"no fields", func(c *Catalogue) { c.Fields = nil }, "fields: empty"},
		{"mapping declared twice", func(c *Catalogue) { c.Mappings = append(c.Mappings, c.Mappings[0]) }, "declared twice: a mapping is declared in one place (P8)"},
		{"mapping shape not a slug", func(c *Catalogue) { c.Mappings[0].Shape = "Win Process" }, "must be lowercase words joined by hyphens"},
		{"mapping class unknown", func(c *Catalogue) { c.Mappings[0].Class = "vibes" }, `class "vibes" is not in the closed vocabulary`},
		{"mapping platform any", func(c *Catalogue) { c.Mappings[0].Platform = "any" }, "must be a named platform in the vocabulary"},
		{"mapping from nowhere", func(c *Catalogue) { c.Mappings[0].From = "" }, "says where the declaration was taken from (P8: stated, never guessed)"},
		{"mapping with no parser", func(c *Catalogue) { c.Mappings[0].Parsers = nil }, "names no parser"},
		{"mapping that says which records", func(c *Catalogue) { c.Mappings[0].When = nil }, "says nothing of which records have this shape"},
		{"mapping when with no value", func(c *Catalogue) { c.Mappings[0].When = map[string][]string{"EventID": {}} }, `when "EventID" needs a field name and at least one value`},
		{"mapping of an unknown field", func(c *Catalogue) { c.Mappings[0].Fields[0].Field = "process.vibes" }, `maps "process.vibes", which is not a known field (P6)`},
		{"mapping a field twice", func(c *Catalogue) { c.Mappings[0].Fields = append(c.Mappings[0].Fields, c.Mappings[0].Fields[0]) }, "maps process.command_line twice"},
		{"mapping to no native field", func(c *Catalogue) { c.Mappings[0].Fields[0].Native = "" }, "maps process.command_line to no native field"},
		{"mapping nothing", func(c *Catalogue) { c.Mappings[0].Fields = nil }, "maps no field"},
		{"no mappings", func(c *Catalogue) { c.Mappings = nil }, "mappings: empty"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := valid()
			tc.mutate(&c)
			if got := joined(c); !strings.Contains(got, tc.want) {
				t.Errorf("want a problem containing %q, got:\n%s", tc.want, got)
			}
		})
	}
}

// P8 and P19: a rule runs on a shape only if the shape maps every field it
// names, and every shape it does not run on is reported with the reason.
func TestCoverageAndNotRun(t *testing.T) {
	c := withRule()
	c.Mappings = append(c.Mappings, Mapping{
		Shape: "win-thin", Parsers: []string{"p"}, Class: "process-start", Platform: "windows", From: "a test",
		When: map[string][]string{"EventID": {"2"}}, Fields: []FieldMap{{Field: "process.pid", Native: "ProcessId"}},
	})
	r := &c.Rules[0]
	want := []Coverage{
		{Shape: "win-process", Runs: true},
		{Shape: "win-thin", Reason: "unmapped-field", Fields: []string{"process.command_line"}},
	}
	got := c.Coverage(r)
	if len(got) != 2 || got[0].Shape != want[0].Shape || !got[0].Runs || got[1].Shape != "win-thin" || got[1].Reason != "unmapped-field" || !slices.Equal(got[1].Fields, want[1].Fields) {
		t.Fatalf("Coverage = %+v, want %+v", got, want)
	}
	rows := c.NotRuns(r)
	if len(rows) != 1 {
		t.Fatalf("NotRuns = %+v, want one row for the shape it cannot run on", rows)
	}
	b, err := json.Marshal(rows[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`"kind":"not-run"`, `"rule":"rule-one"`, `"shape":"win-thin"`, `"reason":"unmapped-field"`, `"fields":["process.command_line"]`, `"version":"` + r.Version() + `"`} {
		if !strings.Contains(string(b), w) {
			t.Errorf("the not-run row %s lacks %s", b, w)
		}
	}

	r.Logic.Normal.Platform = "linux" // no shape reads linux records of this class
	r.Platforms = []string{"linux"}
	if got := c.Coverage(r); len(got) != 1 || got[0].Runs || got[0].Reason != "no-records-of-class" {
		t.Errorf("a class no shape reads: Coverage = %+v, want no-records-of-class", got)
	}
	if c2 := bytesRule(); len(c.Coverage(&c2)) != 0 {
		t.Errorf("a rule over bytes has no record coverage to report")
	}
}

// P18: a rule's version is worked out from its logic, so it cannot disagree
// with it: the same logic gives the same version and any change gives another.
func TestVersionIsWorkedOutFromTheLogic(t *testing.T) {
	a, b := validRule(), validRule()
	if a.Version() == "" || a.Version() != b.Version() {
		t.Fatalf("the same logic must give the same version: %q and %q", a.Version(), b.Version())
	}
	b.Logic.Normal.Match.Any[0].Value = "mimikatz2"
	if a.Version() == b.Version() {
		t.Error("a change to the logic must change the version")
	}
	c := validRule()
	c.Title, c.Enrichment = "A new title", nil
	if a.Version() != c.Version() {
		t.Error("a change to the title or the enrichment must not change the version (P14)")
	}
	c.Logic.Normal = nil
	if c.Version() != "" {
		t.Error("a rule with no normal form has no version")
	}
}
