package catalogue

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
)

const sourceText = "title: one\n"

func sum(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

func validRule() Rule {
	return Rule{
		Key: "rule-one", Title: "One", Method: "signature", Form: "sigma",
		Origins: []Origin{{
			Source: "alpha", ID: "id-1", Path: "rules/one.yml", Version: "abc123",
			Retrieved: "2026-12-02", Author: "A. Author", Licence: "MIT",
		}},
		Detects:   Detects{Techniques: []string{"T1003.001"}},
		Artefacts: []string{"event-log"},
		Platforms: []string{"windows"},
		Logic: Logic{
			Source: SourceForm{File: "source/one.yml", SHA256: sum(sourceText)},
			Normal: &Normal{Over: "records", Class: "process-start", Platform: "windows", Match: &Node{Any: []Node{
				{Field: "process.command_line", Op: "contains", Value: "mimikatz"},
				{Field: "process.command_line", Op: "contains", Value: "sekurlsa"},
			}}},
		},
		Enrichment: []Enrichment{{Field: "severity", Value: "high", Source: "upstream"}},
	}
}

func validTuning() Tuning {
	return Tuning{Rule: "rule-one", Kind: "exclusion", Value: "parent is backup.exe", Reason: "the nightly backup trips it", Evidence: "case 12: 40 hits, all the backup job", On: "2026-12-02"}
}

// withRule is the valid fixture plus one valid rule.
func withRule() Catalogue {
	c := valid()
	c.Rules = []Rule{validRule()}
	return c
}

func TestRuleFixtureIsValid(t *testing.T) {
	c := withRule()
	c.Tuning = []Tuning{validTuning()}
	if got := c.Problems(); len(got) != 0 {
		t.Fatalf("the fixture must be valid, got:\n%s", strings.Join(got, "\n"))
	}
}

func TestRuleProblems(t *testing.T) {
	second := func(c *Catalogue) *Rule {
		r := validRule()
		r.Key = "rule-two"
		c.Rules = append(c.Rules, r)
		return &c.Rules[1]
	}
	tests := []struct {
		name   string
		mutate func(*Catalogue)
		want   string
	}{
		// P3: keys
		{"duplicate key", func(c *Catalogue) { second(c).Key = "rule-one" }, "key is used twice (P3)"},
		{"key is not a slug", func(c *Catalogue) { c.Rules[0].Key = "Rule One" }, "must be lowercase words joined by hyphens (P3)"},
		{"no title", func(c *Catalogue) { c.Rules[0].Title = "" }, "title is empty"},
		// P13: status is never stored
		{"stored status", func(c *Catalogue) { c.Rules[0].Status = "stable" }, "status is worked out from test results, never stored (P13)"},
		// P4: method, form, organisation
		{"unknown method", func(c *Catalogue) { c.Rules[0].Method = "vibes" }, `method "vibes" is not in the closed vocabulary (P4)`},
		{"unknown form", func(c *Catalogue) { c.Rules[0].Form = "sigmaa" }, `form "sigmaa" is not in the closed vocabulary (P4)`},
		{"signature rule in a data form", func(c *Catalogue) { c.Rules[0].Form = "markdown" }, `a signature rule is written in a rule form, and "markdown" is a data form`},
		{"detects nothing", func(c *Catalogue) { c.Rules[0].Detects = Detects{} }, "says nothing of what it detects"},
		{"technique not an ATT&CK id", func(c *Catalogue) { c.Rules[0].Detects.Techniques = []string{"T10"} }, `technique "T10" is not an ATT&CK id`},
		{"technique twice", func(c *Catalogue) { c.Rules[0].Detects.Techniques = []string{"T1003", "T1003"} }, "technique T1003 is listed twice"},
		{"unknown trace", func(c *Catalogue) { c.Rules[0].Detects.Traces = []string{"vibes"} }, `trace "vibes" is not in the closed vocabulary (P4)`},
		{"a trace alone is enough", func(c *Catalogue) { c.Rules[0].Detects = Detects{Traces: []string{"tool-run"}} }, ""},
		{"unknown artefact", func(c *Catalogue) { c.Rules[0].Artefacts = []string{"tea-leaves"} }, `artefacts "tea-leaves" is not in the closed vocabulary (P4)`},
		{"reads no artefact", func(c *Catalogue) { c.Rules[0].Artefacts = []string{"none"} }, "a rule reads an artefact: none is not one"},
		{"unknown platform", func(c *Catalogue) { c.Rules[0].Platforms = []string{"amiga"} }, `platforms "amiga" is not in the closed vocabulary (P4)`},
		// P1, P2: origins
		{"no origin", func(c *Catalogue) { c.Rules[0].Origins = nil }, "no origin"},
		{"origin not in the register", func(c *Catalogue) { c.Rules[0].Origins[0].Source = "nowhere" }, "names a source that is not in the register (P2)"},
		{"origin source is not a candidate", func(c *Catalogue) { c.Rules[0].Origins[0].Source = "beta" }, `the register has this source as "none", so none of its rules may be held here (P2)`},
		{"origin without an id", func(c *Catalogue) { c.Rules[0].Origins[0].ID = "" }, "id is empty; say 'none' or 'unknown' when it is"},
		{"origin without an author", func(c *Catalogue) { c.Rules[0].Origins[0].Author = " " }, "author is empty"},
		{"origin without a licence", func(c *Catalogue) { c.Rules[0].Origins[0].Licence = "" }, "licence is empty"},
		{"origin without a version", func(c *Catalogue) { c.Rules[0].Origins[0].Version = "" }, "version is empty"},
		{"origin retrieved on no date", func(c *Catalogue) { c.Rules[0].Origins[0].Retrieved = "yesterday" }, `retrieved "yesterday" is not a date`},
		{"same upstream rule held twice", func(c *Catalogue) { second(c) }, "upstream id id-1 is already held by rule rule-one: one home for a rule (P1)"},
		{"a rule that arrived from two sources is one record", func(c *Catalogue) {
			c.Rules[0].Origins = append(c.Rules[0].Origins, Origin{Source: "alpha", ID: "id-2", Path: "x", Version: "v", Retrieved: "2026-12-02", Author: "B", Licence: "MIT"})
		}, ""},
		{"two rules with no upstream id are not duplicates", func(c *Catalogue) {
			c.Rules[0].Origins[0].ID = "none"
			second(c).Origins[0].ID = "none"
		}, ""},
		// P2: the change log
		{"change without a reason", func(c *Catalogue) { c.Rules[0].Changes = []Change{{On: "2026-12-02", What: "renamed a field"}} }, "each change needs a date as YYYY-MM-DD, what was changed and why (P2)"},
		{"change on no date", func(c *Catalogue) { c.Rules[0].Changes = []Change{{On: "later", What: "w", Why: "y"}} }, "each change needs a date"},
		{"a complete change is fine", func(c *Catalogue) { c.Rules[0].Changes = []Change{{On: "2026-12-02", What: "w", Why: "y"}} }, ""},
		// P5: the source form is kept unchanged
		{"source form escapes rules/", func(c *Catalogue) { c.Rules[0].Logic.Source.File = "../sources.json" }, "must be a relative path inside rules/"},
		{"source form is the directory itself", func(c *Catalogue) { c.Rules[0].Logic.Source.File = "." }, "must be a relative path inside rules/"},
		{"source form with no hash", func(c *Catalogue) { c.Rules[0].Logic.Source.SHA256 = "abc" }, "sha256 must be 64 lower-case hex digits"},
		// P14, P15: enrichment and its source
		{"unknown enrichment field", func(c *Catalogue) { c.Rules[0].Enrichment[0].Field = "vibes" }, "field is not in the closed vocabulary (P14)"},
		{"empty enrichment", func(c *Catalogue) { c.Rules[0].Enrichment[0].Value = "" }, "says nothing"},
		{"unknown enrichment source", func(c *Catalogue) { c.Rules[0].Enrichment[0].Source = "a friend" }, `source "a friend" is not upstream, maintainer or method (P15)`},
		{"method named for an upstream value", func(c *Catalogue) { c.Rules[0].Enrichment[0].Method = "a script" }, "a method is named if and only if the source is method (P15)"},
		{"method source with no method named", func(c *Catalogue) { c.Rules[0].Enrichment[0].Source = "method" }, "a method is named if and only if the source is method (P15)"},
		{"a named method is fine", func(c *Catalogue) {
			c.Rules[0].Enrichment[0].Source, c.Rules[0].Enrichment[0].Method = "method", "severity.py v1"
		}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := withRule()
			tc.mutate(&c)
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

func TestTuningProblems(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Tuning)
		want   string
	}{
		{"valid", func(*Tuning) {}, ""},
		{"for a rule that does not exist", func(tu *Tuning) { tu.Rule = "nowhere" }, "names a rule that is not in the catalogue"},
		{"unknown kind", func(tu *Tuning) { tu.Kind = "vibes" }, `kind "vibes" is not in the closed vocabulary (P12)`},
		{"no reason", func(tu *Tuning) { tu.Reason = "" }, "reason is empty: tuning has a reason and the evidence for it (P12)"},
		{"no evidence", func(tu *Tuning) { tu.Evidence = " " }, "evidence is empty"},
		{"no value", func(tu *Tuning) { tu.Value = "" }, "value is empty"},
		{"no date", func(tu *Tuning) { tu.On = "" }, "is not a date"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := withRule()
			tu := validTuning()
			tc.mutate(&tu)
			c.Tuning = []Tuning{tu}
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

// fixtureFS writes a catalogue out as the files Load reads, so that the
// checks that need a file system can be tried.
func fixtureFS(t *testing.T, c Catalogue, extra map[string]string) fstest.MapFS {
	t.Helper()
	m := fstest.MapFS{}
	put := func(name string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		m[name] = &fstest.MapFile{Data: b}
	}
	put("vocab.json", c.Vocab)
	put("sources.json", c.Sources)
	put("principles.json", c.Ledger)
	put("fields.json", c.Fields)
	put("mappings.json", c.Mappings)
	var in strings.Builder
	for _, n := range c.Intake[0].Note {
		in.WriteString("# " + n + "\n")
	}
	for _, u := range c.Intake[0].URLs {
		in.WriteString(u + "\n")
	}
	m["intake/a.txt"] = &fstest.MapFile{Data: []byte(in.String())}
	for i := range c.Rules {
		put(fmt.Sprintf("rules/r%d.json", i), c.Rules[i])
	}
	for i := range c.Tuning {
		put(fmt.Sprintf("tuning/t%d.json", i), c.Tuning[i])
	}
	for name, data := range extra {
		m[name] = &fstest.MapFile{Data: []byte(data)}
	}
	return m
}

func TestLoadReadsRulesAndTuning(t *testing.T) {
	c := withRule()
	c.Tuning = []Tuning{validTuning()}
	m := fixtureFS(t, c, map[string]string{
		"rules/source/one.yml": sourceText,
		"rules/README.md":      "not a record",
		"tuning/notes.txt":     "not a record",
	})
	got, err := Load(m)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Rules) != 1 || len(got.Tuning) != 1 {
		t.Fatalf("loaded %d rules and %d tuning facts, want 1 and 1", len(got.Rules), len(got.Tuning))
	}
	if p := got.Problems(); len(p) != 0 {
		t.Errorf("a catalogue loaded from files must be valid, got:\n%s", strings.Join(p, "\n"))
	}
}

// P5: the source form is kept unchanged beside the rule, and the hash is how
// anyone can tell.
func TestSourceFormIsCheckedOnDisk(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"unchanged", map[string]string{"rules/source/one.yml": sourceText}, ""},
		{"changed", map[string]string{"rules/source/one.yml": sourceText + "level: low\n"}, "differs from its recorded hash: it must be kept unchanged (P5)"},
		{"missing", map[string]string{}, "source/one.yml is missing: it is kept unchanged beside the rule (P5)"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Load(fixtureFS(t, withRule(), tc.files))
			if err != nil {
				t.Fatal(err)
			}
			problems := strings.Join(got.Problems(), "\n")
			if tc.want == "" {
				if problems != "" {
					t.Errorf("want no problems, got:\n%s", problems)
				}
				return
			}
			if !strings.Contains(problems, tc.want) {
				t.Errorf("want a problem containing %q, got:\n%s", tc.want, problems)
			}
		})
	}
}

func TestMarkdownListsRules(t *testing.T) {
	c := withRule()
	c.Tuning = []Tuning{validTuning()}
	md := c.Markdown()
	for _, want := range []string{
		"**Rules.** 1 held, and 1 tuning facts. See [Rules](#6-rules).",
		"## 6. Rules",
		"| One<br>`rule-one` | signature | sigma | alpha id-1 | T1003.001 |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the rendered fixture lacks %q:\n%s", want, md)
		}
	}
	if none := valid().Markdown(); !strings.Contains(none, "**Rules.** 0 held") || strings.Contains(none, "## 6. Rules") {
		t.Errorf("a catalogue with no rules must say so and have no rules section:\n%s", none)
	}
}
