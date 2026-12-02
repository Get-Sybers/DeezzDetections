package catalogue

import (
	"slices"
	"strings"
	"testing"
)

const (
	urlAlpha = "https://example.com/alpha"
	urlBeta  = "https://example.com/beta"
)

// valid is the smallest catalogue that passes every check: two sources, two
// principles, one intake list that repeats a URL. Each test breaks one thing.
func valid() Catalogue {
	term := func(t string) Term { return Term{Term: t, Means: "means " + t} }
	return Catalogue{
		Vocab: Vocab{
			Roles: []Term{
				{Term: "rule-corpus", Means: "holds rules", Ingest: []string{"candidate", "blocked"}},
				{Term: "detection-engine", Means: "runs rules", Ingest: []string{"none"}},
				{Term: "unclassified", Means: "unknown", Ingest: []string{"blocked"}},
			},
			Forms: []Term{
				{Term: "sigma", Means: "sigma", Kind: "rule", Over: "records"},
				{Term: "yara", Means: "yara", Kind: "rule", Over: "bytes"},
				{Term: "suricata", Means: "suricata", Kind: "rule", Over: "packets"},
				{Term: "markdown", Means: "markdown", Kind: "data"},
				{Term: "none", Means: "nothing", Kind: "data"},
			},
			Platforms: []Term{term("windows"), term("linux"), term("network"), term("any")},
			Artefacts: []Term{term("event-log"), term("file-content"), term("network-capture"), term("none")},
			Licences: []Term{
				{Term: "permissive", Means: "permissive", Ingest: []string{"candidate", "none", "blocked"}},
				{Term: "copyleft", Means: "copyleft", Ingest: []string{"none", "blocked"}},
				{Term: "unverified", Means: "unread", Ingest: []string{"blocked"}},
			},
			Ingest:    []Term{term("candidate"), term("blocked"), term("none")},
			Relations: []Term{term("input"), term("precedent")},
			States:    []Term{term("read"), term("partial"), term("described"), term("unread")},
			Statuses:  []Term{term("stated"), term("begun"), term("held")},

			Methods:           []Term{term("signature")},
			Traces:            []Term{term("tool-run")},
			Enrichments:       []Term{term("severity")},
			EnrichmentSources: []Term{term("upstream"), term("maintainer"), term("method")},
			TuningKinds:       []Term{term("exclusion")},
			Classes:           []Term{term("process-start")},
			NotRunReasons:     []Term{term("unmapped-field"), term("no-records-of-class")},
		},
		Fields: []Field{
			{Name: "process.command_line", Type: "string", ECS: "process.command_line", Sigma: []string{"CommandLine"}, Means: "the command line"},
			{Name: "process.pid", Type: "int", Sigma: []string{"ProcessId"}, Means: "the process id"},
			{Name: "process.parent.executable", Type: "string", Sigma: []string{"ParentImage"}, Means: "the parent's executable"},
		},
		Mappings: []Mapping{{
			Shape: "win-process", Parsers: []string{"parser"}, Class: "process-start", Platform: "windows", From: "a test",
			When:   map[string][]string{"EventID": {"1"}},
			Fields: []FieldMap{{Field: "process.command_line", Native: "CommandLine"}, {Field: "process.pid", Native: "ProcessId"}},
		}},
		Sources: []Source{
			{
				Key: "alpha", Name: "Alpha", URLs: []string{urlAlpha}, Summary: "a rule corpus",
				Role: "rule-corpus", Forms: []string{"sigma"}, Platforms: []string{"windows"}, Artefacts: []string{"event-log"},
				Licence: Licence{Name: "MIT", Class: "permissive"},
				Ingest:  Ingest{Mode: "candidate"},
				Size:    "10 rules", Activity: "active", Offline: "git clone",
				Checked:    Check{State: "read", On: "2026-12-02", By: "page read"},
				Principles: []Assignment{{Principle: "P1", Relation: "input", Why: "It holds rules."}},
			},
			{
				Key: "beta", Name: "Beta", URLs: []string{urlBeta}, Summary: "an engine",
				Role: "detection-engine", Forms: []string{"yara"}, Platforms: []string{"any"}, Artefacts: []string{"none"},
				Licence: Licence{Name: "GPL-3.0", Class: "copyleft", Note: "derived works are GPL"},
				Ingest:  Ingest{Mode: "none"},
				Size:    "a tool", Activity: "active", Offline: "git clone",
				Checked:    Check{State: "read", On: "2026-12-02", By: "page read"},
				Principles: []Assignment{{Principle: "P2", Relation: "precedent", Why: "It runs rules."}},
			},
		},
		Ledger: []Principle{
			{ID: "P1", Title: "One", Section: "Part", Status: "begun", Build: "something", Next: "more"},
			{ID: "P2", Title: "Two", Section: "Part", Status: "stated", Build: "nothing", Next: "start"},
		},
		Intake: []Intake{{Name: "a.txt", Note: []string{"from a test"}, URLs: []string{urlAlpha, urlBeta, urlBeta}}},
	}
}

// formNamed finds a form in a fixture's vocabulary by its term, so that a test
// does not depend on where the fixture lists it.
func formNamed(c *Catalogue, term string) *Term {
	for i := range c.Vocab.Forms {
		if c.Vocab.Forms[i].Term == term {
			return &c.Vocab.Forms[i]
		}
	}
	panic("no form " + term)
}

func joined(c Catalogue) string { return strings.Join(c.Problems(), "\n") }

func TestFixtureIsValid(t *testing.T) {
	if got := valid().Problems(); len(got) != 0 {
		t.Fatalf("the fixture must be valid, got:\n%s", strings.Join(got, "\n"))
	}
}

func TestProblems(t *testing.T) {
	unread := func(c *Catalogue) {
		s := &c.Sources[0]
		s.Role, s.Forms, s.Platforms, s.Artefacts = "unclassified", []string{"none"}, []string{"any"}, []string{"none"}
		s.Checked = Check{State: "unread", On: "2026-12-02", By: "none", Gaps: []string{"everything"}}
		s.Licence = Licence{Name: "unverified", Class: "unverified", Note: "not read"}
		s.Ingest = Ingest{Mode: "blocked", Note: "not read"}
		s.Principles[0].Why = "Provisional: by name only."
	}
	described := func(c *Catalogue) {
		s := &c.Sources[0]
		s.Checked = Check{State: "described", On: "2026-12-02", By: "search results", Gaps: []string{"the page"}}
		s.Licence = Licence{Name: "unverified", Class: "unverified", Note: "not read"}
		s.Ingest = Ingest{Mode: "blocked", Note: "not read"}
		s.Principles[0].Why = "Provisional: described only."
	}
	tests := []struct {
		name   string
		mutate func(*Catalogue)
		want   string
	}{
		// P3: keys
		{"duplicate key", func(c *Catalogue) { c.Sources[1].Key = "alpha" }, "key is used twice (P3)"},
		{"key is not a slug", func(c *Catalogue) { c.Sources[0].Key = "Alpha_1" }, "must be lowercase words joined by hyphens (P3)"},
		{"empty key", func(c *Catalogue) { c.Sources[0].Key = "" }, "must be lowercase words joined by hyphens (P3)"},
		// P1: one home, and nothing left behind
		{"URL in two sources", func(c *Catalogue) { c.Sources[1].URLs = append(c.Sources[1].URLs, urlAlpha) }, "held by 2 sources (P1: one home)"},
		{"URL twice in one source", func(c *Catalogue) { c.Sources[0].URLs = []string{urlAlpha, urlAlpha} }, "lists " + urlAlpha + " twice"},
		{"URL not https", func(c *Catalogue) { c.Sources[0].URLs = []string{"http://example.com/alpha"} }, "is not a plain https URL"},
		{"URL with spaces round it", func(c *Catalogue) { c.Sources[0].URLs = []string{urlAlpha + " "} }, "is not a plain https URL"},
		{"no URL", func(c *Catalogue) { c.Sources[0].URLs = nil }, "no URL"},
		{"intake URL left behind", func(c *Catalogue) { c.Intake[0].URLs = append(c.Intake[0].URLs, "https://example.com/gamma") }, "held by no source (left behind)"},
		{"source URL from nowhere", func(c *Catalogue) { c.Sources[0].URLs = append(c.Sources[0].URLs, "https://example.com/new") }, "is in no intake list"},
		{"no intake list", func(c *Catalogue) { c.Intake = nil }, "intake: no list"},
		{"intake without a provenance note", func(c *Catalogue) { c.Intake[0].Note = nil }, "no comment lines to say where the list came from (P2)"},
		{"intake without URLs", func(c *Catalogue) { c.Intake = append(c.Intake, Intake{Name: "b.txt", Note: []string{"n"}}) }, "intake b.txt: no URLs"},
		// P4: closed vocabularies
		{"unknown role", func(c *Catalogue) { c.Sources[0].Role = "rule-pile" }, `role "rule-pile" is not in the closed vocabulary (P4)`},
		{"unknown form", func(c *Catalogue) { c.Sources[0].Forms = []string{"sigmaa"} }, `forms "sigmaa" is not in the closed vocabulary (P4)`},
		{"unknown platform", func(c *Catalogue) { c.Sources[0].Platforms = []string{"amiga"} }, `platforms "amiga" is not in the closed vocabulary (P4)`},
		{"unknown artefact", func(c *Catalogue) { c.Sources[0].Artefacts = []string{"tea-leaves"} }, `artefacts "tea-leaves" is not in the closed vocabulary (P4)`},
		{"none beside other forms", func(c *Catalogue) { c.Sources[0].Forms = []string{"sigma", "none"} }, `forms lists "none" beside other terms`},
		{"any beside other platforms", func(c *Catalogue) { c.Sources[0].Platforms = []string{"windows", "any"} }, `platforms lists "any" beside other terms`},
		{"form repeated", func(c *Catalogue) { c.Sources[0].Forms = []string{"sigma", "sigma"} }, `forms repeats "sigma"`},
		{"no forms", func(c *Catalogue) { c.Sources[0].Forms = nil }, "forms is empty"},
		{"rule corpus holding only data", func(c *Catalogue) { c.Sources[0].Forms = []string{"markdown"} }, "must hold at least one rule or program form"},
		// P2: licence and what may be done with a source
		{"unknown licence class", func(c *Catalogue) { c.Sources[0].Licence.Class = "vibes" }, `licence class "vibes" is not in the closed vocabulary (P2)`},
		{"candidate under copyleft", func(c *Catalogue) { c.Sources[0].Licence = Licence{Name: "GPL-3.0", Class: "copyleft", Note: "gpl"} }, `ingest "candidate" is not allowed under licence class "copyleft" (P2)`},
		{"ingest not allowed for the role", func(c *Catalogue) { c.Sources[1].Ingest.Mode = "candidate" }, `ingest "candidate" is not allowed for role "detection-engine"`},
		{"unknown ingest mode", func(c *Catalogue) { c.Sources[0].Ingest.Mode = "yolo" }, `ingest mode "yolo" is not in the closed vocabulary`},
		{"blocked without a reason", func(c *Catalogue) { c.Sources[0].Ingest = Ingest{Mode: "blocked"} }, "ingest blocked must say why"},
		{"licence not plainly permissive, no note", func(c *Catalogue) { c.Sources[1].Licence.Note = "" }, "needs a note on what its terms say (P2)"},
		{"no licence name", func(c *Catalogue) { c.Sources[0].Licence.Name = "" }, "licence name is empty"},
		{"no way to get it offline", func(c *Catalogue) { c.Sources[0].Offline = "unknown" }, "needs a known way to get it with no network (P20)"},
		{"bad check date", func(c *Catalogue) { c.Sources[0].Checked.On = "02/12/2026" }, "is not a date as YYYY-MM-DD (P2)"},
		{"no check method", func(c *Catalogue) { c.Sources[0].Checked.By = "" }, "checked.by is empty"},
		{"unknown check state", func(c *Catalogue) { c.Sources[0].Checked.State = "skimmed" }, `checked.state "skimmed" is not in the states vocabulary`},
		// P19: not read means kept out and said so
		{"partial without gaps", func(c *Catalogue) { c.Sources[0].Checked.State = "partial" }, "that was partial must list what was not checked (P19)"},
		{"unread without gaps", func(c *Catalogue) { unread(c); c.Sources[0].Checked.Gaps = nil }, "that was unread must list what was not checked (P19)"},
		{"empty gap", func(c *Catalogue) { c.Sources[0].Checked.Gaps = []string{" "} }, "checked.gaps holds an empty entry"},
		{"unverified licence on a read source", func(c *Catalogue) { c.Sources[0].Licence.Class = "unverified" }, "licence class unverified goes with a source whose page was not read"},
		{"unread source with a licence", func(c *Catalogue) { unread(c); c.Sources[0].Licence.Class = "permissive" }, "licence class unverified goes with a source whose page was not read"},
		{"described source with a licence", func(c *Catalogue) { described(c); c.Sources[0].Licence.Class = "permissive" }, "licence class unverified goes with a source whose page was not read"},
		{"unread source let in", func(c *Catalogue) { unread(c); c.Sources[0].Ingest = Ingest{Mode: "candidate"} }, `ingest "candidate" is not allowed under licence class "unverified" (P2)`},
		{"unread source claims without saying provisional", func(c *Catalogue) { unread(c); c.Sources[0].Principles[0].Why = "It holds rules." }, `the reason starts "Provisional" if and only if the source was not read (P19)`},
		{"described source claims without saying provisional", func(c *Catalogue) { described(c); c.Sources[0].Principles[0].Why = "It holds rules." }, `the reason starts "Provisional" if and only if the source was not read (P19)`},
		{"read source claims provisional", func(c *Catalogue) { c.Sources[0].Principles[0].Why = "Provisional guess." }, `the reason starts "Provisional" if and only if the source was not read (P19)`},
		// a role comes from something read or described; unread means unclassified
		{"unread source given a role", func(c *Catalogue) {
			unread(c)
			c.Sources[0].Role = "rule-corpus"
			c.Sources[0].Forms = []string{"sigma"}
		}, "role unclassified goes with state unread, and only with it"},
		{"described source left unclassified", func(c *Catalogue) { described(c); c.Sources[0].Role = "unclassified" }, "role unclassified goes with state unread, and only with it"},
		{"read source left unclassified", func(c *Catalogue) { c.Sources[0].Role = "unclassified" }, "role unclassified goes with state unread, and only with it"},
		{"unclassified source that claims something", func(c *Catalogue) { unread(c); c.Sources[0].Platforms = []string{"windows"} }, "an unclassified source claims nothing"},
		{"described without gaps", func(c *Catalogue) { described(c); c.Sources[0].Checked.Gaps = nil }, "that was described must list what was not checked (P19)"},
		{"described source let in", func(c *Catalogue) { described(c); c.Sources[0].Ingest = Ingest{Mode: "candidate"} }, `ingest "candidate" is not allowed under licence class "unverified" (P2)`},
		// assignments: no resource left behind
		{"no assignment", func(c *Catalogue) { c.Sources[0].Principles = nil }, "assigned to no principle (left behind)"},
		{"assigned to an unknown principle", func(c *Catalogue) { c.Sources[0].Principles[0].Principle = "P9" }, "names a principle that is not in the ledger"},
		{"unknown relation", func(c *Catalogue) { c.Sources[0].Principles[0].Relation = "vibes" }, `relation "vibes" is not in the closed vocabulary`},
		{"relation assigned twice", func(c *Catalogue) {
			c.Sources[0].Principles = append(c.Sources[0].Principles, c.Sources[0].Principles[0])
		}, "the input relation is assigned twice"},
		{"empty reason", func(c *Catalogue) { c.Sources[0].Principles[0].Why = " " }, "says nothing of why"},
		{"reason too long", func(c *Catalogue) { c.Sources[0].Principles[0].Why = strings.Repeat("x", maxWhy+1) }, "over 320: one sentence"},
		// the ledger: no principle ignored
		{"principle with no resource and no gap", func(c *Catalogue) { c.Sources[1].Principles[0].Principle = "P1" }, "principle P2: no resource is assigned to it and no gap is stated"},
		{"principle id twice", func(c *Catalogue) { c.Ledger[1].ID = "P1" }, "principle P1: listed twice in the ledger"},
		{"principle id malformed", func(c *Catalogue) { c.Ledger[1].ID = "Q2" }, `id "Q2" is not P followed by a number`},
		{"ledger without next", func(c *Catalogue) { c.Ledger[0].Next = "" }, "next is empty; every principle says what exists and what comes next"},
		{"ledger without build", func(c *Catalogue) { c.Ledger[0].Build = " " }, "build is empty"},
		{"unknown status", func(c *Catalogue) { c.Ledger[0].Status = "done" }, `status "done" is not in the statuses vocabulary`},
		{"held without tests", func(c *Catalogue) { c.Ledger[0].Status = "held" }, "status held must name the tests that hold it (P13: status is earned)"},
		{"tests without held", func(c *Catalogue) { c.Ledger[0].HeldBy = []string{"TestX"} }, "held_by is only for status held"},
		{"empty ledger", func(c *Catalogue) { c.Ledger = nil }, "ledger: empty"},
		// the vocabularies themselves
		{"term is not a slug", func(c *Catalogue) { c.Vocab.Platforms[0].Term = "Windows 11" }, `vocab platforms "Windows 11": a term is lowercase words joined by hyphens`},
		{"term without a definition", func(c *Catalogue) { c.Vocab.Platforms[0].Means = "" }, `vocab platforms "windows": has no definition`},
		{"term defined twice", func(c *Catalogue) { c.Vocab.Platforms = append(c.Vocab.Platforms, c.Vocab.Platforms[0]) }, `vocab platforms: "windows" is defined twice`},
		{"empty vocabulary", func(c *Catalogue) { c.Vocab.Artefacts = nil }, "vocab artefacts: empty"},
		{"role allows no ingest", func(c *Catalogue) { c.Vocab.Roles[0].Ingest = nil }, `vocab roles "rule-corpus": lists no ingest posture it allows`},
		{"role allows an unknown ingest", func(c *Catalogue) { c.Vocab.Roles[0].Ingest = []string{"candidate", "yolo"} }, `allows ingest "yolo", which is not in the ingest vocabulary`},
		{"form of no kind", func(c *Catalogue) { formNamed(c, "markdown").Kind = "" }, `vocab forms "markdown": kind "" is not rule, program, data or config`},
		{"rule form that runs over nothing", func(c *Catalogue) { c.Vocab.Forms[0].Over = "" }, `vocab forms "sigma": a rule form says what it runs over`},
		{"data form that runs over something", func(c *Catalogue) { formNamed(c, "markdown").Over = "bytes" }, `vocab forms "markdown": only a rule form has an over`},
		{"two relations with one initial", func(c *Catalogue) { c.Vocab.Relations = append(c.Vocab.Relations, Term{Term: "input-two", Means: "m"}) }, `"input" and "input-two" start with the same letter`},
		{"no sources", func(c *Catalogue) { c.Sources = nil }, "sources: the register is empty"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := valid()
			tc.mutate(&c)
			got := joined(c)
			if !strings.Contains(got, tc.want) {
				t.Errorf("want a problem containing %q, got:\n%s", tc.want, got)
			}
		})
	}
}

func TestProblemsAreSortedAndStable(t *testing.T) {
	c := valid()
	c.Sources[0].Key = "Bad Key"
	c.Sources[0].Role = "nope"
	c.Sources[1].Forms = nil
	got := c.Problems()
	if len(got) < 3 {
		t.Fatalf("want several problems, got %v", got)
	}
	if !slices.IsSorted(got) {
		t.Errorf("problems are not sorted: %v", got)
	}
	if again := c.Problems(); !slices.Equal(got, again) {
		t.Errorf("two runs differ:\n%v\n%v", got, again)
	}
}

// A stated gap is how a principle that no resource bears on is still
// accounted for (no principle ignored), so it must satisfy the check.
func TestGapStandsInForAResource(t *testing.T) {
	c := valid()
	c.Sources[1].Principles[0].Principle = "P1"
	if got := c.PrinciplesWithoutSource(); !slices.Equal(got, []string{"P2"}) {
		t.Fatalf("PrinciplesWithoutSource = %v, want [P2]", got)
	}
	c.Ledger[1].Gap = "No surveyed resource states a read-only guarantee."
	if got := c.PrinciplesWithoutSource(); len(got) != 0 {
		t.Errorf("a stated gap must account for the principle, got %v", got)
	}
	if got := joined(c); got != "" {
		t.Errorf("want no problems, got:\n%s", got)
	}
}

func TestSourcesWithoutPrinciple(t *testing.T) {
	c := valid()
	c.Sources[1].Principles = nil
	if got := c.SourcesWithoutPrinciple(); !slices.Equal(got, []string{"beta"}) {
		t.Errorf("SourcesWithoutPrinciple = %v, want [beta]", got)
	}
}
