package catalogue

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestEmbeddedLoads(t *testing.T) {
	c, err := Embedded()
	if err != nil {
		t.Fatalf("Embedded: %v", err)
	}
	if len(c.Sources) == 0 || len(c.Ledger) == 0 || len(c.Intake) == 0 {
		t.Fatalf("the embedded catalogue is empty: %d sources, %d principles, %d intake lists", len(c.Sources), len(c.Ledger), len(c.Intake))
	}
}

// P20, as far as the catalogue goes: its data travels in the binary, so it
// loads from an empty directory with no file to find and no network.
func TestEmbeddedNeedsNoFiles(t *testing.T) {
	t.Chdir(t.TempDir())
	if _, err := Embedded(); err != nil {
		t.Fatalf("Embedded from an empty directory: %v", err)
	}
}

func TestEmbeddedHasNoProblems(t *testing.T) {
	c, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Problems(); len(got) != 0 {
		t.Fatalf("the register has %d problem(s):\n%s", len(got), strings.Join(got, "\n"))
	}
}

// "None are to be left behind": every URL handed over is held by one source,
// and every source is assigned to at least one principle.
func TestNoResourceLeftBehind(t *testing.T) {
	c, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	held := map[string][]string{}
	for i := range c.Sources {
		for _, u := range c.Sources[i].URLs {
			held[u] = append(held[u], c.Sources[i].Key)
		}
	}
	for _, in := range c.Intake {
		for _, u := range in.URLs {
			if n := len(held[u]); n != 1 {
				t.Errorf("%s: %s is held by %d sources %v, want exactly 1", in.Name, u, n, held[u])
			}
		}
	}
	if got := c.SourcesWithoutPrinciple(); len(got) != 0 {
		t.Errorf("resources assigned to no principle: %v", got)
	}
}

// "No principle is to be ignored on any run": every principle has a resource
// bearing on it or a stated gap, and says what exists and what comes next.
func TestNoPrincipleIgnored(t *testing.T) {
	c, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if got := c.PrinciplesWithoutSource(); len(got) != 0 {
		t.Errorf("principles with no resource and no gap: %v", got)
	}
	for i := range c.Ledger {
		l := &c.Ledger[i]
		if strings.TrimSpace(l.Build) == "" || strings.TrimSpace(l.Next) == "" {
			t.Errorf("%s: the ledger must say what exists (build) and what comes next (next)", l.ID)
		}
	}
}

// Issue 3 listed 41 URLs, one of them twice. The register holds the 40
// distinct ones, folded into fewer resources where one resource has two
// URLs: P1 at resource level.
func TestIssue3Folds(t *testing.T) {
	c, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	var in *Intake
	for i := range c.Intake {
		if c.Intake[i].Name == "issue-3.txt" {
			in = &c.Intake[i]
		}
	}
	if in == nil {
		t.Fatal("intake/issue-3.txt is missing")
	}
	total, distinct := countDistinct(in.URLs)
	if total != 41 || distinct != 40 {
		t.Fatalf("issue-3.txt holds %d URLs, %d distinct; want 41 and 40: the list is a record and must not change", total, distinct)
	}
	urls := 0
	var folded []string
	for i := range c.Sources {
		urls += len(c.Sources[i].URLs)
		if len(c.Sources[i].URLs) > 1 {
			folded = append(folded, c.Sources[i].Key)
		}
	}
	if urls != distinct {
		t.Errorf("the register holds %d URLs, want the %d distinct ones in the intake", urls, distinct)
	}
	slices.Sort(folded)
	if want := []string{"attackrulemap", "elastic-detection-rules"}; !slices.Equal(folded, want) {
		t.Errorf("resources reached by more than one URL = %v, want %v", folded, want)
	}
	if len(c.Sources) != 38 {
		t.Errorf("%d resources, want 38 for the 40 distinct URLs of issue 3 (the register may grow, but this intake may not shrink)", len(c.Sources))
	}
}

func TestLoadRejects(t *testing.T) {
	good := func() fstest.MapFS {
		return fstest.MapFS{
			"vocab.json":      {Data: []byte(`{}`)},
			"sources.json":    {Data: []byte(`[]`)},
			"principles.json": {Data: []byte(`[]`)},
			"fields.json":     {Data: []byte(`[]`)},
			"mappings.json":   {Data: []byte(`[]`)},
			"intake/a.txt":    {Data: []byte("# note\nhttps://example.com/a\n")},
		}
	}
	tests := []struct {
		name   string
		mutate func(fstest.MapFS)
		want   string
	}{
		{"unknown field", func(m fstest.MapFS) { m["sources.json"] = &fstest.MapFile{Data: []byte(`[{"kee":"x"}]`)} }, "unknown field"},
		{"data after the value", func(m fstest.MapFS) { m["vocab.json"] = &fstest.MapFile{Data: []byte(`{} {}`)} }, "data after the JSON value"},
		{"malformed JSON", func(m fstest.MapFS) { m["principles.json"] = &fstest.MapFile{Data: []byte(`[`)} }, "parse principles.json"},
		{"missing file", func(m fstest.MapFS) { delete(m, "sources.json") }, "read sources.json"},
		{"missing intake", func(m fstest.MapFS) { delete(m, "intake/a.txt") }, "read intake"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := good()
			tc.mutate(m)
			_, err := Load(m)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load error = %v, want one containing %q", err, tc.want)
			}
		})
	}
	if _, err := Load(good()); err != nil {
		t.Errorf("Load of a well-formed catalogue: %v", err)
	}
}

func TestParseIntake(t *testing.T) {
	got := parseIntake("x.txt", "# one\n\n  # two  \nhttps://a\nhttps://b\n\nhttps://a\n")
	want := Intake{Name: "x.txt", Note: []string{"one", "two"}, URLs: []string{"https://a", "https://b", "https://a"}}
	if got.Name != want.Name || !slices.Equal(got.Note, want.Note) || !slices.Equal(got.URLs, want.URLs) {
		t.Errorf("parseIntake = %+v, want %+v", got, want)
	}
}

// The data files must stay in the form a person edits: this guards against a
// tool rewriting them without a final newline or with CRLF endings.
func TestDataFilesAreLF(t *testing.T) {
	for _, name := range []string{"vocab.json", "sources.json", "principles.json", "intake/issue-3.txt"} {
		raw, err := os.ReadFile(filepath.FromSlash(name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "\r") {
			t.Errorf("%s has carriage returns", name)
		}
		if !strings.HasSuffix(string(raw), "\n") {
			t.Errorf("%s has no final newline", name)
		}
	}
}
