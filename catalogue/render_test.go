package catalogue

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// update rewrites docs/resources.md from the data:
//
//	go test ./catalogue -run TestResourcesDoc -update
var update = flag.Bool("update", false, "rewrite docs/resources.md from the catalogue's data")

func repoFile(name string) string { return filepath.Join("..", filepath.FromSlash(name)) }

func TestResourcesDoc(t *testing.T) {
	c, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	want := c.Markdown()
	path := repoFile("docs/resources.md")
	if *update {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v: run go test ./catalogue -run TestResourcesDoc -update", err)
	}
	if string(got) != want {
		t.Fatalf("docs/resources.md differs from what catalogue/*.json renders: run go test ./catalogue -run TestResourcesDoc -update, and edit the data, never the document")
	}
}

func TestMarkdownIsDeterministic(t *testing.T) {
	c, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if a, b := c.Markdown(), c.Markdown(); a != b {
		t.Error("two renders of the same data differ")
	}
}

// The document must show what the gate checks: every URL, every resource and
// every principle appears in it.
func TestMarkdownShowsEverything(t *testing.T) {
	c, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	md := c.Markdown()
	for i := range c.Sources {
		s := &c.Sources[i]
		for _, u := range s.URLs {
			if !strings.Contains(md, "("+u+")") {
				t.Errorf("the document does not link %s (%s)", u, s.Key)
			}
		}
		if !strings.Contains(md, "| `"+s.Key+"` |") {
			t.Errorf("the matrix has no row for %s", s.Key)
		}
	}
	for i := range c.Ledger {
		if !strings.Contains(md, "#### "+c.Ledger[i].ID+". ") {
			t.Errorf("the document has no section for %s", c.Ledger[i].ID)
		}
	}
}

func TestMatrixMark(t *testing.T) {
	read := &Source{Checked: Check{State: "read"}, Principles: []Assignment{
		{Principle: "P1", Relation: "input"}, {Principle: "P1", Relation: "challenge"}, {Principle: "P2", Relation: "aid"},
	}}
	unread := &Source{Checked: Check{State: "unread"}, Principles: []Assignment{{Principle: "P1", Relation: "input"}}}
	described := &Source{Checked: Check{State: "described"}, Principles: []Assignment{{Principle: "P1", Relation: "input"}}}
	partial := &Source{Checked: Check{State: "partial"}, Principles: []Assignment{{Principle: "P1", Relation: "input"}}}
	tests := []struct {
		name string
		s    *Source
		id   string
		want string
	}{
		{"two relations, sorted", read, "P1", "CI"},
		{"one relation", read, "P2", "A"},
		{"none", read, "P3", ""},
		{"unread is provisional, so lower case", unread, "P1", "i"},
		{"described is provisional, so lower case", described, "P1", "i"},
		{"partly read is not provisional", partial, "P1", "I"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := matrixMark(tc.s, tc.id); got != tc.want {
				t.Errorf("matrixMark = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCellEscapes(t *testing.T) {
	if got, want := cell("a|b\nc"), `a\|b c`; got != want {
		t.Errorf("cell = %q, want %q", got, want)
	}
	if got, want := cell("a\\|b\rc"), `a\\\|b c`; got != want {
		t.Errorf("cell = %q, want %q: a backslash must not undo the escape of a pipe", got, want)
	}
	if got, want := cell("artex-<role>/1.0"), "artex-&lt;role>/1.0"; got != want {
		t.Errorf("cell = %q, want %q: an angle bracket must not be read as a tag", got, want)
	}
}

func TestMarkdownOfAFixture(t *testing.T) {
	md := valid().Markdown()
	for _, want := range []string{
		"# Resources and where they fit",
		"`a.txt` holds 3 URLs (2 distinct)",
		"**2 resources**",
		"#### P1. One: begun",
		"| `alpha` | I | |",
		"| `beta` | | P |",
		"## 5. Not read",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the rendered fixture lacks %q:\n%s", want, md)
		}
	}
}

func TestCoverageSentence(t *testing.T) {
	c := valid()
	if got := c.coverageSentence(); !strings.Contains(got, "no resource is left behind") || !strings.Contains(got, "no principle is ignored") {
		t.Errorf("a covered catalogue: %q", got)
	}
	c.Sources[1].Principles[0].Principle = "P1"
	c.Ledger[1].Gap = "no resource bears on it"
	c.Sources[0].Principles = nil
	got := c.coverageSentence()
	for _, want := range []string{"Resources with no mark: alpha", "each accounted for by a stated gap in the ledger: P2"} {
		if !strings.Contains(got, want) {
			t.Errorf("coverageSentence = %q, want it to contain %q", got, want)
		}
	}
}

func TestLicenceCell(t *testing.T) {
	tests := []struct {
		l    Licence
		want string
	}{
		{Licence{Name: "MIT", Class: "permissive"}, "permissive: MIT"},
		{Licence{Name: "unverified", Class: "unverified"}, "unverified"},
		{Licence{Name: "none stated", Class: "none-stated"}, "none-stated"},
		{Licence{Name: "none stated (README claims MIT)", Class: "none-stated"}, "none-stated: none stated (README claims MIT)"},
	}
	for _, tc := range tests {
		if got := licenceCell(tc.l); got != tc.want {
			t.Errorf("licenceCell(%+v) = %q, want %q", tc.l, got, tc.want)
		}
	}
}
