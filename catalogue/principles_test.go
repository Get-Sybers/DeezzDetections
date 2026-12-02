package catalogue

import (
	"os"
	"slices"
	"strings"
	"testing"
)

const sampleMD = `# Principles

## The catalogue

**P1. One.** Text.

- *Basis.* Text.

**P2. Two.** Text.

## The scanner

**P3. Three, with a comma.** Text.
`

func TestParsePrinciples(t *testing.T) {
	got := parsePrinciples(sampleMD)
	want := []principleHead{
		{"P1", "One", "The catalogue"},
		{"P2", "Two", "The catalogue"},
		{"P3", "Three, with a comma", "The scanner"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("parsePrinciples = %v, want %v", got, want)
	}
}

func ledgerOf(ids ...string) Catalogue {
	titles := map[string][2]string{"P1": {"One", "The catalogue"}, "P2": {"Two", "The catalogue"}, "P3": {"Three, with a comma", "The scanner"}, "P4": {"Four", "The scanner"}}
	var c Catalogue
	for _, id := range ids {
		c.Ledger = append(c.Ledger, Principle{ID: id, Title: titles[id][0], Section: titles[id][1]})
	}
	return c
}

func TestProblemsAgainst(t *testing.T) {
	tests := []struct {
		name   string
		c      Catalogue
		md     string
		want   string // empty: no problem
		wantNo bool
	}{
		{"in step", ledgerOf("P1", "P2", "P3"), sampleMD, "", true},
		{"a principle added to the document", ledgerOf("P1", "P2"), sampleMD, "principle P3: in PRINCIPLES.md but not in the ledger", false},
		{"a principle only in the ledger", ledgerOf("P1", "P2", "P3", "P4"), sampleMD, "principle P4: in the ledger but not in PRINCIPLES.md", false},
		{"a retitled principle", func() Catalogue { c := ledgerOf("P1", "P2", "P3"); c.Ledger[1].Title = "Deux"; return c }(), sampleMD, `principle P2: the ledger's title "Deux" differs`, false},
		{"a moved principle", func() Catalogue { c := ledgerOf("P1", "P2", "P3"); c.Ledger[2].Section = "The catalogue"; return c }(), sampleMD, `principle P3: the ledger's section "The catalogue" differs`, false},
		{"a reordered ledger", ledgerOf("P2", "P1", "P3"), sampleMD, "keep the order", false},
		{"a document with no principle", ledgerOf("P1"), "# nothing here\n", "no principle found", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(tc.c.ProblemsAgainst(tc.md), "\n")
			if tc.wantNo {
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

// The ledger is held to the real PRINCIPLES.md: a principle added there, or
// retitled, fails the gate until the ledger and the register account for it.
func TestLedgerMatchesPrinciplesMD(t *testing.T) {
	c, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(repoFile("PRINCIPLES.md"))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.ProblemsAgainst(string(raw)); len(got) != 0 {
		t.Fatalf("the ledger and PRINCIPLES.md disagree:\n%s", strings.Join(got, "\n"))
	}
}
