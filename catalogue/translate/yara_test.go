package translate

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Get-Sybers/DeezzDetections/catalogue"
)

const yaraFile = `import "pe"

rule First
{
    meta:
        description = "The first rule"
        mitre_att = "T1588.002, T1195.002"
        author = "Someone"
        reference = "https://example.com/r"
        confidence = "medium"
    strings:
        $go = "Go build ID:" ascii
        $q = "\"quoted\"" ascii
        $ua1 = "agent-one/1.0" ascii
        $ua2 = "agent-two/1.0" wide nocase
        $fn1 = "list_things" ascii
        $fn2 = "record_fact" ascii
    condition:
        filesize < 150MB and $go and (
            (2 of ($ua*)) or
            (all of ($fn*) and any of ($ua*, $q)) or
            (not $q and 1 of them)
        )
}

rule Second
{
    strings:
        $a = "alpha"
        $b = "beta"
    condition:
        $a and $b
}

private rule Hidden
{
    strings:
        $a = "x"
    condition:
        $a
}
`

func TestYARANormalForm(t *testing.T) {
	res, err := YARA([]byte(yaraFile), "First")
	if err != nil {
		t.Fatal(err)
	}
	n := res.Normal
	if n.Over != "bytes" || len(n.Strings) != 6 {
		t.Fatalf("normal = %+v", n)
	}
	if got := n.Strings[1]; got.ID != "$q" || got.Value != `"quoted"` || got.Kind != "text" {
		t.Errorf("an escaped quote must be unescaped in the value: %+v", got)
	}
	if got := n.Strings[3]; len(got.Mods) != 2 || got.Mods[0] != "wide" || got.Mods[1] != "nocase" {
		t.Errorf("modifiers keep their order: %+v", got)
	}
	cond, _ := json.Marshal(n.Condition)
	want := `{"and":[{"filesize":{"op":"\u003c","value":"150MB"}},{"str":"$go"},{"or":[{"of":{"min":2,"set":["$ua*"]}},{"and":[{"of":{"all":true,"set":["$fn*"]}},{"of":{"min":1,"set":["$ua*","$q"]}}]},{"and":[{"not":{"str":"$q"}},{"of":{"min":1,"set":["them"]}}]}]}]}`
	if string(cond) != want {
		t.Errorf("condition\n got  %s\n want %s", cond, want)
	}
	h := res.Header
	if h.Title != "First" || h.ID != "First" || h.Author != "Someone" || strings.Join(h.Techniques, ",") != "T1588.002,T1195.002" {
		t.Errorf("header = %+v", h)
	}
	if len(h.Enrichment) != 3 || h.Enrichment[0].Field != "description" || h.Enrichment[2].Field != "confidence" {
		t.Errorf("enrichment = %+v", h.Enrichment)
	}
	if !strings.HasPrefix(string(res.Source), "rule First\n") || !strings.HasSuffix(string(res.Source), "\n}\n") || strings.Contains(string(res.Source), "Second") {
		t.Errorf("the source form is the text of that one rule, unchanged:\n%s", res.Source)
	}
}

// What is written back out is a rule the engine reads and the translator
// reads again to the same tree: the no-loss check, tried on its own.
func TestYARARendersWhatItReads(t *testing.T) {
	res, err := YARA([]byte(yaraFile), "First")
	if err != nil {
		t.Fatal(err)
	}
	text := RenderYARA(res.Normal, "Back")
	again, err := YARA([]byte(text), "Back")
	if err != nil {
		t.Fatalf("what was written does not read back: %v\n%s", err, text)
	}
	a, _ := json.Marshal(res.Normal)
	b, _ := json.Marshal(again.Normal)
	if string(a) != string(b) {
		t.Errorf("written and read again, the normal form changed:\n%s\n%s", a, b)
	}
}

func TestYARARefusals(t *testing.T) {
	rule := func(strs, cond string) string {
		return "rule R\n{\n    strings:\n" + strs + "    condition:\n        " + cond + "\n}\n"
	}
	tests := []struct{ name, file, want string }{
		{"a private rule", yaraFile, ""},
		{"a hex string", rule("        $a = { 6A 40 68 }\n", "$a"), "a hex string"},
		{"a regular expression string", rule("        $a = /ab+c/\n", "$a"), "a regular expression"},
		{"a string modifier outside the subset", rule("        $a = \"x\" xor\n", "$a"), `the string modifier "xor"`},
		{"an escape outside the subset", rule("        $a = \"\\x41\"\n", "$a"), `the escape \x`},
		{"a module", rule("        $a = \"x\"\n", "pe.is_dll() and $a"), "a dotted name, such as a module's"},
		{"a string count", rule("        $a = \"x\"\n", "#a > 2"), "the character"},
		{"an external variable", rule("        $a = \"x\"\n", "$a and ext_var"), "in a condition"},
		{"filesize against a name", rule("        $a = \"x\"\n", "filesize < limit and $a"), "a number is expected"},
		{"a comment", "rule R\n{\n    // note\n    strings:\n        $a = \"x\"\n    condition:\n        $a\n}\n", "a comment inside the rule"},
		{"tags", "rule R : tag\n{\n    strings:\n        $a = \"x\"\n    condition:\n        $a\n}\n", "rule tags"},
		{"no strings", "rule R\n{\n    condition:\n        filesize < 1KB\n}\n", "without strings or without a condition"},
		{"a wildcard outside an of", rule("        $a1 = \"x\"\n", "$a*"), "outside an of"},
		{"a quantifier of none", rule("        $a = \"x\"\n", "none of them"), "the quantifier"},
		{"a zero quantifier", rule("        $a = \"x\"\n", "0 of them"), "the quantifier"},
		{"parentheses that would fill the stack", rule("        $a = \"x\"\n", strings.Repeat("(", 300_000)+"$a"), "parentheses more than 100 deep"},
		{"an unclosed string", "rule R\n{\n    strings:\n        $a = \"x\n    condition:\n        $a\n}\n", "runs over a line"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.want == "" {
				_, err := YARA([]byte(tc.file), "Hidden")
				var r *Refusal
				if !errors.As(err, &r) || !strings.Contains(err.Error(), "a private or global rule") {
					t.Errorf("a private rule must be refused: %v", err)
				}
				return
			}
			_, err := YARA([]byte(tc.file), "R")
			var r *Refusal
			if !errors.As(err, &r) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want a refusal containing %q, got %v", tc.want, err)
			}
		})
	}
	if _, err := YARA([]byte(yaraFile), "Absent"); err == nil || !strings.Contains(err.Error(), "0 rules called Absent") {
		t.Errorf("a rule that is not in the file: %v", err)
	}
	if _, err := YARA([]byte(yaraFile+"\n"+yaraFile), "Second"); err == nil || !strings.Contains(err.Error(), "2 rules called Second") {
		t.Errorf("a name that is not unique: %v", err)
	}
}

// What YARA reads as the same rule becomes the same normal form, however it is
// spelt.
func TestYARASpellings(t *testing.T) {
	normal := func(str, cond string) string {
		t.Helper()
		res, err := YARA([]byte("rule R\n{\n    strings:\n        $a = "+str+"\n    condition:\n        "+cond+"\n}\n"), "R")
		if err != nil {
			t.Fatalf("%s, %s: %v", str, cond, err)
		}
		b, _ := json.Marshal(res.Normal)
		return string(b)
	}
	for _, tc := range []struct{ str, cond, same string }{
		{`"x"`, "not not $a", "$a"},
		{`"x"`, "not (not (not $a))", "not $a"},
		{`"x"`, "01 of them", "any of them"},
	} {
		if got, want := normal(tc.str, tc.cond), normal(tc.str, tc.same); got != want {
			t.Errorf("%s is %s and %s is %s", tc.cond, got, tc.same, want)
		}
	}
	if got, want := normal("\"a\tb\rc\"", "$a"), normal(`"a\tb\rc"`, "$a"); got != want {
		t.Errorf("a tab and a carriage return as they are give %s, escaped %s", got, want)
	}
}

func TestYARAMetaTechniqueMustBeAnID(t *testing.T) {
	file := "rule R\n{\n    meta:\n        mitre_att = \"credential theft\"\n    strings:\n        $a = \"x\"\n    condition:\n        $a\n}\n"
	if _, err := YARA([]byte(file), "R"); err == nil || !strings.Contains(err.Error(), "not an ATT&CK technique id") {
		t.Errorf("mitre_att that is not an id: %v", err)
	}
}

// The condition in the file and the normal form it becomes must agree on
// meaning, so a translation is also tried against the catalogue's validator.
func TestYARAResultPassesTheCatalogueChecks(t *testing.T) {
	res, err := YARA([]byte(yaraFile), "First")
	if err != nil {
		t.Fatal(err)
	}
	r := catalogue.Rule{Logic: catalogue.Logic{Normal: &res.Normal}}
	if v := r.Version(); len(v) != 64 {
		t.Errorf("a translated rule has a version: %q", v)
	}
}
