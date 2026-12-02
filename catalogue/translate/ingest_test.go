package translate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Get-Sybers/DeezzDetections/catalogue"
)

const commit = "9c1e78f25bfe4feb66e2d9766c2b84da8cb0a788"

func upstream() fstest.MapFS {
	return fstest.MapFS{
		"s/rule.yml":      {Data: sigmaRule("    selection:\n        CommandLine|contains: 'x'\n    condition: selection")},
		"y/all.yar":       {Data: []byte(yaraFile)},
		"n/all.rules":     {Data: []byte(suricataFile)},
		"s/no-id.yml":     {Data: []byte(strings.Replace(string(sigmaRule("    selection:\n        CommandLine|contains: 'x'\n    condition: selection")), "id: 00000000-0000-4000-8000-000000000001\n", "", 1))},
		"s/refused.yml":   {Data: sigmaRule("    keywords:\n        - 'a'\n    condition: keywords")},
		"s/nosuch/.empty": {Data: nil},
	}
}

func picks(p ...Pick) Picks {
	return Picks{Source: "src", Licence: "MIT", FallbackAuthor: "The Holder", Picks: p}
}

func TestIngestMakesRecords(t *testing.T) {
	got, err := Ingest(picks(
		Pick{Form: "sigma", Path: "s/rule.yml"},
		Pick{Form: "yara", Path: "y/all.yar", Rule: "First"},
		Pick{Form: "suricata", Path: "n/all.rules", SID: "100"},
	), upstream(), commit, "2026-12-02", fieldSet(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("%d rules, want 3", len(got))
	}
	s, y, n := got[0], got[1], got[2]
	if s.Rule.Key != MintKey("src", "00000000-0000-4000-8000-000000000001") || y.Rule.Key != MintKey("src", "First") || n.Rule.Key != MintKey("src", "100") {
		t.Errorf("keys are made from the source and the upstream id: %s %s %s", s.Rule.Key, y.Rule.Key, n.Rule.Key)
	}
	o := s.Rule.Origins[0]
	if o.Source != "src" || o.Path != "s/rule.yml" || o.Version != commit || o.Retrieved != "2026-12-02" || o.Licence != "MIT" || o.Author != "Someone" {
		t.Errorf("origin = %+v", o)
	}
	if n.Rule.Origins[0].Author != "The Holder" {
		t.Errorf("a rule that names no author gets the fallback: %q", n.Rule.Origins[0].Author)
	}
	sum := sha256.Sum256(s.SourceText)
	if s.Rule.Logic.Source.SHA256 != hex.EncodeToString(sum[:]) || s.SourceFile != "source/"+s.Rule.Key+".yml" || s.Rule.Logic.Source.File != s.SourceFile {
		t.Errorf("the source form is recorded by its hash and file: %+v / %s", s.Rule.Logic.Source, s.SourceFile)
	}
	if y.SourceFile != "source/"+y.Rule.Key+".yar" || n.SourceFile != "source/"+n.Rule.Key+".rules" {
		t.Errorf("extensions: %s %s", y.SourceFile, n.SourceFile)
	}
	if s.Rule.Method != "signature" || s.Rule.Changes == nil || s.Rule.Enrichment == nil || s.Rule.Status != "" {
		t.Errorf("method, empty (not null) lists, and no status: %+v", s.Rule)
	}
}

// Bringing the same rules in again writes the same records.
func TestIngestIsRepeatable(t *testing.T) {
	p := picks(Pick{Form: "sigma", Path: "s/rule.yml"}, Pick{Form: "yara", Path: "y/all.yar", Rule: "Second"})
	a, err := Ingest(p, upstream(), commit, "2026-12-02", fieldSet(t))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Ingest(p, upstream(), commit, "2026-12-02", fieldSet(t))
	if err != nil {
		t.Fatal(err)
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Errorf("two ingestions of the same picks differ")
	}
}

func TestMintKey(t *testing.T) {
	first, again := MintKey("a", "1"), MintKey("a", "1")
	if first != again {
		t.Error("the same source and id give the same key")
	}
	if MintKey("a", "1") == MintKey("b", "1") || MintKey("a", "1") == MintKey("a", "2") {
		t.Error("another source or another id gives another key")
	}
	if k := MintKey("a", "1"); len(k) != 18 || !strings.HasPrefix(k, "r-") {
		t.Errorf("key %q: want r- and 16 hex digits", k)
	}
}

func TestIngestRefuses(t *testing.T) {
	tests := []struct {
		name   string
		picks  Picks
		commit string
		want   string
	}{
		{"a commit that is not pinned", picks(Pick{Form: "sigma", Path: "s/rule.yml"}), "main", "not a full 40-digit hash"},
		{"a short commit", picks(Pick{Form: "sigma", Path: "s/rule.yml"}), "9c1e78f", "not a full 40-digit hash"},
		{"a path that escapes", picks(Pick{Form: "sigma", Path: "../outside.yml"}), commit, "not a relative path"},
		{"an absolute path", picks(Pick{Form: "sigma", Path: "/etc/passwd"}), commit, "not a relative path"},
		{"a form with no translator", picks(Pick{Form: "kusto", Path: "s/rule.yml"}), commit, `the form "kusto"`},
		{"a file that is not there", picks(Pick{Form: "sigma", Path: "s/gone.yml"}), commit, "gone.yml"},
		{"a rule the subset refuses", picks(Pick{Form: "sigma", Path: "s/refused.yml"}), commit, "a keyword selection"},
		{"a rule with no id", picks(Pick{Form: "sigma", Path: "s/no-id.yml"}), commit, "no id to key it by"},
		{"a yara rule that is not there", picks(Pick{Form: "yara", Path: "y/all.yar", Rule: "Absent"}), commit, "0 rules called Absent"},
		{"a later pick refused stops them all", picks(Pick{Form: "sigma", Path: "s/rule.yml"}, Pick{Form: "suricata", Path: "n/all.rules", SID: "103"}), commit, "threshold"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Ingest(tc.picks, upstream(), tc.commit, "2026-12-02", fieldSet(t))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want an error containing %q, got %v", tc.want, err)
			}
			if got != nil {
				t.Errorf("nothing comes in in part, but %d rules came back", len(got))
			}
		})
	}
}

// What is ingested is accepted by the catalogue's own checks, which is the
// last of the gates a rule has to pass.
func TestIngestedRulesPassTheCatalogueChecks(t *testing.T) {
	c, err := catalogue.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Ingest(picks(Pick{Form: "sigma", Path: "s/rule.yml"}), upstream(), commit, "2026-12-02", c.Fields)
	if err != nil {
		t.Fatal(err)
	}
	r := got[0].Rule
	r.Origins[0].Source = "agentic-attack-detections" // a source the register allows
	c.Rules = []catalogue.Rule{r}
	for _, p := range c.Problems() {
		if strings.Contains(p, "rule "+r.Key) && !strings.Contains(p, "source form") {
			t.Errorf("an ingested rule breaks a check: %s", p)
		}
	}
}
