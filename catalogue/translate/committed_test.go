package translate

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Get-Sybers/DeezzDetections/catalogue"
)

const rulesDir = "../rules"

// committed loads every rule record in the catalogue, strictly, with the
// source form kept beside it.
func committed(t *testing.T) (map[string]catalogue.Rule, catalogue.Catalogue) {
	t.Helper()
	c, err := catalogue.Load(os.DirFS(".."))
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]catalogue.Rule{}
	for _, r := range c.Rules {
		rules[r.Key] = r
	}
	return rules, c
}

func translateRecorded(t *testing.T, r catalogue.Rule, c catalogue.Catalogue) Result {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(rulesDir, filepath.FromSlash(r.Logic.Source.File)))
	if err != nil {
		t.Fatal(err)
	}
	id := r.Origins[0].ID
	var res Result
	switch r.Form {
	case "sigma":
		res, err = Sigma(src, c.Fields)
	case "yara":
		res, err = YARA(src, id)
	case "suricata":
		res, err = Suricata(src, id)
	default:
		t.Fatalf("%s: form %s has no translator", r.Key, r.Form)
	}
	if err != nil {
		t.Fatalf("%s (%s): the source form no longer translates: %v", r.Key, r.Title, err)
	}
	return res
}

// P5, held by this test on every gate run: the normal form the catalogue
// holds is exactly what the source form beside it translates to. A rule whose
// normal form was edited by hand, or whose source form was changed, or that a
// translator now reads differently, fails here.
func TestCommittedRulesAreWhatTheirSourceFormsTranslateTo(t *testing.T) {
	rules, c := committed(t)
	if len(rules) == 0 {
		t.Skip("no rule is held")
	}
	for key, r := range rules {
		t.Run(key, func(t *testing.T) {
			res := translateRecorded(t, r, c)
			want, _ := json.Marshal(res.Normal)
			got, _ := json.Marshal(r.Logic.Normal)
			if !bytes.Equal(want, got) {
				t.Errorf("the recorded normal form is not what its source form translates to:\n recorded   %s\n translated %s", got, want)
			}
			if r.Title != res.Header.Title {
				t.Errorf("title %q, source says %q", r.Title, res.Header.Title)
			}
			if strings.Join(r.Detects.Techniques, ",") != strings.Join(res.Header.Techniques, ",") {
				t.Errorf("techniques %v, source says %v", r.Detects.Techniques, res.Header.Techniques)
			}
			wantE, _ := json.Marshal(nonNil(res.Header.Enrichment))
			gotE, _ := json.Marshal(r.Enrichment)
			if !bytes.Equal(wantE, gotE) {
				t.Errorf("enrichment differs from what the source says:\n recorded %s\n source   %s", gotE, wantE)
			}
			if r.Origins[0].ID != res.Header.ID {
				t.Errorf("origin id %q, source says %q", r.Origins[0].ID, res.Header.ID)
			}
		})
	}
}

// Every rule is also tried by the engine that will run it, where that engine
// is installed. Where it is not, the test says so and is skipped: the
// not-run reason engine-missing, never a pass.
func TestCommittedRulesAreAcceptedByTheirEngines(t *testing.T) {
	rules, _ := committed(t)
	yara, yErr := exec.LookPath("yara")
	suricata, sErr := exec.LookPath("suricata")
	ran := 0
	for key, r := range rules {
		src := filepath.Join(rulesDir, filepath.FromSlash(r.Logic.Source.File))
		switch r.Form {
		case "yara":
			if yErr != nil {
				continue
			}
			ran++
			t.Run(key, func(t *testing.T) {
				// the rule as its source wrote it, and as the normal form writes it back
				written := filepath.Join(t.TempDir(), "written.yar")
				if err := os.WriteFile(written, []byte(RenderYARA(*r.Logic.Normal, "Written")), 0o600); err != nil {
					t.Fatal(err)
				}
				for _, file := range []string{src, written} {
					if out, err := exec.Command(yara, file, os.DevNull).CombinedOutput(); err != nil {
						t.Errorf("yara refused %s: %v\n%s", filepath.Base(file), err, out)
					}
				}
			})
		case "suricata":
			if sErr != nil {
				continue
			}
			ran++
			t.Run(key, func(t *testing.T) {
				dir := t.TempDir()
				written := filepath.Join(dir, "written.rules")
				sid := 1
				if err := os.WriteFile(written, []byte(RenderSuricata(*r.Logic.Normal, r.Title, sid, 1)+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				for _, file := range []string{src, written} {
					out, err := exec.Command(suricata, "-T", "-S", file, "-l", dir).CombinedOutput()
					if err != nil || strings.Contains(string(out), "<Error>") {
						t.Errorf("suricata -T refused %s: %v\n%s", filepath.Base(file), err, out)
					}
				}
			})
		}
	}
	if ran == 0 {
		t.Skip("neither yara nor suricata is installed, or no such rule is held: engine-missing")
	}
}
