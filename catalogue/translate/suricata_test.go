package translate

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const suricataFile = `# a comment

alert http any any -> any any (msg:"One"; flow:established,to_server; http.user_agent; content:"artex-"; nocase; fast_pattern; pcre:"/artex-(readonly|pentest)\//i"; reference:url,example.com/a; reference:url,example.com/b; classtype:web-application-attack; sid:100; rev:2; metadata:created_at 2026_11_20, confidence High, mitre_technique_id T1595.002, mitre_technique_name Vulnerability_Scanning;)
alert tcp $HOME_NET any -> $EXTERNAL_NET 443 (msg:"Two with a ; inside"; content:"a;b"; depth:4; sid:101; rev:1;)
# alert tcp any any -> any any (msg:"Off"; content:"x"; sid:102; rev:1;)
alert tcp any any -> any any (msg:"Three"; threshold:type limit, track by_src, count 1, seconds 60; content:"x"; sid:103; rev:1;)
`

func TestSuricataNormalForm(t *testing.T) {
	res, err := Suricata([]byte(suricataFile), "100")
	if err != nil {
		t.Fatal(err)
	}
	n := res.Normal
	if n.Over != "packets" || n.Action != "alert" || n.Proto != "http" || n.Dir != "->" ||
		strings.Join(n.Src, " ") != "any any" || strings.Join(n.Dst, " ") != "any any" {
		t.Errorf("header of the normal form: %+v", n)
	}
	var got []string
	for _, o := range n.Options {
		got = append(got, o.String())
	}
	want := `flow:established,to_server|http.user_agent|content:"artex-"|nocase|fast_pattern|pcre:"/artex-(readonly|pentest)\//i"`
	if strings.Join(got, "|") != want {
		t.Errorf("options, in the source's order and as it wrote them:\n got  %s\n want %s", strings.Join(got, "|"), want)
	}
	h := res.Header
	if h.Title != "One" || h.ID != "100" || h.Author != "" || strings.Join(h.Techniques, ",") != "T1595.002" {
		t.Errorf("header = %+v", h)
	}
	var enr []string
	for _, e := range h.Enrichment {
		enr = append(enr, e.Field+"="+e.Value)
	}
	if strings.Join(enr, " ") != "reference=url,example.com/a reference=url,example.com/b classification=web-application-attack confidence=High" {
		t.Errorf("enrichment = %v", enr)
	}
	if !strings.HasPrefix(string(res.Source), "alert http any any") || strings.Count(string(res.Source), "\n") != 1 {
		t.Errorf("the source form is that one line, unchanged: %q", res.Source)
	}
}

func TestSuricataKeepsASemicolonInsideAQuote(t *testing.T) {
	res, err := Suricata([]byte(suricataFile), "101")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Normal.Options) != 2 || res.Normal.Options[0].V != `"a;b"` || res.Normal.Dst[1] != "443" || res.Normal.Src[0] != "$HOME_NET" {
		t.Errorf("normal = %+v", res.Normal)
	}
}

func TestSuricataRefusals(t *testing.T) {
	tests := []struct{ name, file, sid, want string }{
		{"an option outside the subset", suricataFile, "103", `the option "threshold" is not in the subset`},
		{"an action that is not alert", "drop tcp any any -> any any (msg:\"x\"; content:\"x\"; sid:5; rev:1;)\n", "5", "only alert is a detection"},
		{"a header with spaces in a list", "alert tcp [1.1.1.1, 2.2.2.2] any -> any any (msg:\"x\"; content:\"x\"; sid:5; rev:1;)\n", "5", "a header of 8 words"},
		{"a rule on two lines", "alert tcp any any -> any any (msg:\"x\"; content:\"x\"; sid:5; rev:1;) \\\n", "5", "a rule continued over more than one line"},
		{"an unclosed quote", "alert tcp any any -> any any (msg:\"x\"; content:\"x; sid:5; rev:1;)\n", "5", "a quoted value that is never closed"},
		{"msg with an escape", "alert tcp any any -> any any (msg:\"a\\\"b\"; content:\"x\"; sid:5; rev:1;)\n", "5", "a msg that is not a plain quoted string"},
		{"two msgs", "alert tcp any any -> any any (msg:\"a\"; msg:\"b\"; content:\"x\"; sid:5; rev:1;)\n", "5", "the option msg twice"},
		{"no msg", "alert tcp any any -> any any (content:\"x\"; sid:5; rev:1;)\n", "5", "a rule with no msg"},
		{"a sid that is not there", suricataFile, "999", "0 rules with sid 999"},
		{"a sid held twice", suricataFile + suricataFile, "100", "2 rules with sid 100"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Suricata([]byte(tc.file), tc.sid)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want an error containing %q, got %v", tc.want, err)
			}
			var r *Refusal
			if strings.Contains(tc.want, "rules with sid") && errors.As(err, &r) {
				t.Errorf("a missing or duplicated rule is not a refusal of a construct: %v", err)
			}
		})
	}
}

func TestSuricataIsNotConfusedByADisabledRule(t *testing.T) {
	if _, err := Suricata([]byte(suricataFile), "102"); err == nil || !strings.Contains(err.Error(), "0 rules with sid 102") {
		t.Errorf("a commented-out rule is not a rule: %v", err)
	}
}

// The engine is the judge of whether a written-out rule is a rule. Where
// suricata is installed it is asked; where it is not, the test says so and is
// skipped, which is the not-run reason engine-missing.
func TestSuricataRendersARuleTheEngineAccepts(t *testing.T) {
	bin, err := exec.LookPath("suricata")
	if err != nil {
		t.Skip("suricata is not installed: engine-missing")
	}
	res, err := Suricata([]byte(suricataFile), "100")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	rules := filepath.Join(dir, "r.rules")
	if err := os.WriteFile(rules, []byte(RenderSuricata(res.Normal, "x", 1, 1)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "-T", "-S", rules, "-l", dir).CombinedOutput()
	if err != nil || strings.Contains(string(out), "<Error>") {
		t.Errorf("suricata -T refused the written rule: %v\n%s", err, out)
	}
}
