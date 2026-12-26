package translate

import (
	"bytes"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Get-Sybers/DeezzDetections/catalogue"
)

// The files a translator reads are written by strangers. Each test here hands
// it any bytes at all, and holds it to what the package promises: a rule is
// translated whole or refused, and the translator's own check never fails.

// maxInput is the longest file worth a try: a longer one reaches nothing more,
// and Go takes up to a minute to cut one down that does.
const maxInput = 512

// addRule adds a seed, which must translate: from a refused one a fuzz test
// learns only the refusal.
func addRule(f *testing.F, src []byte, translate func([]byte) (Result, error)) {
	f.Helper()
	if _, err := translate(src); err != nil {
		f.Fatalf("a seed must translate: %v\n%s", err, src)
	}
	f.Add(src)
}

// checkAnswer holds one answer to the package's promise, and a second answer to
// the same file to the first.
func checkAnswer(t *testing.T, translate func() (Result, error)) (Result, bool) {
	t.Helper()
	res, err := translate()
	again, errAgain := translate()
	if !reflect.DeepEqual(res, again) || fmt.Sprint(err) != fmt.Sprint(errAgain) {
		t.Errorf("the same file gives %+v, %v and then %+v, %v", res, err, again, errAgain)
	}
	if err == nil {
		return res, true
	}
	if strings.Contains(err.Error(), "translator lost something") {
		t.Error(err)
	}
	if !reflect.DeepEqual(res, Result{}) {
		t.Errorf("a result beside the error %v: %+v", err, res)
	}
	return res, false
}

func FuzzSigma(f *testing.F) {
	fields := fieldSet(f)
	const head = "title: t\nlogsource: {category: process_creation, product: linux}\n"
	for _, rest := range []string{
		"detection:\n  s: {CommandLine|contains|all: [a, b]}\n  condition: s\n",
		"detection:\n  s: [{Image|endswith: a, ProcessId: 1}, {CommandLine|re: 'a\\s'}]\n  condition: s\n",
		"detection:\n  s: {PWD|startswith|cased: a}\n  t: {User: [a, b]}\n  condition: s and not t\n",
		"detection:\n  s_1: {TTY: a}\n  s_2: {USER: b}\n  t: {COMMAND: c}\n  condition: 1 of s_* or (t and all of them)\n",
		"id: 1\nauthor: a\ntags: [attack.t1003.001]\nlevel: high\ndescription: |\n  d\nreferences: [r]\nfalsepositives: [f]\n" +
			"detection:\n  s: {User: a}\n  condition: s\n",
	} {
		addRule(f, []byte(head+rest), func(src []byte) (Result, error) { return Sigma(src, fields) })
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		if len(src) > maxInput {
			return
		}
		res, ok := checkAnswer(t, func() (Result, error) { return Sigma(src, fields) })
		if !ok {
			return
		}
		if !bytes.Equal(res.Source, src) {
			t.Error("the source form is not the file as it was")
		}
		checkGroups(t, res.Normal.Match)
		if treeDepth(res.Normal.Match) > heldDepth {
			return
		}
		written := writeSigma(res.Normal, fields)
		back, err := Sigma(written, fields)
		if err != nil || !reflect.DeepEqual(back.Normal, res.Normal) {
			t.Errorf("written out and read again: %v\n got  %+v\n want %+v\n%s", err, back.Normal, res.Normal, written)
		}
	})
}

// heldDepth is the deepest match the catalogue holds.
const heldDepth = 16

func treeDepth(n *catalogue.Node) int {
	deepest := 0
	for _, group := range [][]catalogue.Node{n.All, n.Any} {
		for i := range group {
			deepest = max(deepest, 1+treeDepth(&group[i]))
		}
	}
	if n.Not != nil {
		deepest = 1 + treeDepth(n.Not)
	}
	return deepest
}

// checkGroups holds a match tree to its one shape: a group has two members or
// more, and none of its own kind.
func checkGroups(t *testing.T, n *catalogue.Node) {
	t.Helper()
	for kind, group := range map[string][]catalogue.Node{"all": n.All, "any": n.Any} {
		if len(group) == 1 {
			t.Errorf("an %s of one", kind)
		}
		for i := range group {
			if kind == "all" && len(group[i].All) > 0 || kind == "any" && len(group[i].Any) > 0 {
				t.Errorf("an %s inside an %s", kind, kind)
			}
			checkGroups(t, &group[i])
		}
	}
	if n.Not != nil {
		if n.Not.Not != nil {
			t.Error("a not of a not")
		}
		checkGroups(t, n.Not)
	}
}

// writeSigma writes a normal form over records as a Sigma rule: a selection for
// each test, and the tree over them as the condition.
func writeSigma(n catalogue.Normal, fields []catalogue.Field) []byte {
	var selections strings.Builder
	tests := 0
	var condition func(n *catalogue.Node, outer int) string
	join := func(nodes []catalogue.Node, word string, strength, outer int) string {
		parts := make([]string, len(nodes))
		for i := range nodes {
			parts[i] = condition(&nodes[i], strength)
		}
		s := strings.Join(parts, word)
		if strength < outer {
			s = "(" + s + ")"
		}
		return s
	}
	condition = func(n *catalogue.Node, outer int) string {
		switch {
		case len(n.Any) > 0:
			return join(n.Any, " or ", 1, outer)
		case len(n.All) > 0:
			return join(n.All, " and ", 2, outer)
		case n.Not != nil:
			return "not " + condition(n.Not, 3)
		}
		key := ""
		for _, f := range fields {
			if f.Name == n.Field {
				key = f.Sigma[0]
			}
		}
		if n.Op != "equals" {
			key += "|" + n.Op
		}
		if n.Cased {
			key += "|cased"
		}
		name := fmt.Sprintf("s%d", tests)
		tests++
		fmt.Fprintf(&selections, "  %s: {%s: %s}\n", name, quoteYAML(key), quoteYAML(n.Value))
		return name
	}
	cond := condition(n.Match, 0)
	return fmt.Appendf(nil, "title: t\nlogsource: {category: process_creation, product: %s}\ndetection:\n%s  condition: %s\n",
		n.Platform, selections.String(), quoteYAML(cond))
}

// quoteYAML spells any text as a YAML scalar, with every character escaped.
func quoteYAML(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		fmt.Fprintf(&b, `\U%08X`, r)
	}
	b.WriteByte('"')
	return b.String()
}

// FuzzSigmaCondition gives the condition its own test: in a whole rule nearly
// every change to it leaves a selection unused, which is refused.
func FuzzSigmaCondition(f *testing.F) {
	for _, seed := range []string{
		"a and b or not sel_1", "not (a or b) and sel_2", "1 of sel_* and not all of them", "a and (b or (sel_1 and not not sel_2))",
		"all of sel_*", "1 of them", "a or b and sel_1 or sel_2", "((a))", "not (not a)",
	} {
		f.Add(seed)
	}
	names := []string{"a", "b", "sel_1", "sel_2"}
	sels := map[string]selection{}
	for _, name := range names {
		sels[name] = selection{node: catalogue.Node{Field: name}}
	}
	f.Fuzz(func(t *testing.T, cond string) {
		toks := conditionTok.FindAllString(cond, -1)
		tree, err := (&condParser{toks: toks, names: names, sels: sels, used: map[string]bool{}}).parse()
		if err != nil {
			return
		}
		checkGroups(t, &tree)
		for state := range 1 << len(names) {
			on := func(name string) bool { return state>>slices.Index(names, name)&1 == 1 }
			want, err := workOut(sigmaTruths(toks, names, on))
			if got := matches(&tree, on); err != nil || got != want {
				t.Fatalf("%q with %04b: the match tree says %t, the condition %t (%v)", cond, state, got, want, err)
			}
		}
	})
}

// sigmaTruths replaces what a condition names by whether it holds.
func sigmaTruths(toks, names []string, on func(string) bool) []string {
	var out []string
	for i := 0; i < len(toks); i++ {
		switch {
		case i+2 < len(toks) && toks[i+1] == "of":
			held, all := 0, 0
			for _, name := range names {
				prefix, wild := strings.CutSuffix(toks[i+2], "*")
				if toks[i+2] == "them" || name == toks[i+2] || wild && strings.HasPrefix(name, prefix) {
					all++
					if on(name) {
						held++
					}
				}
			}
			out = append(out, fmt.Sprint(held == all || toks[i] == "1" && held > 0))
			i += 2
		case slices.Contains(names, toks[i]):
			out = append(out, fmt.Sprint(on(toks[i])))
		default:
			out = append(out, toks[i])
		}
	}
	return out
}

// matches reports whether a match tree holds, when each field is a selection.
func matches(n *catalogue.Node, on func(string) bool) bool {
	each := func(n catalogue.Node) bool { return matches(&n, on) }
	switch {
	case len(n.All) > 0:
		return !slices.ContainsFunc(n.All, func(n catalogue.Node) bool { return !each(n) })
	case len(n.Any) > 0:
		return slices.ContainsFunc(n.Any, each)
	case n.Not != nil:
		return !matches(n.Not, on)
	}
	return on(n.Field)
}

// workOut works out true, false, and, or, not and parentheses another way than
// the translators' parsers do: the innermost parentheses first, and in them not
// before and, and that before or.
func workOut(toks []string) (bool, error) {
	stack := [][]string{nil}
	for _, tok := range toks {
		top := len(stack) - 1
		switch tok {
		case "(":
			stack = append(stack, nil)
		case ")":
			if top == 0 {
				return false, fmt.Errorf("a parenthesis too many")
			}
			held, err := workOutFlat(stack[top])
			if err != nil {
				return false, err
			}
			stack = stack[:top]
			stack[top-1] = append(stack[top-1], fmt.Sprint(held))
		default:
			stack[top] = append(stack[top], tok)
		}
	}
	if len(stack) != 1 {
		return false, fmt.Errorf("an open parenthesis")
	}
	return workOutFlat(stack[0])
}

func workOutFlat(toks []string) (bool, error) {
	result, every, not, wantWord := false, true, false, false
	for _, tok := range append(slices.Clone(toks), "or") {
		switch {
		case !wantWord && tok == "not":
			not = !not
		case !wantWord && (tok == "true" || tok == "false"):
			every = every && (tok == "true") != not
			not, wantWord = false, true
		case wantWord && tok == "and":
			wantWord = false
		case wantWord && tok == "or":
			result = result || every
			every, wantWord = true, false
		default:
			return false, fmt.Errorf("%q where it cannot stand", tok)
		}
	}
	return result, nil
}

var yaraRuleName = regexp.MustCompile(`\brule[ \t]+(\w+)`)

func FuzzYARA(f *testing.F) {
	for _, seed := range []string{
		"rule R\n{\nstrings:\n$a = \"x\"\ncondition:\n$a\n}\n",
		"import \"pe\"\nrule R {\nmeta:\nmitre_att = \"T1003, T1003.001\"\nn = 1\nstrings:\n$a1 = \"\\\\ \\t\\r\\n\\\"\" wide fullword\ncondition:\n2 of ($a*)\n}\n",
		"rule R\n{\nstrings:\n$a = \"x\" ascii nocase\n$b = \"y\"\ncondition:\nfilesize < 1MB and not ($a or $b) or any of them\n}\nrule S\n{\n}\n",
	} {
		addRule(f, []byte(seed), func(file []byte) (Result, error) { return YARA(file, "R") })
	}
	f.Fuzz(func(t *testing.T, file []byte) {
		if len(file) > maxInput {
			return
		}
		name := yaraRuleName.FindSubmatch(file)
		if name == nil {
			return
		}
		res, ok := checkAnswer(t, func() (Result, error) { return YARA(file, string(name[1])) })
		if !ok {
			return
		}
		if !bytes.Contains(file, bytes.TrimSuffix(res.Source, []byte("\n"))) {
			t.Errorf("the source form is not the file's own text: %q", res.Source)
		}
		written := RenderYARA(res.Normal, "Back")
		back, err := YARA([]byte(written), "Back")
		if err != nil || !reflect.DeepEqual(back.Normal, res.Normal) {
			t.Errorf("written out and read again: %v\n got  %+v\n want %+v\n%s", err, back.Normal, res.Normal, written)
		}
	})
}

// FuzzYARACondition gives the condition its own test, over strings that are
// always there.
func FuzzYARACondition(f *testing.F) {
	for _, seed := range []string{
		"$a and $b or not $c1", "not ($a or $b) and $c2", "1 of ($c*) and not all of them", "filesize < 150MB and (2 of ($a, $c*) or not not $b)",
		"any of them", "$a or $b and filesize >= 1KB or $c1", "(($a))", "not (not $a)",
	} {
		f.Add(seed)
	}
	names := []string{"$a", "$b", "$c1", "$c2", "filesize"}
	f.Fuzz(func(t *testing.T, cond string) {
		toks, err := lexYARA(cond)
		if err != nil {
			return
		}
		p := &yparser{t: toks}
		tree, err := p.or()
		if err != nil || p.pos != len(toks) {
			return
		}
		for state := range 1 << len(names) {
			on := func(name string) bool { i := slices.Index(names, name); return i >= 0 && state>>i&1 == 1 }
			want, err := workOut(yaraTruths(toks, names[:4], on))
			if got := fires(&tree, names[:4], on); err != nil || got != want {
				t.Fatalf("%q with %05b: the condition tree says %t, the condition %t (%v)", cond, state, got, want, err)
			}
		}
	})
}

// yaraTruths replaces what a condition names by whether it holds. Whatever a
// size is compared with, the comparison holds when filesize is on.
func yaraTruths(toks []ytok, names []string, on func(string) bool) []string {
	var out []string
	for i := 0; i < len(toks); i++ {
		switch {
		case toks[i].text == "filesize":
			out = append(out, fmt.Sprint(on("filesize")))
			i += 2
		case toks[i].kind == "strid":
			out = append(out, fmt.Sprint(on(toks[i].text)))
		case i+2 < len(toks) && toks[i+1].text == "of":
			quantifier := toks[i].text
			set := []string{toks[i+2].text}
			if i += 2; toks[i].text == "(" {
				set = nil
				for ; toks[i].text != ")"; i++ {
					if toks[i].kind == "strid" {
						set = append(set, toks[i].text)
					}
				}
			}
			held, all := count(set, names, on)
			least := all
			switch quantifier {
			case "all":
			case "any":
				least = 1
			default:
				least = 0
				for _, digit := range quantifier {
					least = min(10*least+int(digit-'0'), 1000)
				}
			}
			out = append(out, fmt.Sprint(held >= least))
		default:
			out = append(out, toks[i].text)
		}
	}
	return out
}

// count says how many strings a set names, and how many of them are found.
func count(set, names []string, on func(string) bool) (held, all int) {
	for _, item := range set {
		prefix, wild := strings.CutSuffix(item, "*")
		for _, name := range names {
			if item == "them" || name == item || wild && strings.HasPrefix(name, prefix) {
				all++
				if on(name) {
					held++
				}
			}
		}
	}
	return held, all
}

// fires reports whether a condition holds, given what is found.
func fires(c *catalogue.Cond, names []string, on func(string) bool) bool {
	each := func(c catalogue.Cond) bool { return fires(&c, names, on) }
	switch {
	case len(c.And) > 0:
		return !slices.ContainsFunc(c.And, func(c catalogue.Cond) bool { return !each(c) })
	case len(c.Or) > 0:
		return slices.ContainsFunc(c.Or, each)
	case c.Not != nil:
		return !fires(c.Not, names, on)
	case c.Of != nil:
		held, all := count(c.Of.Set, names, on)
		if c.Of.All {
			return held == all
		}
		return held >= c.Of.Min
	case c.Size != nil:
		return on("filesize")
	}
	return on(c.Str)
}

func FuzzSuricata(f *testing.F) {
	for _, seed := range []string{
		"alert ip any any -> any any (msg:\"m\"; content:\"a\"; sid:1;)\n",
		"# off\nalert tcp $A any <> any 80 (msg:\"m\"; content:\"a\\\";b\"; nocase; sid:1;)\r\nalert ip any any -> any any (msg:\"n\"; sid:2;)\n",
		"alert ip any any -> any any (msg:\"m\"; http.uri; pcre:\"/a/\"; reference:url,a.b; classtype:c; sid:1; rev:2; metadata:confidence High, mitre_technique_id T1003;)\n",
	} {
		addRule(f, []byte(seed), func(file []byte) (Result, error) { return Suricata(file, "1") })
	}
	f.Fuzz(func(t *testing.T, file []byte) {
		if len(file) > maxInput {
			return
		}
		sid := sidInRule.FindSubmatch(file)
		if sid == nil {
			return
		}
		res, ok := checkAnswer(t, func() (Result, error) { return Suricata(file, string(sid[1])) })
		if !ok {
			return
		}
		if !bytes.Contains(file, bytes.TrimSuffix(res.Source, []byte("\n"))) {
			t.Errorf("the source form is not the file's own text: %q", res.Source)
		}
		written := RenderSuricata(res.Normal, "back", 1, 1)
		back, err := Suricata([]byte(written), "1")
		if err != nil || !reflect.DeepEqual(back.Normal, res.Normal) {
			t.Errorf("written out and read again: %v\n got  %+v\n want %+v\n%s", err, back.Normal, res.Normal, written)
		}
	})
}
