package translate

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Get-Sybers/DeezzDetections/catalogue"
)

var (
	yaraTechnique = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	yaraSection   = map[string]bool{"meta": true, "strings": true, "condition": true}
	yaraMods      = []string{"ascii", "wide", "nocase", "fullword"}
)

// ytok is one token of a YARA rule. The kinds are ident, strid ($name, or a
// wildcard such as $ua*), num (digits, then KB or MB if any), str (a quoted
// literal, quotes and escapes as written) and punct.
type ytok struct{ kind, text string }

// lexYARA splits the text of one rule into tokens. Comments, regular
// expressions, hex strings and dotted names (modules) are refused.
func lexYARA(s string) ([]ytok, error) {
	var out []ytok
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case c == '/' && i+1 < len(s) && (s[i+1] == '/' || s[i+1] == '*'):
			return nil, refuse("a comment inside the rule")
		case c == '/':
			return nil, refuse("a regular expression")
		case c == '"':
			j := i + 1
			for j < len(s) && s[j] != '"' {
				if s[j] == '\\' {
					j++
				}
				if j < len(s) && s[j] == '\n' {
					return nil, refuse("a string literal that runs over a line")
				}
				j++
			}
			if j >= len(s) {
				return nil, refuse("a string literal that is never closed")
			}
			out = append(out, ytok{"str", s[i : j+1]})
			i = j + 1
		case c == '$':
			j := i + 1
			for j < len(s) && (isWord(s[j])) {
				j++
			}
			if j < len(s) && s[j] == '*' {
				j++
			}
			out = append(out, ytok{"strid", s[i:j]})
			i = j
		case c >= '0' && c <= '9':
			j := i
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			if strings.HasPrefix(s[j:], "KB") || strings.HasPrefix(s[j:], "MB") {
				j += 2
			}
			out = append(out, ytok{"num", s[i:j]})
			i = j
		case isWord(c):
			j := i
			for j < len(s) && isWord(s[j]) {
				j++
			}
			if j < len(s) && s[j] == '.' {
				return nil, refuse("a dotted name, such as a module's: %s.", s[i:j])
			}
			out = append(out, ytok{"ident", s[i:j]})
			i = j
		case strings.ContainsRune("{}(),=:", rune(c)):
			out = append(out, ytok{"punct", string(c)})
			i++
		case c == '<' || c == '>' || c == '!':
			if i+1 < len(s) && s[i+1] == '=' {
				out = append(out, ytok{"punct", s[i : i+2]})
				i += 2
			} else {
				out = append(out, ytok{"punct", string(c)})
				i++
			}
		default:
			return nil, refuse("the character %q", string(c))
		}
	}
	return out, nil
}

func isWord(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// decodeLiteral reads a YARA string literal: the escapes \" \\ \n \t \r.
func decodeLiteral(raw string) (string, error) {
	inner := raw[1 : len(raw)-1]
	var b strings.Builder
	for i := 0; i < len(inner); i++ {
		if inner[i] != '\\' {
			b.WriteByte(inner[i])
			continue
		}
		i++
		switch inner[i] {
		case '"', '\\':
			b.WriteByte(inner[i])
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		default:
			return "", refuse("the escape \\%c in a string literal", inner[i])
		}
	}
	return b.String(), nil
}

// encodeLiteral is decodeLiteral's inverse, in the one canonical spelling.
func encodeLiteral(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		case '\r':
			b.WriteString(`\r`)
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}

// YARA translates the rule called name out of a YARA file, and keeps the text
// of that one rule as its source form. The subset: a plain rule (not private,
// not global, with no tags); text strings with the modifiers ascii, wide,
// nocase and fullword; a condition of and, or, not, parentheses, string ids,
// "n of" / "any of" / "all of" over ids, wildcards or them, and filesize
// compared with a number. Hex strings, regular expressions, modules,
// external variables, comments and string counts are refused.
func YARA(file []byte, name string) (Result, error) {
	block, err := extractYARA(file, name)
	if err != nil {
		return Result{}, err
	}
	toks, err := lexYARA(string(block))
	if err != nil {
		return Result{}, err
	}
	rule, err := parseYARA(toks)
	if err != nil {
		return Result{}, err
	}
	if rule.name != name {
		return Result{}, lossError("extracted the rule %s when asked for %s", rule.name, name)
	}
	if err := checkYARARoundTrip(rule); err != nil {
		return Result{}, err
	}
	h := Header{Title: name, ID: name, Author: rule.meta["author"], Platforms: []string{"any"}, Artefacts: []string{"file-content"}}
	for _, t := range strings.Split(rule.meta["mitre_att"], ",") {
		if t = strings.TrimSpace(t); t == "" {
			continue
		}
		if !yaraTechnique.MatchString(t) {
			return Result{}, refuse("mitre_att %q: not an ATT&CK technique id", t)
		}
		h.Techniques = addTechnique(h.Techniques, t)
	}
	h.Enrichment = enrich(h.Enrichment, "description", rule.meta["description"])
	h.Enrichment = enrich(h.Enrichment, "reference", rule.meta["reference"])
	h.Enrichment = enrich(h.Enrichment, "confidence", rule.meta["confidence"])
	return Result{
		Normal: catalogue.Normal{Over: "bytes", Strings: rule.strs, Condition: &rule.cond},
		Header: h,
		Source: block,
	}, nil
}

// extractYARA cuts the text of one rule out of a file: from its "rule" line to
// the first line that is a lone closing brace.
func extractYARA(file []byte, name string) ([]byte, error) {
	decl := regexp.MustCompile(`(?m)^((?:private|global)[ \t]+)*rule[ \t]+` + regexp.QuoteMeta(name) + `\b`)
	locs := decl.FindAllSubmatchIndex(file, -1)
	if len(locs) != 1 {
		return nil, fmt.Errorf("yara: %d rules called %s in the file, want exactly 1", len(locs), name)
	}
	if locs[0][2] != -1 {
		return nil, refuse("a private or global rule")
	}
	start := locs[0][0]
	end := regexp.MustCompile(`(?m)^\}[ \t]*$`).FindIndex(file[start:])
	if end == nil {
		return nil, fmt.Errorf("yara: the rule %s has no closing brace on a line of its own", name)
	}
	block := string(file[start : start+end[1]])
	return []byte(block + "\n"), nil
}

type yaraRule struct {
	name     string
	meta     map[string]string
	strs     []catalogue.Str
	cond     catalogue.Cond
	strToks  []ytok // the tokens of the strings section
	condToks []ytok // the tokens of the condition
}

type yparser struct {
	t     []ytok
	pos   int
	depth int // of the parentheses open
}

func (p *yparser) peek() ytok {
	if p.pos < len(p.t) {
		return p.t[p.pos]
	}
	return ytok{}
}

func (p *yparser) peekAt(n int) ytok {
	if p.pos+n < len(p.t) {
		return p.t[p.pos+n]
	}
	return ytok{}
}

func (p *yparser) next() ytok { t := p.peek(); p.pos++; return t }

func (p *yparser) expect(kind, text string) error {
	if t := p.next(); t.kind != kind || (text != "" && t.text != text) {
		return refuse("%s where %s was expected", orEnd(t), expected(kind, text))
	}
	return nil
}

func orEnd(t ytok) string {
	if t.kind == "" {
		return "the end of the rule"
	}
	return fmt.Sprintf("%q", t.text)
}

func expected(kind, text string) string {
	if text != "" {
		return fmt.Sprintf("%q", text)
	}
	return "a " + kind
}

func (p *yparser) atSection() bool {
	t := p.peek()
	return t.kind == "ident" && yaraSection[t.text] && p.peekAt(1).text == ":"
}

func parseYARA(toks []ytok) (*yaraRule, error) {
	p := &yparser{t: toks}
	if err := p.expect("ident", "rule"); err != nil {
		return nil, err
	}
	nameTok := p.next()
	if nameTok.kind != "ident" {
		return nil, refuse("a rule name that is not a plain name")
	}
	if p.peek().text == ":" {
		return nil, refuse("rule tags")
	}
	if err := p.expect("punct", "{"); err != nil {
		return nil, err
	}
	r := &yaraRule{name: nameTok.text, meta: map[string]string{}}
	seen := map[string]bool{}
	for p.atSection() {
		sec := p.next().text
		p.next() // the colon
		if seen[sec] {
			return nil, refuse("the section %s twice", sec)
		}
		seen[sec] = true
		var err error
		switch sec {
		case "meta":
			err = p.meta(r)
		case "strings":
			start := p.pos
			err = p.strings(r)
			r.strToks = p.t[start:p.pos]
		case "condition":
			start := p.pos
			err = p.condition(r)
			r.condToks = p.t[start:p.pos]
		}
		if err != nil {
			return nil, err
		}
	}
	if err := p.expect("punct", "}"); err != nil {
		return nil, err
	}
	if p.pos != len(p.t) {
		return nil, refuse("text after the rule's closing brace")
	}
	if !seen["strings"] || !seen["condition"] {
		return nil, refuse("a rule without strings or without a condition")
	}
	return r, nil
}

func (p *yparser) meta(r *yaraRule) error {
	for p.peek().kind == "ident" && !p.atSection() {
		key := p.next().text
		if err := p.expect("punct", "="); err != nil {
			return err
		}
		v := p.next()
		switch v.kind {
		case "str":
			s, err := decodeLiteral(v.text)
			if err != nil {
				return err
			}
			r.meta[key] = s
		case "num", "ident":
			r.meta[key] = v.text
		default:
			return refuse("the meta value %s", orEnd(v))
		}
	}
	return nil
}

func (p *yparser) strings(r *yaraRule) error {
	for p.peek().kind == "strid" {
		id := p.next().text
		if strings.HasSuffix(id, "*") {
			return refuse("a wildcard %s where a string is defined", id)
		}
		if err := p.expect("punct", "="); err != nil {
			return err
		}
		v := p.next()
		if v.kind != "str" {
			if v.text == "{" {
				return refuse("a hex string (%s)", id)
			}
			return refuse("the string %s defined as %s: only text strings are in the subset", id, orEnd(v))
		}
		val, err := decodeLiteral(v.text)
		if err != nil {
			return err
		}
		s := catalogue.Str{ID: id, Kind: "text", Value: val}
		for p.peek().kind == "ident" && !p.atSection() {
			m := p.next().text
			if !slices.Contains(yaraMods, m) {
				return refuse("the string modifier %q on %s", m, id)
			}
			s.Mods = append(s.Mods, m)
		}
		r.strs = append(r.strs, s)
	}
	return nil
}

func (p *yparser) condition(r *yaraRule) error {
	c, err := p.or()
	if err != nil {
		return err
	}
	r.cond = c
	return nil
}

// cgroup makes an and or an or, flattened: a group of one is the one, and a
// group inside one of its own kind is spread.
func cgroup(kind string, nodes []catalogue.Cond) catalogue.Cond {
	var flat []catalogue.Cond
	for _, n := range nodes {
		switch {
		case kind == "and" && len(n.And) > 0:
			flat = append(flat, n.And...)
		case kind == "or" && len(n.Or) > 0:
			flat = append(flat, n.Or...)
		default:
			flat = append(flat, n)
		}
	}
	if len(flat) == 1 {
		return flat[0]
	}
	if kind == "and" {
		return catalogue.Cond{And: flat}
	}
	return catalogue.Cond{Or: flat}
}

func (p *yparser) or() (catalogue.Cond, error) {
	parts, err := p.list("or", p.and)
	if err != nil {
		return catalogue.Cond{}, err
	}
	return cgroup("or", parts), nil
}

func (p *yparser) and() (catalogue.Cond, error) {
	parts, err := p.list("and", p.not)
	if err != nil {
		return catalogue.Cond{}, err
	}
	return cgroup("and", parts), nil
}

func (p *yparser) list(sep string, item func() (catalogue.Cond, error)) ([]catalogue.Cond, error) {
	first, err := item()
	if err != nil {
		return nil, err
	}
	out := []catalogue.Cond{first}
	for p.peek().kind == "ident" && p.peek().text == sep {
		p.next()
		n, err := item()
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func (p *yparser) not() (catalogue.Cond, error) {
	negated := false
	for ; p.peek() == (ytok{"ident", "not"}); p.next() { // not not x is x
		negated = !negated
	}
	inner, err := p.primary()
	if err != nil || !negated {
		return inner, err
	}
	if inner.Not != nil {
		return *inner.Not, nil
	}
	return catalogue.Cond{Not: &inner}, nil
}

func (p *yparser) primary() (catalogue.Cond, error) {
	t := p.peek()
	switch {
	case t.text == "(":
		p.next()
		if p.depth++; p.depth > maxNesting {
			return catalogue.Cond{}, refuse("a condition with parentheses more than %d deep", maxNesting)
		}
		c, err := p.or()
		if err != nil {
			return c, err
		}
		p.depth--
		return c, p.expect("punct", ")")
	case t.kind == "ident" && t.text == "filesize":
		p.next()
		op := p.next()
		if !slices.Contains([]string{"<", "<=", ">", ">=", "=="}, op.text) {
			return catalogue.Cond{}, refuse("filesize compared with %s", orEnd(op))
		}
		n := p.next()
		if n.kind != "num" {
			return catalogue.Cond{}, refuse("filesize compared with %s: a number is expected", orEnd(n))
		}
		return catalogue.Cond{Size: &catalogue.Size{Op: op.text, Value: n.text}}, nil
	case t.kind == "strid":
		p.next()
		if strings.HasSuffix(t.text, "*") {
			return catalogue.Cond{}, refuse("the wildcard %s outside an of", t.text)
		}
		return catalogue.Cond{Str: t.text}, nil
	case (t.kind == "num" || t.kind == "ident") && p.peekAt(1).text == "of":
		return p.of()
	}
	return catalogue.Cond{}, refuse("%s in a condition", orEnd(t))
}

func (p *yparser) of() (catalogue.Cond, error) {
	q := p.next()
	p.next() // of
	o := catalogue.Of{}
	switch {
	case q.kind == "ident" && q.text == "all":
		o.All = true
	case q.kind == "ident" && q.text == "any":
		o.Min = 1
	default:
		n, err := strconv.Atoi(q.text)
		if q.kind != "num" || err != nil || n < 1 {
			return catalogue.Cond{}, refuse("the quantifier %s of", orEnd(q))
		}
		o.Min = n
	}
	switch t := p.next(); {
	case t.kind == "ident" && t.text == "them":
		o.Set = []string{"them"}
	case t.text == "(":
		for {
			item := p.next()
			if item.kind != "strid" {
				return catalogue.Cond{}, refuse("%s in a set of strings", orEnd(item))
			}
			o.Set = append(o.Set, item.text)
			if p.peek().text == "," {
				p.next()
				continue
			}
			break
		}
		if err := p.expect("punct", ")"); err != nil {
			return catalogue.Cond{}, err
		}
	default:
		return catalogue.Cond{}, refuse("%s after of", orEnd(t))
	}
	return catalogue.Cond{Of: &o}, nil
}

// RenderYARA writes a normal form over bytes back out as a YARA rule with the
// given name, in the one canonical spelling.
func RenderYARA(n catalogue.Normal, name string) string {
	var b strings.Builder
	b.WriteString("rule " + name + "\n{\n    strings:\n")
	b.WriteString(renderStrings(n.Strings))
	b.WriteString("    condition:\n        " + renderCond(*n.Condition, 0) + "\n}\n")
	return b.String()
}

func renderStrings(strs []catalogue.Str) string {
	var b strings.Builder
	for _, s := range strs {
		b.WriteString("        " + s.ID + " = " + encodeLiteral(s.Value))
		for _, m := range s.Mods {
			b.WriteString(" " + m)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// renderCond spells a condition with the fewest parentheses that keep its
// meaning; outer is the binding strength of the place it stands in.
func renderCond(c catalogue.Cond, outer int) string {
	var s string
	prec := 4
	switch {
	case len(c.Or) > 0:
		prec = 1
		parts := make([]string, len(c.Or))
		for i := range c.Or {
			parts[i] = renderCond(c.Or[i], 1)
		}
		s = strings.Join(parts, " or ")
	case len(c.And) > 0:
		prec = 2
		parts := make([]string, len(c.And))
		for i := range c.And {
			parts[i] = renderCond(c.And[i], 2)
		}
		s = strings.Join(parts, " and ")
	case c.Not != nil:
		prec = 3
		s = "not " + renderCond(*c.Not, 3)
	case c.Str != "":
		s = c.Str
	case c.Size != nil:
		s = "filesize " + c.Size.Op + " " + c.Size.Value
	case c.Of != nil:
		q := fmt.Sprint(c.Of.Min)
		if c.Of.All {
			q = "all"
		}
		set := "(" + strings.Join(c.Of.Set, ", ") + ")"
		if len(c.Of.Set) == 1 && c.Of.Set[0] == "them" {
			set = "them"
		}
		s = q + " of " + set
	}
	if prec < outer {
		return "(" + s + ")"
	}
	return s
}

// canon drops what carries no meaning for the comparison of two spellings of
// the same strings or condition: parentheses (grouping is checked by the round
// trip), "any of", which YARA defines as "1 of", a not of a not, the zeros a
// number starts with, and whether a tab or a carriage return is escaped.
func canon(toks []ytok) []ytok {
	var out []ytok
	for i, t := range toks {
		switch {
		case t.text == "(" || t.text == ")":
		case t.kind == "ident" && t.text == "any" && i+1 < len(toks) && toks[i+1].text == "of":
			out = append(out, ytok{"num", "1"})
		case t.kind == "ident" && t.text == "not" && len(out) > 0 && out[len(out)-1] == t:
			out = out[:len(out)-1]
		case t.kind == "num":
			out = append(out, ytok{"num", strings.TrimLeft(t.text, "0")})
		case t.kind == "str":
			out = append(out, ytok{"str", strings.NewReplacer("\t", `\t`, "\r", `\r`).Replace(t.text)})
		default:
			out = append(out, t)
		}
	}
	return out
}

// checkYARARoundTrip is the translator's check that it lost nothing. The
// strings and the condition are written back out and read again: the tokens of
// what was written must be the tokens of what was read (but for the spellings
// canon levels), and the condition read from the writing must be the condition
// that was read from the source.
func checkYARARoundTrip(r *yaraRule) error {
	strToks, err := lexYARA(renderStrings(r.strs))
	if err != nil {
		return lossError("the strings it wrote do not read back: %v", err)
	}
	if !slices.Equal(canon(strToks), canon(r.strToks)) {
		return lossError("the strings it wrote differ from the source's in their tokens (an escape or a modifier lost)")
	}
	text := renderCond(r.cond, 0)
	condToks, err := lexYARA(text)
	if err != nil {
		return lossError("the condition it wrote does not read back: %v", err)
	}
	if !slices.Equal(canon(condToks), canon(r.condToks)) {
		return lossError("the condition it wrote, %q, differs from the source's in its tokens", text)
	}
	back, err := (&yparser{t: condToks}).or()
	if err != nil {
		return lossError("the condition it wrote does not parse: %v", err)
	}
	if !reflect.DeepEqual(back, r.cond) {
		return lossError("the condition it wrote, %q, parses to another tree than the source did", text)
	}
	return nil
}
