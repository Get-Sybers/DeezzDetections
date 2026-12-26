package translate

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/Get-Sybers/DeezzDetections/catalogue"
)

var (
	attackTag     = regexp.MustCompile(`^attack\.(t[0-9]{4}(\.[0-9]{3})?)$`)
	conditionTok  = regexp.MustCompile(`\(|\)|[^\s()]+`)
	digits        = regexp.MustCompile(`^[0-9]+$`)
	sigmaTopLevel = []string{"title", "id", "status", "description", "references", "author", "date", "modified",
		"tags", "logsource", "detection", "falsepositives", "level", "related", "fields"}
)

// sigmaLeaf is one test of one field, as the YAML source states it.
type sigmaLeaf struct {
	field, op, value string
	cased            bool
}

func (l sigmaLeaf) String() string {
	return fmt.Sprintf("%s|%s|%t|%s", l.field, l.op, l.cased, l.value)
}

// Sigma translates one Sigma rule. The subset: a logsource of a category and
// a product; selections that are maps of fields (a list of maps is an OR); the
// modifiers contains, startswith, endswith, re, all and cased; conditions made
// of selection names, not, and, or, parentheses, and "1 of" / "all of" over a
// name pattern or them. Keyword selections, correlations, aggregations, other
// modifiers, wildcards and backslashes in plain values, and selections the
// condition never uses are refused.
func Sigma(src []byte, fields []catalogue.Field) (Result, error) {
	root, err := sigmaRoot(src)
	if err != nil {
		return Result{}, err
	}
	top, err := mapping(root)
	if err != nil {
		return Result{}, err
	}
	for _, k := range top.order {
		if !slices.Contains(sigmaTopLevel, k) {
			return Result{}, refuse("the top-level key %q", k)
		}
	}
	t := &sigmaTranslator{fields: fields}
	if err := t.logsource(top.m["logsource"]); err != nil {
		return Result{}, err
	}
	match, sourceLeaves, err := t.detection(top.m["detection"])
	if err != nil {
		return Result{}, err
	}
	normalLeaves := leavesOf(match)
	if !sameSet(sourceLeaves, normalLeaves) {
		return Result{}, lossError("the source's tests %v and the normal form's %v differ", sourceLeaves, normalLeaves)
	}
	h, err := sigmaHeader(top)
	if err != nil {
		return Result{}, err
	}
	h.Platforms, h.Artefacts = []string{t.platform}, []string{"event-log"}
	return Result{
		Normal: catalogue.Normal{Over: "records", Class: t.class, Platform: t.platform, Match: match},
		Header: h,
		Source: src,
	}, nil
}

func sigmaRoot(src []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("sigma: %w", err)
	}
	var more yaml.Node
	if err := dec.Decode(&more); !errors.Is(err, io.EOF) {
		return nil, refuse("more than one YAML document in the file")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, refuse("a file that is not one YAML document")
	}
	return doc.Content[0], nil
}

// ordered is a YAML mapping with its key order kept.
type ordered struct {
	order []string
	m     map[string]*yaml.Node
}

func mapping(n *yaml.Node) (ordered, error) {
	if n == nil || n.Kind != yaml.MappingNode {
		return ordered{}, refuse("a rule that is not a YAML mapping")
	}
	o := ordered{m: map[string]*yaml.Node{}}
	for i := 0; i < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind != yaml.ScalarNode {
			return ordered{}, refuse("a mapping key that is not a plain scalar")
		}
		if k.Anchor != "" || v.Anchor != "" || k.Kind == yaml.AliasNode || v.Kind == yaml.AliasNode {
			return ordered{}, refuse("a YAML anchor or alias at %q", k.Value)
		}
		if _, dup := o.m[k.Value]; dup {
			return ordered{}, refuse("the key %q twice in one mapping", k.Value)
		}
		o.order = append(o.order, k.Value)
		o.m[k.Value] = v
	}
	return o, nil
}

// text reads a scalar that is text or a whole number.
func text(n *yaml.Node, what string) (string, error) {
	if n == nil || n.Kind != yaml.ScalarNode || (n.Tag != "!!str" && n.Tag != "!!int") {
		return "", refuse("%s that is not text or a whole number", what)
	}
	return n.Value, nil
}

type sigmaTranslator struct {
	fields   []catalogue.Field
	class    string
	platform string
}

func (t *sigmaTranslator) logsource(n *yaml.Node) error {
	ls, err := mapping(n)
	if err != nil {
		return refuse("a logsource that is not a mapping")
	}
	for _, k := range ls.order {
		if k != "category" && k != "product" {
			return refuse("the logsource key %q", k)
		}
	}
	cat, err := text(ls.m["category"], "a logsource category")
	if err != nil {
		return err
	}
	prod, err := text(ls.m["product"], "a logsource product")
	if err != nil {
		return err
	}
	if cat != "process_creation" {
		return refuse("the logsource category %q", cat)
	}
	if prod != "linux" && prod != "macos" && prod != "windows" {
		return refuse("the logsource product %q", prod)
	}
	t.class, t.platform = "process-start", prod
	return nil
}

// resolve turns a Sigma field name into a normal field, or refuses.
func (t *sigmaTranslator) resolve(name string) (string, error) {
	for _, f := range t.fields {
		if slices.Contains(f.Sigma, name) {
			return f.Name, nil
		}
	}
	return "", refuse("the field %q, which is not in the field set", name)
}

type selection struct {
	node  catalogue.Node
	tests int // how many its YAML states
}

func (t *sigmaTranslator) detection(n *yaml.Node) (*catalogue.Node, []string, error) {
	det, err := mapping(n)
	if err != nil {
		return nil, nil, refuse("a detection that is not a mapping")
	}
	condNode, ok := det.m["condition"]
	if !ok {
		return nil, nil, refuse("a detection with no condition")
	}
	cond, err := text(condNode, "a condition")
	if err != nil {
		return nil, nil, err
	}
	sels := map[string]selection{}
	var names, leaves []string
	for _, name := range det.order {
		switch name {
		case "condition":
			continue
		case "timeframe":
			return nil, nil, refuse("timeframe: an aggregation over time")
		}
		s, err := t.selection(det.m[name])
		if err != nil {
			return nil, nil, fmt.Errorf("selection %s: %w", name, err)
		}
		l, err := t.yamlLeaves(det.m[name])
		if err != nil {
			return nil, nil, fmt.Errorf("selection %s: %w", name, err)
		}
		s.tests = len(l)
		sels[name] = s
		names = append(names, name)
		leaves = append(leaves, l...)
	}
	p := &condParser{toks: conditionTok.FindAllString(cond, -1), names: names, sels: sels, used: map[string]bool{}}
	tree, err := p.parse()
	if err != nil {
		return nil, nil, err
	}
	for _, name := range names {
		if !p.used[name] {
			return nil, nil, refuse("the selection %q, which the condition never uses", name)
		}
	}
	return &tree, leaves, nil
}

// selection reads one named selection: a map of fields, or a list of such maps.
func (t *sigmaTranslator) selection(n *yaml.Node) (selection, error) {
	switch n.Kind {
	case yaml.MappingNode:
		return t.fieldMap(n)
	case yaml.SequenceNode:
		var parts []catalogue.Node
		for _, item := range n.Content {
			if item.Kind != yaml.MappingNode {
				return selection{}, refuse("a keyword selection (values with no field)")
			}
			s, err := t.fieldMap(item)
			if err != nil {
				return selection{}, err
			}
			parts = append(parts, s.node)
		}
		if len(parts) == 0 {
			return selection{}, refuse("an empty selection")
		}
		return selection{node: group("any", parts)}, nil
	default:
		return selection{}, refuse("a selection that is neither a map nor a list of maps")
	}
}

func (t *sigmaTranslator) fieldMap(n *yaml.Node) (selection, error) {
	m, err := mapping(n)
	if err != nil {
		return selection{}, err
	}
	var parts []catalogue.Node
	for _, key := range m.order {
		spec, err := parseSpec(key)
		if err != nil {
			return selection{}, err
		}
		field, err := t.resolve(spec.field)
		if err != nil {
			return selection{}, err
		}
		values, err := valuesOf(m.m[key], spec.op)
		if err != nil {
			return selection{}, fmt.Errorf("%s: %w", key, err)
		}
		var ls []catalogue.Node
		for _, v := range values {
			ls = append(ls, catalogue.Node{Field: field, Op: spec.op, Value: v, Cased: spec.cased})
		}
		if spec.all {
			parts = append(parts, group("all", ls))
		} else {
			parts = append(parts, group("any", ls))
		}
	}
	if len(parts) == 0 {
		return selection{}, refuse("an empty selection map")
	}
	return selection{node: group("all", parts)}, nil
}

// yamlLeaves lists every test a selection's YAML states. It walks the YAML
// itself and uses nothing the node builder made, so that comparing its list
// with the normal form's is a check that the translation lost none.
func (t *sigmaTranslator) yamlLeaves(n *yaml.Node) ([]string, error) {
	var out []string
	switch n.Kind {
	case yaml.SequenceNode:
		for _, item := range n.Content {
			l, err := t.yamlLeaves(item)
			if err != nil {
				return nil, err
			}
			out = append(out, l...)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			spec, err := parseSpec(n.Content[i].Value)
			if err != nil {
				return nil, err
			}
			field, err := t.resolve(spec.field)
			if err != nil {
				return nil, err
			}
			vals := n.Content[i+1].Content
			if n.Content[i+1].Kind == yaml.ScalarNode {
				vals = []*yaml.Node{n.Content[i+1]}
			}
			for _, v := range vals {
				out = append(out, sigmaLeaf{field, spec.op, v.Value, spec.cased}.String())
			}
		}
	}
	return out, nil
}

type fieldSpec struct {
	field, op  string
	all, cased bool
}

// parseSpec splits "Field|contains|all" into the field and its modifiers.
func parseSpec(key string) (fieldSpec, error) {
	parts := strings.Split(key, "|")
	spec := fieldSpec{field: parts[0], op: "equals"}
	if spec.field == "" {
		return spec, refuse("a selection key with no field name")
	}
	opSet := false
	for _, m := range parts[1:] {
		switch m {
		case "contains", "startswith", "endswith", "re":
			if opSet {
				return spec, refuse("two matching modifiers on %q", key)
			}
			spec.op, opSet = m, true
		case "all":
			spec.all = true
		case "cased":
			spec.cased = true
		default:
			return spec, refuse("the modifier %q on %q", m, key)
		}
	}
	if spec.cased && spec.op == "re" {
		return spec, refuse("cased on a regular expression in %q", key)
	}
	return spec, nil
}

// valuesOf reads a scalar or a list of scalars. A plain value with a wildcard
// or a backslash is refused: Sigma's escaping of them is not in the subset.
func valuesOf(n *yaml.Node, op string) ([]string, error) {
	var nodes []*yaml.Node
	switch n.Kind {
	case yaml.ScalarNode:
		nodes = []*yaml.Node{n}
	case yaml.SequenceNode:
		nodes = n.Content
	default:
		return nil, refuse("a value that is neither text nor a list of text")
	}
	if len(nodes) == 0 {
		return nil, refuse("an empty list of values")
	}
	var out []string
	for _, v := range nodes {
		s, err := text(v, "a value")
		if err != nil {
			return nil, err
		}
		if s == "" {
			return nil, refuse("an empty value")
		}
		if op != "re" && strings.ContainsAny(s, `*?\`) {
			return nil, refuse("the value %q: a wildcard or a backslash in a plain value", s)
		}
		out = append(out, s)
	}
	return out, nil
}

// group makes an all or an any of nodes, flattened: a group of one is the one,
// and a group inside a group of its own kind is spread, so that a normal form
// has one shape.
func group(kind string, nodes []catalogue.Node) catalogue.Node {
	var flat []catalogue.Node
	for _, n := range nodes {
		switch {
		case kind == "all" && len(n.All) > 0:
			flat = append(flat, n.All...)
		case kind == "any" && len(n.Any) > 0:
			flat = append(flat, n.Any...)
		default:
			flat = append(flat, n)
		}
	}
	if len(flat) == 1 {
		return flat[0]
	}
	if kind == "all" {
		return catalogue.Node{All: flat}
	}
	return catalogue.Node{Any: flat}
}

// condParser reads a Sigma condition over the selections.
type condParser struct {
	toks  []string
	pos   int
	names []string
	sels  map[string]selection
	used  map[string]bool
	depth int // of the parentheses open
	tests int // in the selections named so far
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *condParser) next() string { t := p.peek(); p.pos++; return t }

func (p *condParser) parse() (catalogue.Node, error) {
	n, err := p.or()
	if err != nil {
		return n, err
	}
	if p.pos != len(p.toks) {
		return n, refuse("the condition text from %q", p.peek())
	}
	return n, nil
}

func (p *condParser) or() (catalogue.Node, error) {
	parts, err := p.list("or", p.and)
	if err != nil {
		return catalogue.Node{}, err
	}
	return group("any", parts), nil
}

func (p *condParser) and() (catalogue.Node, error) {
	parts, err := p.list("and", p.not)
	if err != nil {
		return catalogue.Node{}, err
	}
	return group("all", parts), nil
}

func (p *condParser) list(sep string, item func() (catalogue.Node, error)) ([]catalogue.Node, error) {
	first, err := item()
	if err != nil {
		return nil, err
	}
	out := []catalogue.Node{first}
	for p.peek() == sep {
		p.next()
		n, err := item()
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func (p *condParser) not() (catalogue.Node, error) {
	negated := false
	for ; p.peek() == "not"; p.next() { // not not x is x
		negated = !negated
	}
	inner, err := p.atom()
	if err != nil || !negated {
		return inner, err
	}
	if inner.Not != nil {
		return *inner.Not, nil
	}
	return catalogue.Node{Not: &inner}, nil
}

func (p *condParser) atom() (catalogue.Node, error) {
	tok := p.next()
	switch {
	case tok == "":
		return catalogue.Node{}, refuse("a condition that ends too soon")
	case tok == "(":
		if p.depth++; p.depth > maxNesting {
			return catalogue.Node{}, refuse("a condition with parentheses more than %d deep", maxNesting)
		}
		n, err := p.or()
		if err != nil {
			return n, err
		}
		if p.next() != ")" {
			return n, refuse("a condition with an unclosed parenthesis")
		}
		p.depth--
		return n, nil
	case (tok == "1" || tok == "all") && p.peek() == "of":
		p.next()
		return p.quantified(tok)
	case tok == "and" || tok == "or" || tok == "not" || tok == ")" || tok == "of" || tok == "them":
		return catalogue.Node{}, refuse("the condition word %q where a selection was expected", tok)
	}
	if _, ok := p.sels[tok]; !ok {
		if digits.MatchString(tok) && p.peek() == "of" {
			return catalogue.Node{}, refuse("%s of: only 1 of and all of are in the subset", tok)
		}
		return catalogue.Node{}, refuse("the condition names %q, which is no selection", tok)
	}
	return p.take(tok)
}

// take gives the node of a selection the condition names.
func (p *condParser) take(name string) (catalogue.Node, error) {
	p.used[name] = true
	if p.tests += p.sels[name].tests; p.tests > maxTests {
		return catalogue.Node{}, refuse("a condition of more than %d tests, those of a selection counted at every mention", maxTests)
	}
	return p.sels[name].node, nil
}

func (p *condParser) quantified(q string) (catalogue.Node, error) {
	pat := p.next()
	var picked []string
	switch {
	case pat == "them":
		picked = p.names
	case strings.HasSuffix(pat, "*"):
		for _, n := range p.names {
			if strings.HasPrefix(n, strings.TrimSuffix(pat, "*")) {
				picked = append(picked, n)
			}
		}
	default:
		if _, ok := p.sels[pat]; ok {
			picked = []string{pat}
		}
	}
	if len(picked) == 0 {
		return catalogue.Node{}, refuse("%s of %q, which matches no selection", q, pat)
	}
	var parts []catalogue.Node
	for _, name := range picked {
		n, err := p.take(name)
		if err != nil {
			return n, err
		}
		parts = append(parts, n)
	}
	if q == "all" {
		return group("all", parts), nil
	}
	return group("any", parts), nil
}

// leavesOf lists the distinct tests in a match tree.
func leavesOf(n *catalogue.Node) []string {
	var out []string
	var walk func(*catalogue.Node)
	walk = func(n *catalogue.Node) {
		if n == nil {
			return
		}
		if n.Field != "" {
			out = append(out, sigmaLeaf{n.Field, n.Op, n.Value, n.Cased}.String())
		}
		for i := range n.All {
			walk(&n.All[i])
		}
		for i := range n.Any {
			walk(&n.Any[i])
		}
		walk(n.Not)
	}
	walk(n)
	return out
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

func sigmaHeader(top ordered) (Header, error) {
	var h Header
	var err error
	if h.Title, err = text(top.m["title"], "a title"); err != nil {
		return h, err
	}
	if n, ok := top.m["id"]; ok {
		if h.ID, err = text(n, "an id"); err != nil {
			return h, err
		}
	}
	if n, ok := top.m["author"]; ok {
		if h.Author, err = text(n, "an author"); err != nil {
			return h, err
		}
	}
	if n, ok := top.m["tags"]; ok {
		for _, tag := range n.Content {
			if m := attackTag.FindStringSubmatch(tag.Value); m != nil {
				h.Techniques = addTechnique(h.Techniques, strings.ToUpper(m[1]))
			}
		}
	}
	list := func(key string) []string {
		var out []string
		if n, ok := top.m[key]; ok {
			for _, c := range n.Content {
				out = append(out, c.Value)
			}
		}
		return out
	}
	if n, ok := top.m["level"]; ok {
		h.Enrichment = enrich(h.Enrichment, "severity", n.Value)
	}
	if n, ok := top.m["description"]; ok {
		h.Enrichment = enrich(h.Enrichment, "description", strings.TrimSpace(n.Value))
	}
	for _, r := range list("references") {
		h.Enrichment = enrich(h.Enrichment, "reference", r)
	}
	for _, f := range list("falsepositives") {
		h.Enrichment = enrich(h.Enrichment, "false-positive", f)
	}
	return h, nil
}
