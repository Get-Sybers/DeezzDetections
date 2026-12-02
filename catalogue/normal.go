package catalogue

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	stringIDPattern = regexp.MustCompile(`^\$[A-Za-z0-9_]+$`)
	wildcardPattern = regexp.MustCompile(`^\$[A-Za-z0-9_]*\*$`)
	sizePattern     = regexp.MustCompile(`^[0-9]+(KB|MB)?$`)
)

// Normal is the normal form of a rule's logic (P5): one shape for each kind of
// thing a rule runs over, chosen by Over. Sigma, Kusto and SPL rules are all
// rules over records; YARA rules are over bytes; Suricata rules are over
// packets. A rule is put into its shape completely or refused, with the
// construct that does not fit named: it is never put in part.
//
// Only the fields for the rule's Over are set.
type Normal struct {
	Over string `json:"over"` // records, bytes or packets

	// over records: a match tree over named fields
	Class    string `json:"class,omitempty"`    // from the classes vocabulary
	Platform string `json:"platform,omitempty"` // the host platform the records come from
	Match    *Node  `json:"match,omitempty"`

	// over bytes: strings and a condition over them
	Strings   []Str `json:"strings,omitempty"`
	Condition *Cond `json:"condition,omitempty"`

	// over packets: a Suricata header and its matching options in order
	Action  string   `json:"action,omitempty"`
	Proto   string   `json:"proto,omitempty"`
	Src     []string `json:"src,omitempty"` // address, port
	Dir     string   `json:"dir,omitempty"`
	Dst     []string `json:"dst,omitempty"` // address, port
	Options []Option `json:"options,omitempty"`
}

// Node is one node of a match tree over records. It is a group (All, Any), a
// negation (Not) or a leaf that tests one field.
//
// The ops equals, contains, startswith and endswith compare text and ignore
// case unless Cased is set. The op re is an RE2 expression matched anywhere in
// the value, case-sensitive.
type Node struct {
	All   []Node `json:"all,omitempty"` // every one matches; at least two
	Any   []Node `json:"any,omitempty"` // at least one matches; at least two
	Not   *Node  `json:"not,omitempty"`
	Field string `json:"field,omitempty"`
	Op    string `json:"op,omitempty"`
	Value string `json:"value,omitempty"`
	Cased bool   `json:"cased,omitempty"`
}

// Str is one string of a rule over bytes.
type Str struct {
	ID    string   `json:"id"`             // such as $go
	Kind  string   `json:"kind"`           // text
	Value string   `json:"value"`          // the text, unescaped
	Mods  []string `json:"mods,omitempty"` // ascii, wide, nocase or fullword
}

// Cond is a condition over a rule's strings and the size of the file.
type Cond struct {
	And  []Cond `json:"and,omitempty"` // at least two
	Or   []Cond `json:"or,omitempty"`  // at least two
	Not  *Cond  `json:"not,omitempty"`
	Str  string `json:"str,omitempty"` // a string is found
	Of   *Of    `json:"of,omitempty"`
	Size *Size  `json:"filesize,omitempty"`
}

// Of is "n of a set of strings", or "all of" it.
type Of struct {
	Min int      `json:"min,omitempty"` // at least this many; 1 reads "any of"
	All bool     `json:"all,omitempty"` // every one; instead of Min
	Set []string `json:"set"`           // string ids, a wildcard such as $ua*, or "them"
}

// Size compares the size of the file with a number of bytes, written as the
// source wrote it: 150MB.
type Size struct {
	Op    string `json:"op"`    // <, <=, >, >= or ==
	Value string `json:"value"` // digits, then KB or MB if any
}

// Option is one matching option of a rule over packets, in the order the
// source gave. The value is kept as the source wrote it, quotes included.
type Option struct {
	K string `json:"k"`
	V string `json:"v,omitempty"`
}

// Version is the version of a rule's logic: the SHA-256 of its normal form as
// the catalogue writes it. It is worked out and never stored, so it cannot
// disagree with the logic, and a finding can name it (P18). It is empty for a
// rule with no normal form.
func (r *Rule) Version() string {
	if r.Logic.Normal == nil {
		return ""
	}
	b, err := json.Marshal(r.Logic.Normal)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// fields returns the sorted, distinct fields a match tree names.
func (n *Node) fields() []string {
	set := map[string]bool{}
	var walk func(*Node)
	walk = func(n *Node) {
		if n == nil {
			return
		}
		if n.Field != "" {
			set[n.Field] = true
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
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	slices.Sort(out)
	return out
}

// checkNormal holds a rule's normal form to the conditions of P10 that can be
// checked: it is there, it is of the kind its form runs over, it names only
// known fields (P6) and is mapped for at least one source (P8), and it is
// well formed.
func (c Catalogue) checkNormal(p *problems, v vocabIndex, fields map[string]Field, where string, r *Rule) {
	n := r.Logic.Normal
	if n == nil {
		p.addf("%s: logic.normal is missing: a rule that cannot be checked is not held (P5, P10)", where)
		return
	}
	if f, ok := v.forms[r.Form]; ok && f.Over != n.Over {
		p.addf("%s: the form %s runs over %q and its normal form over %q", where, r.Form, f.Over, n.Over)
	}
	switch n.Over {
	case "records":
		c.checkRecords(p, v, fields, where, r, n)
	case "bytes":
		checkBytes(p, where, r, n)
	case "packets":
		checkPackets(p, where, r, n)
	default:
		p.addf("%s: normal form over %q is not records, bytes or packets", where, n.Over)
	}
}

func onlyFor(p *problems, where, over string, n *Normal) {
	stray := func(set bool, what string) {
		if set {
			p.addf("%s: %s belongs to a normal form that is not over %s", where, what, over)
		}
	}
	if over != "records" {
		stray(n.Class != "" || n.Platform != "" || n.Match != nil, "class, platform or match")
	}
	if over != "bytes" {
		stray(len(n.Strings) > 0 || n.Condition != nil, "strings or condition")
	}
	if over != "packets" {
		stray(n.Action != "" || n.Proto != "" || len(n.Src) > 0 || n.Dir != "" || len(n.Dst) > 0 || len(n.Options) > 0, "a packet header or options")
	}
}

func (c Catalogue) checkRecords(p *problems, v vocabIndex, fields map[string]Field, where string, r *Rule, n *Normal) {
	onlyFor(p, where, "records", n)
	if _, ok := v.classes[n.Class]; !ok {
		p.addf("%s: class %q is not in the closed vocabulary (P4)", where, n.Class)
	}
	if _, ok := v.platforms[n.Platform]; !ok || n.Platform == "any" {
		p.addf("%s: normal platform %q must be a named platform in the vocabulary", where, n.Platform)
	}
	if !slices.Contains(r.Platforms, n.Platform) {
		p.addf("%s: the normal form reads %s records but the rule's platforms are %v", where, n.Platform, r.Platforms)
	}
	if !slices.ContainsFunc(r.Artefacts, func(a string) bool {
		return a == "event-log" || a == "endpoint-telemetry" || a == "cloud-log"
	}) {
		p.addf("%s: a rule over records reads an event log, endpoint telemetry or a cloud log", where)
	}
	if n.Match == nil {
		p.addf("%s: a rule over records has a match", where)
		return
	}
	checkNode(p, where, fields, n.Match, 0)
	if !c.runsSomewhere(r) {
		p.addf("%s: no source maps every field this rule names, or none has records of its class: it could run nowhere (P8, P10)", where)
	}
}

const maxDepth = 16

func checkNode(p *problems, where string, fields map[string]Field, n *Node, depth int) {
	if depth > maxDepth {
		p.addf("%s: the match nests deeper than %d", where, maxDepth)
		return
	}
	kinds := 0
	for _, set := range []bool{len(n.All) > 0, len(n.Any) > 0, n.Not != nil, n.Field != "" || n.Op != "" || n.Value != ""} {
		if set {
			kinds++
		}
	}
	if kinds != 1 {
		p.addf("%s: each node of the match is exactly one of all, any, not or a test of a field", where)
		return
	}
	switch {
	case len(n.All) > 0:
		if len(n.All) < 2 {
			p.addf("%s: an all of one is not a group: say the one (a normal form has one shape)", where)
		}
		for i := range n.All {
			checkNode(p, where, fields, &n.All[i], depth+1)
		}
	case len(n.Any) > 0:
		if len(n.Any) < 2 {
			p.addf("%s: an any of one is not a group: say the one (a normal form has one shape)", where)
		}
		for i := range n.Any {
			checkNode(p, where, fields, &n.Any[i], depth+1)
		}
	case n.Not != nil:
		checkNode(p, where, fields, n.Not, depth+1)
	default:
		checkLeaf(p, where, fields, n)
	}
}

func checkLeaf(p *problems, where string, fields map[string]Field, n *Node) {
	f, known := fields[n.Field]
	if !known {
		p.addf("%s: names the field %q, which is not in the field set (P6, P10)", where, n.Field)
	}
	switch n.Op {
	case "equals", "contains", "startswith", "endswith", "re":
	default:
		p.addf("%s: op %q is not equals, contains, startswith, endswith or re", where, n.Op)
	}
	if n.Value == "" {
		p.addf("%s: a test of %s has a value", where, n.Field)
	}
	if n.Op == "re" {
		if n.Cased {
			p.addf("%s: cased is for text ops: a regular expression is case-sensitive already", where)
		}
		if _, err := regexp.Compile(n.Value); err != nil {
			p.addf("%s: the expression %q does not compile as RE2: %v", where, n.Value, err)
		}
	}
	if known && f.Type != "string" {
		if n.Op != "equals" {
			p.addf("%s: %s is %s, which only equals suits", where, n.Field, f.Type)
		}
		if f.Type == "int" {
			if _, err := strconv.ParseInt(n.Value, 10, 64); err != nil {
				p.addf("%s: %q is not a number, and %s is an int", where, n.Value, n.Field)
			}
		}
	}
}

func checkBytes(p *problems, where string, r *Rule, n *Normal) {
	onlyFor(p, where, "bytes", n)
	if !slices.Contains(r.Artefacts, "file-content") {
		p.addf("%s: a rule over bytes reads file-content", where)
	}
	defined := map[string]bool{}
	for _, s := range n.Strings {
		switch {
		case !stringIDPattern.MatchString(s.ID):
			p.addf("%s: string id %q is not $ then letters, digits or _", where, s.ID)
		case defined[s.ID]:
			p.addf("%s: string %s is defined twice", where, s.ID)
		}
		defined[s.ID] = true
		if s.Kind != "text" {
			p.addf("%s: string %s is of kind %q, and only text is in the subset", where, s.ID, s.Kind)
		}
		if s.Value == "" {
			p.addf("%s: string %s is empty", where, s.ID)
		}
		for _, m := range s.Mods {
			if !slices.Contains([]string{"ascii", "wide", "nocase", "fullword"}, m) {
				p.addf("%s: string %s has the modifier %q, which is not in the subset", where, s.ID, m)
			}
		}
	}
	if len(n.Strings) == 0 {
		p.addf("%s: a rule over bytes has at least one string", where)
	}
	if n.Condition == nil {
		p.addf("%s: a rule over bytes has a condition", where)
		return
	}
	used := map[string]bool{}
	checkCond(p, where, n.Condition, defined, used, 0)
	for id := range defined {
		if !used[id] {
			p.addf("%s: string %s is defined and never used in the condition", where, id)
		}
	}
}

func checkCond(p *problems, where string, c *Cond, defined, used map[string]bool, depth int) {
	if depth > maxDepth {
		p.addf("%s: the condition nests deeper than %d", where, maxDepth)
		return
	}
	kinds := 0
	for _, set := range []bool{len(c.And) > 0, len(c.Or) > 0, c.Not != nil, c.Str != "", c.Of != nil, c.Size != nil} {
		if set {
			kinds++
		}
	}
	if kinds != 1 {
		p.addf("%s: each node of the condition is exactly one of and, or, not, str, of or filesize", where)
		return
	}
	switch {
	case len(c.And) > 0:
		if len(c.And) < 2 {
			p.addf("%s: an and of one is not a group: say the one", where)
		}
		for i := range c.And {
			checkCond(p, where, &c.And[i], defined, used, depth+1)
		}
	case len(c.Or) > 0:
		if len(c.Or) < 2 {
			p.addf("%s: an or of one is not a group: say the one", where)
		}
		for i := range c.Or {
			checkCond(p, where, &c.Or[i], defined, used, depth+1)
		}
	case c.Not != nil:
		checkCond(p, where, c.Not, defined, used, depth+1)
	case c.Str != "":
		if !defined[c.Str] {
			p.addf("%s: the condition uses %s, which is not defined", where, c.Str)
		}
		used[c.Str] = true
	case c.Of != nil:
		checkOf(p, where, c.Of, defined, used)
	default:
		if !slices.Contains([]string{"<", "<=", ">", ">=", "=="}, c.Size.Op) || !sizePattern.MatchString(c.Size.Value) {
			p.addf("%s: filesize %s %s is not a comparison with digits and KB or MB", where, c.Size.Op, c.Size.Value)
		}
	}
}

func checkOf(p *problems, where string, o *Of, defined, used map[string]bool) {
	if o.All == (o.Min > 0) {
		p.addf("%s: an of says all, or a minimum of at least 1, and not both or neither", where)
	}
	if len(o.Set) == 0 {
		p.addf("%s: an of names a set of strings", where)
	}
	for _, item := range o.Set {
		matched := false
		switch {
		case item == "them":
			matched = len(defined) > 0
			for id := range defined {
				used[id] = true
			}
		case wildcardPattern.MatchString(item):
			prefix := strings.TrimSuffix(item, "*")
			for id := range defined {
				if strings.HasPrefix(id, prefix) {
					matched = true
					used[id] = true
				}
			}
		case stringIDPattern.MatchString(item):
			matched = defined[item]
			used[item] = true
		default:
			p.addf("%s: %q is not a string id, a wildcard such as $ua* or them", where, item)
			continue
		}
		if !matched {
			p.addf("%s: the set item %s matches no defined string", where, item)
		}
	}
	if !o.All && o.Min > len(o.Set) && !slices.Contains(o.Set, "them") && !hasWildcard(o.Set) {
		p.addf("%s: %d of a set of %d cannot hold", where, o.Min, len(o.Set))
	}
}

func hasWildcard(set []string) bool {
	return slices.ContainsFunc(set, func(s string) bool { return strings.HasSuffix(s, "*") })
}

// packetKeywords are the options a rule over packets may use, and whether each
// takes a value. Anything else is refused by name: an option the subset does
// not know is a condition it could lose.
var packetKeywords = map[string]bool{
	"flow": true, "content": true, "pcre": true, "depth": true, "offset": true, "distance": true, "within": true,
	"nocase": false, "fast_pattern": false, "startswith": false, "endswith": false,
	"http.user_agent": false, "http.uri": false, "http.method": false, "http.host": false,
}

func checkPackets(p *problems, where string, r *Rule, n *Normal) {
	onlyFor(p, where, "packets", n)
	if !slices.Contains(r.Artefacts, "network-capture") {
		p.addf("%s: a rule over packets reads a network-capture", where)
	}
	if n.Action != "alert" {
		p.addf("%s: action %q is not alert: a rule that drops or passes is not a detection", where, n.Action)
	}
	if !slices.Contains([]string{"http", "tcp", "udp", "dns", "tls", "ip"}, n.Proto) {
		p.addf("%s: protocol %q is not in the subset", where, n.Proto)
	}
	if n.Dir != "->" && n.Dir != "<>" {
		p.addf("%s: direction %q is not -> or <>", where, n.Dir)
	}
	for name, ep := range map[string][]string{"src": n.Src, "dst": n.Dst} {
		if len(ep) != 2 || ep[0] == "" || ep[1] == "" {
			p.addf("%s: %s is an address and a port", where, name)
		}
	}
	if len(n.Options) == 0 {
		p.addf("%s: a rule over packets has at least one option", where)
	}
	for _, o := range n.Options {
		wantsValue, known := packetKeywords[o.K]
		switch {
		case !known:
			p.addf("%s: the option %q is not in the subset", where, o.K)
		case wantsValue && o.V == "":
			p.addf("%s: the option %s takes a value", where, o.K)
		case !wantsValue && o.V != "":
			p.addf("%s: the option %s takes no value", where, o.K)
		}
	}
}

func (o Option) String() string {
	if o.V == "" {
		return o.K
	}
	return fmt.Sprintf("%s:%s", o.K, o.V)
}

// PacketOption reports whether a Suricata option is in the subset a rule over
// packets may use, and whether it takes a value. The translator and the
// validator share this one list.
func PacketOption(keyword string) (takesValue, ok bool) {
	takesValue, ok = packetKeywords[keyword]
	return takesValue, ok
}
