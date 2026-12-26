package translate

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Get-Sybers/DeezzDetections/catalogue"
)

var (
	sidInRule   = regexp.MustCompile(`\bsid:\s*([0-9]+)\s*;`)
	optionKey   = regexp.MustCompile(`^[a-z0-9_.]+$`)
	movedOption = []string{"msg", "sid", "rev", "reference", "classtype", "metadata"}
)

// Suricata translates the rule with the given sid out of a Suricata rules
// file, and keeps the one line of that rule as its source form. The subset: a
// rule on one line that alerts, with a header of seven plain words and options
// from the list the catalogue accepts (catalogue.PacketOption); msg, sid, rev,
// reference, classtype and metadata are not logic and move to the rule's
// header and enrichment. Anything else, thresholds and flowbits among it, is
// refused by name.
func Suricata(file []byte, sid string) (Result, error) {
	line, err := extractSuricata(file, sid)
	if err != nil {
		return Result{}, err
	}
	if strings.HasSuffix(line, `\`) {
		return Result{}, refuse("a rule continued over more than one line")
	}
	head, opts, err := parseSuricata(line)
	if err != nil {
		return Result{}, err
	}
	if head[0] != "alert" {
		return Result{}, refuse("the action %q: only alert is a detection", head[0])
	}
	n := catalogue.Normal{
		Over: "packets", Action: head[0], Proto: head[1],
		Src: []string{head[2], head[3]}, Dir: head[4], Dst: []string{head[5], head[6]},
	}
	h := Header{Platforms: []string{"network"}, Artefacts: []string{"network-capture"}}
	var keptRaw []string
	seen := map[string]bool{}
	for _, o := range opts {
		if slices.Contains(movedOption, o.k) {
			if seen[o.k] && o.k != "reference" {
				return Result{}, refuse("the option %s twice", o.k)
			}
			seen[o.k] = true
			if err := moveOption(&h, o); err != nil {
				return Result{}, err
			}
			continue
		}
		if _, ok := catalogue.PacketOption(o.k); !ok {
			return Result{}, refuse("the option %q is not in the subset", o.k)
		}
		n.Options = append(n.Options, catalogue.Option{K: o.k, V: o.v})
		keptRaw = append(keptRaw, o.raw)
	}
	if h.ID != sid {
		return Result{}, lossError("read sid %q from the rule for %s", h.ID, sid)
	}
	if h.Title == "" {
		return Result{}, refuse("a rule with no msg")
	}
	if err := checkSuricataKept(keptRaw, n.Options, len(opts), len(movedSeen(seen))); err != nil {
		return Result{}, err
	}
	if err := checkSuricataRoundTrip(n); err != nil {
		return Result{}, err
	}
	return Result{Normal: n, Header: h, Source: []byte(line + "\n")}, nil
}

func movedSeen(seen map[string]bool) []string {
	var out []string
	for k := range seen {
		out = append(out, k)
	}
	return out
}

func extractSuricata(file []byte, sid string) (string, error) {
	var found []string
	for _, line := range strings.Split(string(file), "\n") {
		line = strings.TrimRight(line, "\r")
		if t := strings.TrimSpace(line); t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if line = strings.TrimSpace(line); hasSID(line, sid) {
			found = append(found, line)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("suricata: %d rules with sid %s in the file, want exactly 1", len(found), sid)
	}
	return found[0], nil
}

// hasSID reports whether the rule on a line has the sid as its option: a msg or
// a value may hold text that only looks like it. A line that does not parse is
// searched for that text all the same, so that its rule is refused and not said
// to be absent.
func hasSID(line, sid string) bool {
	_, opts, err := parseSuricata(line)
	if err != nil {
		m := sidInRule.FindStringSubmatch(line)
		return m != nil && m[1] == sid
	}
	return slices.ContainsFunc(opts, func(o rawOption) bool { return o.k == "sid" && o.v == sid })
}

// rawOption is one option as the source wrote it, and split at its first colon.
type rawOption struct{ raw, k, v string }

func parseSuricata(line string) (head [7]string, opts []rawOption, err error) {
	open := strings.Index(line, "(")
	if open < 0 || !strings.HasSuffix(line, ")") {
		return head, nil, refuse("a rule that is not a header and a parenthesised list of options")
	}
	words := strings.Fields(line[:open])
	if len(words) != 7 {
		return head, nil, refuse("a header of %d words: seven plain words are expected (an address list with spaces is not in the subset)", len(words))
	}
	copy(head[:], words)
	parts, err := splitOptions(line[open+1 : len(line)-1])
	if err != nil {
		return head, nil, err
	}
	for _, p := range parts {
		k, v, _ := strings.Cut(p, ":")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !optionKey.MatchString(k) {
			return head, nil, refuse("the option %q", p)
		}
		opts = append(opts, rawOption{raw: p, k: k, v: v})
	}
	return head, opts, nil
}

// splitOptions cuts the text inside the parentheses at every semicolon that is
// not inside a quoted value, honouring backslash escapes in quotes.
func splitOptions(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inQuote && c == '\\' && i+1 < len(s):
			cur.WriteByte(c)
			i++
			cur.WriteByte(s[i])
			continue
		case c == '"':
			inQuote = !inQuote
		case c == ';' && !inQuote:
			if t := strings.TrimSpace(cur.String()); t != "" {
				out = append(out, t)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if inQuote {
		return nil, refuse("a quoted value that is never closed")
	}
	if t := strings.TrimSpace(cur.String()); t != "" {
		out = append(out, t)
	}
	return out, nil
}

// moveOption reads an option that is about the rule, not its logic, into the
// header and enrichment.
func moveOption(h *Header, o rawOption) error {
	switch o.k {
	case "msg":
		if len(o.v) < 2 || o.v[0] != '"' || o.v[len(o.v)-1] != '"' || strings.Contains(o.v, `\`) {
			return refuse("a msg that is not a plain quoted string")
		}
		h.Title = o.v[1 : len(o.v)-1]
	case "sid":
		h.ID = o.v
	case "reference":
		h.Enrichment = enrich(h.Enrichment, "reference", o.v)
	case "classtype":
		h.Enrichment = enrich(h.Enrichment, "classification", o.v)
	case "metadata":
		for _, pair := range strings.Split(o.v, ",") {
			key, val, _ := strings.Cut(strings.TrimSpace(pair), " ")
			switch key {
			case "mitre_technique_id":
				if yaraTechnique.MatchString(val) {
					h.Techniques = addTechnique(h.Techniques, val)
				}
			case "confidence":
				h.Enrichment = enrich(h.Enrichment, "confidence", val)
			}
		}
	}
	return nil
}

// checkSuricataKept is the translator's check that it lost no option: every
// option of the source is either kept, in order and with its value, or was one
// of the options that move to the header.
func checkSuricataKept(keptRaw []string, kept []catalogue.Option, total, moved int) error {
	if len(keptRaw) != len(kept) {
		return lossError("kept %d options of the %d that are logic", len(kept), len(keptRaw))
	}
	for i, raw := range keptRaw {
		k, v, _ := strings.Cut(raw, ":")
		if canonical := strings.TrimSpace(k) + ifValue(strings.TrimSpace(v)); canonical != kept[i].String() {
			return lossError("the option %q became %q", raw, kept[i].String())
		}
	}
	if total < len(kept)+moved {
		return lossError("%d options in the source, but %d kept and %d moved", total, len(kept), moved)
	}
	return nil
}

func ifValue(v string) string {
	if v == "" {
		return ""
	}
	return ":" + v
}

// RenderSuricata writes a normal form over packets back out as a Suricata
// rule, with the msg, sid and rev the normal form does not carry.
func RenderSuricata(n catalogue.Normal, msg string, sid, rev int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s %s %s %s %s %s (msg:%q;", n.Action, n.Proto, n.Src[0], n.Src[1], n.Dir, n.Dst[0], n.Dst[1], msg)
	for _, o := range n.Options {
		b.WriteString(" " + o.String() + ";")
	}
	fmt.Fprintf(&b, " sid:%d; rev:%d;)", sid, rev)
	return b.String()
}

// checkSuricataRoundTrip writes the rule out and reads it again: the options
// must come back the same.
func checkSuricataRoundTrip(n catalogue.Normal) error {
	text := RenderSuricata(n, "x", 1, 1)
	head, opts, err := parseSuricata(text)
	if err != nil {
		return lossError("the rule it wrote does not read back: %v", err)
	}
	if head[1] != n.Proto || head[2] != n.Src[0] || head[5] != n.Dst[0] {
		return lossError("the header it wrote does not read back the same")
	}
	var back []catalogue.Option
	for _, o := range opts {
		if !slices.Contains(movedOption, o.k) {
			back = append(back, catalogue.Option{K: o.k, V: o.v})
		}
	}
	if !slices.Equal(back, n.Options) {
		return lossError("the options it wrote come back as %v, not %v", back, n.Options)
	}
	return nil
}
