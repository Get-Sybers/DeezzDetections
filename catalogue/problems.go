package catalogue

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	keyPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	idPattern  = regexp.MustCompile(`^P[1-9][0-9]*$`)
)

// maxWhy bounds an assignment's reason, so that it stays one sentence.
const maxWhy = 320

// provisional is what the reason of every assignment of a source whose page
// was not read starts with: a claim made from descriptions alone must say so.
const provisional = "Provisional"

// problems collects what is wrong, in no order; sorted gives it a stable one.
type problems struct{ list []string }

func (p *problems) addf(format string, args ...any) {
	p.list = append(p.list, fmt.Sprintf(format, args...))
}

func (p *problems) sorted() []string {
	slices.Sort(p.list)
	return slices.Compact(p.list)
}

// vocabIndex is the vocabularies as sets, built while they are checked.
type vocabIndex struct {
	roles, forms, platforms, artefacts, licences map[string]Term
	ingest, relations, states, statuses          map[string]Term
	methods, traces, enrichments                 map[string]Term
	enrichmentSources, tuningKinds               map[string]Term
	classes, notRunReasons                       map[string]Term
}

// Problems checks the catalogue against itself and returns what is wrong, one
// line each, sorted; none means it holds. It is the register's validator, the
// model for the rule validator P10 asks for. It checks:
//
//   - the vocabularies are closed, defined and consistent (P4);
//   - each source has a stored, unique key (P3), is held once (P1), carries its
//     licence, its terms and how its facts were established (P2), uses only
//     terms from the vocabularies (P4), and is never let in under terms that do
//     not allow it (P2);
//   - a source whose page was not read is kept out, given a role only from
//     what is said of it elsewhere, and its claims say so (P19);
//   - every URL in every intake list is held by exactly one source, and every
//     source URL came from an intake list (nothing left behind);
//   - the ledger is complete and honest, and every principle has a resource or
//     a stated gap (no principle ignored);
//   - every rule, when there are any, has its stable key, its origins in the
//     register under terms that allow it, its organisation from closed
//     vocabularies, its source form unchanged, no stored status and its
//     enrichment with sources; and every tuning fact has its reason and
//     evidence and a rule to apply to.
func (c Catalogue) Problems() []string {
	var p problems
	v := indexVocab(c.Vocab, &p)
	ids := c.checkLedger(&p, v)
	c.checkSources(&p, v, ids)
	c.checkIntake(&p)
	fields := c.checkFields(&p)
	c.checkMappings(&p, v, fields)
	c.checkRules(&p, v, fields)
	c.checkTuning(&p, v)
	for _, id := range c.PrinciplesWithoutSource() {
		p.addf("principle %s: no resource is assigned to it and no gap is stated", id)
	}
	return p.sorted()
}

// SourcesWithoutPrinciple returns the keys of the sources assigned to no
// principle: resources left behind.
func (c Catalogue) SourcesWithoutPrinciple() []string {
	var keys []string
	for i := range c.Sources {
		if len(c.Sources[i].Principles) == 0 {
			keys = append(keys, c.Sources[i].Key)
		}
	}
	return keys
}

// PrinciplesWithoutSource returns the ids of the principles that have no
// resource assigned and no gap stated: principles ignored.
func (c Catalogue) PrinciplesWithoutSource() []string {
	used := map[string]bool{}
	for i := range c.Sources {
		for _, a := range c.Sources[i].Principles {
			used[a.Principle] = true
		}
	}
	var ids []string
	for i := range c.Ledger {
		if !used[c.Ledger[i].ID] && strings.TrimSpace(c.Ledger[i].Gap) == "" {
			ids = append(ids, c.Ledger[i].ID)
		}
	}
	return ids
}

func indexVocab(v Vocab, p *problems) vocabIndex {
	ix := vocabIndex{
		roles:     indexTerms(p, "roles", v.Roles),
		forms:     indexTerms(p, "forms", v.Forms),
		platforms: indexTerms(p, "platforms", v.Platforms),
		artefacts: indexTerms(p, "artefacts", v.Artefacts),
		licences:  indexTerms(p, "licences", v.Licences),
		ingest:    indexTerms(p, "ingest", v.Ingest),
		relations: indexTerms(p, "relations", v.Relations),
		states:    indexTerms(p, "states", v.States),
		statuses:  indexTerms(p, "statuses", v.Statuses),

		methods:           indexTerms(p, "methods", v.Methods),
		traces:            indexTerms(p, "traces", v.Traces),
		enrichments:       indexTerms(p, "enrichments", v.Enrichments),
		enrichmentSources: indexTerms(p, "enrichment_sources", v.EnrichmentSources),
		tuningKinds:       indexTerms(p, "tuning_kinds", v.TuningKinds),

		classes:       indexTerms(p, "classes", v.Classes),
		notRunReasons: indexTerms(p, "not_run_reasons", v.NotRunReasons),
	}
	for _, group := range []struct {
		name  string
		terms []Term
	}{{"roles", v.Roles}, {"licences", v.Licences}} {
		for _, t := range group.terms {
			if len(t.Ingest) == 0 {
				p.addf("vocab %s %q: lists no ingest posture it allows", group.name, t.Term)
			}
			for _, m := range t.Ingest {
				if _, ok := ix.ingest[m]; !ok {
					p.addf("vocab %s %q: allows ingest %q, which is not in the ingest vocabulary", group.name, t.Term, m)
				}
			}
		}
	}
	for _, t := range v.Forms {
		switch t.Kind {
		case "rule":
			if t.Over != "records" && t.Over != "bytes" && t.Over != "packets" {
				p.addf("vocab forms %q: a rule form says what it runs over: records, bytes or packets", t.Term)
			}
		case "program", "data", "config":
			if t.Over != "" {
				p.addf("vocab forms %q: only a rule form has an over", t.Term)
			}
		default:
			p.addf("vocab forms %q: kind %q is not rule, program, data or config", t.Term, t.Kind)
		}
	}
	// the matrix in docs/resources.md marks a relation by its first letter
	letters := map[byte]string{}
	for _, t := range v.Relations {
		if t.Term == "" {
			continue
		}
		if other, dup := letters[t.Term[0]]; dup {
			p.addf("vocab relations: %q and %q start with the same letter", other, t.Term)
		}
		letters[t.Term[0]] = t.Term
	}
	return ix
}

func indexTerms(p *problems, group string, terms []Term) map[string]Term {
	set := make(map[string]Term, len(terms))
	if len(terms) == 0 {
		p.addf("vocab %s: empty", group)
	}
	for _, t := range terms {
		switch {
		case !keyPattern.MatchString(t.Term):
			p.addf("vocab %s %q: a term is lowercase words joined by hyphens", group, t.Term)
		case strings.TrimSpace(t.Means) == "":
			p.addf("vocab %s %q: has no definition", group, t.Term)
		}
		if _, dup := set[t.Term]; dup {
			p.addf("vocab %s: %q is defined twice", group, t.Term)
		}
		set[t.Term] = t
	}
	return set
}

func (c Catalogue) checkLedger(p *problems, v vocabIndex) map[string]bool {
	ids := map[string]bool{}
	if len(c.Ledger) == 0 {
		p.addf("ledger: empty")
	}
	for i := range c.Ledger {
		l := &c.Ledger[i]
		where := "principle " + l.ID
		switch {
		case !idPattern.MatchString(l.ID):
			p.addf("ledger entry %d: id %q is not P followed by a number", i+1, l.ID)
		case ids[l.ID]:
			p.addf("%s: listed twice in the ledger", where)
		}
		ids[l.ID] = true
		for field, val := range map[string]string{"title": l.Title, "section": l.Section, "build": l.Build, "next": l.Next} {
			if strings.TrimSpace(val) == "" {
				p.addf("%s: %s is empty; every principle says what exists and what comes next", where, field)
			}
		}
		if _, ok := v.statuses[l.Status]; !ok {
			p.addf("%s: status %q is not in the statuses vocabulary", where, l.Status)
		}
		switch {
		case l.Status == "held" && len(l.HeldBy) == 0:
			p.addf("%s: status held must name the tests that hold it (P13: status is earned)", where)
		case l.Status != "held" && len(l.HeldBy) != 0:
			p.addf("%s: held_by is only for status held", where)
		}
	}
	return ids
}

func (c Catalogue) checkSources(p *problems, v vocabIndex, ids map[string]bool) {
	if len(c.Sources) == 0 {
		p.addf("sources: the register is empty")
	}
	keys := map[string]bool{}
	for i := range c.Sources {
		s := &c.Sources[i]
		where := "source " + s.Key
		switch {
		case !keyPattern.MatchString(s.Key):
			where = fmt.Sprintf("source #%d", i+1)
			p.addf("%s: key %q must be lowercase words joined by hyphens (P3)", where, s.Key)
		case keys[s.Key]:
			p.addf("%s: key is used twice (P3)", where)
		}
		keys[s.Key] = true
		checkSource(p, v, ids, where, s)
	}
}

func checkSource(p *problems, v vocabIndex, ids map[string]bool, where string, s *Source) {
	for field, val := range map[string]string{
		"name": s.Name, "summary": s.Summary, "size": s.Size, "activity": s.Activity, "offline": s.Offline,
		"licence name": s.Licence.Name, "checked.by": s.Checked.By,
	} {
		if strings.TrimSpace(val) == "" {
			p.addf("%s: %s is empty; say 'unknown' when it is", where, field)
		}
	}
	checkURLs(p, where, s.URLs)

	role, roleOK := v.roles[s.Role]
	if !roleOK {
		p.addf("%s: role %q is not in the closed vocabulary (P4)", where, s.Role)
	}
	checkTerms(p, where, "forms", s.Forms, v.forms, "none")
	checkTerms(p, where, "platforms", s.Platforms, v.platforms, "any")
	checkTerms(p, where, "artefacts", s.Artefacts, v.artefacts, "none")

	unseen := notRead(s.Checked.State)
	if _, ok := v.states[s.Checked.State]; !ok {
		p.addf("%s: checked.state %q is not in the states vocabulary", where, s.Checked.State)
	}
	if _, err := time.Parse(time.DateOnly, s.Checked.On); err != nil {
		p.addf("%s: checked.on %q is not a date as YYYY-MM-DD (P2)", where, s.Checked.On)
	}
	if s.Checked.State != "read" && len(s.Checked.Gaps) == 0 {
		p.addf("%s: a source that was %s must list what was not checked (P19)", where, s.Checked.State)
	}
	for _, g := range s.Checked.Gaps {
		if strings.TrimSpace(g) == "" {
			p.addf("%s: checked.gaps holds an empty entry", where)
		}
	}

	lic, licOK := v.licences[s.Licence.Class]
	if !licOK {
		p.addf("%s: licence class %q is not in the closed vocabulary (P2)", where, s.Licence.Class)
	}
	if licOK && unseen != (s.Licence.Class == "unverified") {
		p.addf("%s: licence class unverified goes with a source whose page was not read (described or unread), and only with it (P2, P19)", where)
	}
	if s.Licence.Class != "permissive" && strings.TrimSpace(s.Licence.Note) == "" {
		p.addf("%s: a licence that is not plainly permissive needs a note on what its terms say (P2)", where)
	}

	mode := s.Ingest.Mode
	_, modeOK := v.ingest[mode]
	if !modeOK {
		p.addf("%s: ingest mode %q is not in the closed vocabulary", where, mode)
	}
	if modeOK && roleOK && !slices.Contains(role.Ingest, mode) {
		p.addf("%s: ingest %q is not allowed for role %q", where, mode, s.Role)
	}
	if modeOK && licOK && !slices.Contains(lic.Ingest, mode) {
		p.addf("%s: ingest %q is not allowed under licence class %q (P2)", where, mode, s.Licence.Class)
	}
	if (mode == "blocked" || mode == "fetch-only") && strings.TrimSpace(s.Ingest.Note) == "" {
		p.addf("%s: ingest %s must say why (P19: nothing is skipped in silence)", where, mode)
	}
	if mode == "candidate" && (strings.HasPrefix(s.Offline, "unknown") || strings.HasPrefix(s.Offline, "none")) {
		p.addf("%s: a candidate needs a known way to get it with no network (P20)", where)
	}
	if roleOK && s.Role == "rule-corpus" && !unseen && !holdsRuleForm(v, s.Forms) {
		p.addf("%s: a rule corpus that was read must hold at least one rule or program form", where)
	}

	if roleOK && (s.Role == "unclassified") != (s.Checked.State == "unread") {
		p.addf("%s: role unclassified goes with state unread, and only with it: a role is given from something read or described", where)
	}
	if s.Role == "unclassified" && !(onlyTerm(s.Forms, "none") && onlyTerm(s.Platforms, "any") && onlyTerm(s.Artefacts, "none")) {
		p.addf("%s: an unclassified source claims nothing: forms none, platforms any, artefacts none", where)
	}

	checkAssignments(p, v, ids, where, s, unseen)
}

func onlyTerm(list []string, term string) bool { return len(list) == 1 && list[0] == term }

func checkURLs(p *problems, where string, urls []string) {
	if len(urls) == 0 {
		p.addf("%s: no URL", where)
	}
	seen := map[string]bool{}
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" || raw != strings.TrimSpace(raw) {
			p.addf("%s: %q is not a plain https URL", where, raw)
		}
		if seen[raw] {
			p.addf("%s: lists %s twice; the source is held once (P1)", where, raw)
		}
		seen[raw] = true
	}
}

// checkTerms checks one list field against its vocabulary: non-empty, known
// terms, no repeats, and the catch-all term alone.
func checkTerms(p *problems, where, field string, got []string, set map[string]Term, alone string) {
	if len(got) == 0 {
		p.addf("%s: %s is empty; say %q when nothing applies", where, field, alone)
		return
	}
	seen := map[string]bool{}
	for _, t := range got {
		if _, ok := set[t]; !ok {
			p.addf("%s: %s %q is not in the closed vocabulary (P4)", where, field, t)
		}
		if seen[t] {
			p.addf("%s: %s repeats %q", where, field, t)
		}
		seen[t] = true
	}
	if seen[alone] && len(got) > 1 {
		p.addf("%s: %s lists %q beside other terms", where, field, alone)
	}
}

func holdsRuleForm(v vocabIndex, forms []string) bool {
	for _, f := range forms {
		if k := v.forms[f].Kind; k == "rule" || k == "program" {
			return true
		}
	}
	return false
}

func checkAssignments(p *problems, v vocabIndex, ids map[string]bool, where string, s *Source, unseen bool) {
	if len(s.Principles) == 0 {
		p.addf("%s: assigned to no principle (left behind)", where)
	}
	seen := map[[2]string]bool{}
	for _, a := range s.Principles {
		at := fmt.Sprintf("%s, %s", where, a.Principle)
		if !ids[a.Principle] {
			p.addf("%s: names a principle that is not in the ledger", at)
		}
		if _, ok := v.relations[a.Relation]; !ok {
			p.addf("%s: relation %q is not in the closed vocabulary", at, a.Relation)
		}
		if seen[[2]string{a.Principle, a.Relation}] {
			p.addf("%s: the %s relation is assigned twice", at, a.Relation)
		}
		seen[[2]string{a.Principle, a.Relation}] = true
		switch n := utf8.RuneCountInString(strings.TrimSpace(a.Why)); {
		case n == 0:
			p.addf("%s: says nothing of why", at)
		case n > maxWhy:
			p.addf("%s: why runs to %d characters, over %d: one sentence", at, n, maxWhy)
		}
		if unseen != strings.HasPrefix(a.Why, provisional) {
			p.addf("%s: the reason starts %q if and only if the source was not read (P19)", at, provisional)
		}
	}
}

// checkIntake holds the register to the lists it was built from: nothing in a
// list may be left behind, nothing may be held twice, nothing may have come
// from nowhere.
func (c Catalogue) checkIntake(p *problems) {
	if len(c.Intake) == 0 {
		p.addf("intake: no list; every source must come from one")
	}
	inList := map[string]bool{}
	for _, in := range c.Intake {
		if len(in.URLs) == 0 {
			p.addf("intake %s: no URLs", in.Name)
		}
		if len(in.Note) == 0 {
			p.addf("intake %s: no comment lines to say where the list came from (P2)", in.Name)
		}
		for _, u := range in.URLs {
			inList[u] = true
		}
	}
	held := map[string]int{}
	for i := range c.Sources {
		for _, u := range slices.Compact(slices.Sorted(slices.Values(c.Sources[i].URLs))) {
			held[u]++
			if !inList[u] {
				p.addf("source %s: %s is in no intake list", c.Sources[i].Key, u)
			}
		}
	}
	for u := range inList {
		switch n := held[u]; {
		case n == 0:
			p.addf("intake: %s is held by no source (left behind)", u)
		case n > 1:
			p.addf("intake: %s is held by %d sources (P1: one home)", u, n)
		}
	}
}

// principleHead is one principle as PRINCIPLES.md states it.
type principleHead struct{ id, title, section string }

var (
	sectionLine   = regexp.MustCompile(`^## (.+?)\s*$`)
	principleLine = regexp.MustCompile(`^\*\*(P[0-9]+)\. (.+?)\.\*\*`)
)

// parsePrinciples reads the principles out of PRINCIPLES.md: each paragraph
// that opens with a bold "P<n>. <title>." under its second-level heading.
func parsePrinciples(md string) []principleHead {
	var heads []principleHead
	section := ""
	for _, line := range strings.Split(md, "\n") {
		if m := sectionLine.FindStringSubmatch(line); m != nil {
			section = m[1]
			continue
		}
		if m := principleLine.FindStringSubmatch(line); m != nil {
			heads = append(heads, principleHead{id: m[1], title: m[2], section: section})
		}
	}
	return heads
}

// ProblemsAgainst checks the ledger against the text of PRINCIPLES.md: the
// same principles, in the same order, with the same titles under the same
// headings. A principle added to the document is a problem until the ledger
// accounts for it, so no principle can be ignored on any run.
func (c Catalogue) ProblemsAgainst(principlesMD string) []string {
	var p problems
	heads := parsePrinciples(principlesMD)
	if len(heads) == 0 {
		p.addf("PRINCIPLES.md: no principle found; each should open with a bold P<n>. <title>.")
	}
	inLedger := map[string]Principle{}
	for i := range c.Ledger {
		inLedger[c.Ledger[i].ID] = c.Ledger[i]
	}
	inDoc := map[string]bool{}
	for _, h := range heads {
		inDoc[h.id] = true
		l, ok := inLedger[h.id]
		switch {
		case !ok:
			p.addf("principle %s: in PRINCIPLES.md but not in the ledger", h.id)
		case l.Title != h.title:
			p.addf("principle %s: the ledger's title %q differs from PRINCIPLES.md's %q", h.id, l.Title, h.title)
		case l.Section != h.section:
			p.addf("principle %s: the ledger's section %q differs from PRINCIPLES.md's %q", h.id, l.Section, h.section)
		}
	}
	for i := range c.Ledger {
		if !inDoc[c.Ledger[i].ID] {
			p.addf("principle %s: in the ledger but not in PRINCIPLES.md", c.Ledger[i].ID)
		}
	}
	if len(heads) == len(c.Ledger) {
		for i, h := range heads {
			if c.Ledger[i].ID != h.id {
				p.addf("ledger: entry %d is %s where PRINCIPLES.md has %s: keep the order", i+1, c.Ledger[i].ID, h.id)
				break
			}
		}
	}
	return p.sorted()
}
