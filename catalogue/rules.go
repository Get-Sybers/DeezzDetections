package catalogue

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"time"
)

var (
	techniquePattern = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	sha256Pattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Origin is one source a rule arrived from (P1, P2). A rule that arrives from
// two sources is one record with two origins, not two records.
type Origin struct {
	Source    string `json:"source"`    // a key in the register
	ID        string `json:"id"`        // the source's own identifier for the rule; "none" if it has none
	Path      string `json:"path"`      // where it sat upstream
	Version   string `json:"version"`   // the commit, release or revision it was taken from
	Retrieved string `json:"retrieved"` // YYYY-MM-DD
	Author    string `json:"author"`    // "unknown" if the source names none
	Licence   string `json:"licence"`   // as stated for this rule
}

// Change is one change made to a rule here (P2). A rule that has not been
// changed has an empty list.
type Change struct {
	On   string `json:"on"` // YYYY-MM-DD
	What string `json:"what"`
	Why  string `json:"why"`
}

// Detects says what a rule detects (P4): ATT&CK techniques, a trace from the
// closed list of traces, or both.
type Detects struct {
	Techniques []string `json:"techniques,omitempty"` // ATT&CK ids such as T1003.001, checked by shape
	Traces     []string `json:"traces,omitempty"`     // from the traces vocabulary
}

// SourceForm is the rule as its source wrote it, kept unchanged beside the
// rule (P5). The hash is how that is checked.
type SourceForm struct {
	File   string `json:"file"`   // relative to rules/
	SHA256 string `json:"sha256"` // of the file's bytes
}

// Logic is what the rule matches: the normal form the scanner reads, and the
// source form it was made from, kept unchanged beside it (P5).
type Logic struct {
	Source SourceForm `json:"source"`
	Normal *Normal    `json:"normal,omitempty"`
}

// Enrichment is one note beside a rule's logic (P14): never part of it, and
// always with its source (P15).
type Enrichment struct {
	Field  string `json:"field"`            // from the enrichments vocabulary
	Value  string `json:"value"`            // what is said
	Source string `json:"source"`           // upstream, maintainer or method
	Method string `json:"method,omitempty"` // the method, named; only and always when the source is method
}

// Rule is one detection in the catalogue: a header that every method shares,
// and the logic of its own method. A linguistics model is planned as a
// further method; its term is added to the methods vocabulary when it is
// defined, and the header needs no change.
type Rule struct {
	Key        string       `json:"key"`    // stable, minted here, never worked out from the title or path (P3)
	Title      string       `json:"title"`  // for display only
	Method     string       `json:"method"` // from the methods vocabulary
	Form       string       `json:"form"`   // from the forms vocabulary
	Origins    []Origin     `json:"origins"`
	Changes    []Change     `json:"changes"`
	Detects    Detects      `json:"detects"`
	Artefacts  []string     `json:"artefacts"`
	Platforms  []string     `json:"platforms"`
	Logic      Logic        `json:"logic"`
	Enrichment []Enrichment `json:"enrichment"`
	// Status is never stored: it is worked out from the latest test results
	// (P13). The field exists only so that a stored one can be refused.
	Status string `json:"status,omitempty"`
}

// Tuning is one exclusion or threshold applied to a rule, a fact in its own
// right, with its reason and its evidence, never written over the rule's
// logic (P12).
type Tuning struct {
	Rule     string `json:"rule"` // a rule key
	Kind     string `json:"kind"` // from the tuning kinds vocabulary
	Value    string `json:"value"`
	Reason   string `json:"reason"`
	Evidence string `json:"evidence"`
	On       string `json:"on"` // YYYY-MM-DD
}

// checkRules holds every rule to the principles that bear on a rule's record:
// a stable key (P3), a home that names every origin and is kept once (P1), an
// origin whose terms allow it in (P2), organisation from closed vocabularies
// (P4), the source form kept unchanged (P5), no stored status (P13), and
// enrichment with its source (P14, P15).
//
// P10's conditions are checked as follows. That a rule parses is shown by its
// normal form: the translator refuses what it cannot put in whole, and a rule
// without a normal form is not held. That it names only known fields and has a
// mapping for at least one source is checked here, against the field set and
// the mapping declarations.
func (c Catalogue) checkRules(p *problems, v vocabIndex, fields map[string]Field) {
	srcs := make(map[string]*Source, len(c.Sources))
	for i := range c.Sources {
		srcs[c.Sources[i].Key] = &c.Sources[i]
	}
	keys := map[string]bool{}
	held := map[[2]string]string{}
	for i := range c.Rules {
		r := &c.Rules[i]
		where := "rule " + r.Key
		switch {
		case !keyPattern.MatchString(r.Key):
			where = fmt.Sprintf("rule #%d", i+1)
			p.addf("%s: key %q must be lowercase words joined by hyphens (P3)", where, r.Key)
		case keys[r.Key]:
			p.addf("%s: key is used twice (P3)", where)
		}
		keys[r.Key] = true
		if strings.TrimSpace(r.Title) == "" {
			p.addf("%s: title is empty", where)
		}
		if r.Status != "" {
			p.addf("%s: status is worked out from test results, never stored (P13)", where)
		}
		c.checkMethodAndForm(p, v, where, r)
		checkOrigins(p, srcs, held, where, r)
		for _, ch := range r.Changes {
			if _, err := time.Parse(time.DateOnly, ch.On); err != nil || strings.TrimSpace(ch.What) == "" || strings.TrimSpace(ch.Why) == "" {
				p.addf("%s: each change needs a date as YYYY-MM-DD, what was changed and why (P2)", where)
			}
		}
		checkDetects(p, v, where, r.Detects)
		checkTerms(p, where, "artefacts", r.Artefacts, v.artefacts, "none")
		if slices.Contains(r.Artefacts, "none") {
			p.addf("%s: a rule reads an artefact: none is not one", where)
		}
		checkTerms(p, where, "platforms", r.Platforms, v.platforms, "any")
		c.checkSourceForm(p, where, r.Logic.Source)
		c.checkNormal(p, v, fields, where, r)
		checkEnrichment(p, v, where, r.Enrichment)
	}
}

func (c Catalogue) checkMethodAndForm(p *problems, v vocabIndex, where string, r *Rule) {
	if _, ok := v.methods[r.Method]; !ok {
		p.addf("%s: method %q is not in the closed vocabulary (P4)", where, r.Method)
	}
	form, ok := v.forms[r.Form]
	if !ok {
		p.addf("%s: form %q is not in the closed vocabulary (P4)", where, r.Form)
		return
	}
	if r.Method == "signature" && form.Kind != "rule" {
		p.addf("%s: a signature rule is written in a rule form, and %q is a %s form", where, r.Form, form.Kind)
	}
}

func checkOrigins(p *problems, srcs map[string]*Source, held map[[2]string]string, where string, r *Rule) {
	if len(r.Origins) == 0 {
		p.addf("%s: no origin: a rule keeps its source, author, licence and upstream version (P2)", where)
	}
	for _, o := range r.Origins {
		at := fmt.Sprintf("%s, origin %s", where, o.Source)
		src, known := srcs[o.Source]
		switch {
		case !known:
			p.addf("%s: names a source that is not in the register (P2)", at)
		case src.Ingest.Mode != "candidate":
			p.addf("%s: the register has this source as %q, so none of its rules may be held here (P2)", at, src.Ingest.Mode)
		}
		for field, val := range map[string]string{"id": o.ID, "path": o.Path, "version": o.Version, "author": o.Author, "licence": o.Licence} {
			if strings.TrimSpace(val) == "" {
				p.addf("%s: %s is empty; say 'none' or 'unknown' when it is", at, field)
			}
		}
		if _, err := time.Parse(time.DateOnly, o.Retrieved); err != nil {
			p.addf("%s: retrieved %q is not a date as YYYY-MM-DD", at, o.Retrieved)
		}
		if o.ID == "" || o.ID == "none" {
			continue
		}
		id := [2]string{o.Source, o.ID}
		if other, dup := held[id]; dup {
			p.addf("%s: upstream id %s is already held by rule %s: one home for a rule (P1)", at, o.ID, other)
		}
		held[id] = r.Key
	}
}

func checkDetects(p *problems, v vocabIndex, where string, d Detects) {
	if len(d.Techniques) == 0 && len(d.Traces) == 0 {
		p.addf("%s: says nothing of what it detects: a technique or a trace is required (P4)", where)
	}
	seen := map[string]bool{}
	for _, t := range d.Techniques {
		if !techniquePattern.MatchString(t) {
			p.addf("%s: technique %q is not an ATT&CK id such as T1003 or T1003.001", where, t)
		}
		if seen[t] {
			p.addf("%s: technique %s is listed twice", where, t)
		}
		seen[t] = true
	}
	for _, t := range d.Traces {
		if _, ok := v.traces[t]; !ok {
			p.addf("%s: trace %q is not in the closed vocabulary (P4)", where, t)
		}
	}
}

// checkSourceForm checks that the rule's source form is a safe relative path,
// has a well-formed hash and, when the catalogue was loaded from a file
// system, is there and unchanged.
func (c Catalogue) checkSourceForm(p *problems, where string, f SourceForm) {
	if !fs.ValidPath(f.File) || f.File == "." {
		p.addf("%s: logic.source.file %q must be a relative path inside rules/", where, f.File)
		return
	}
	if !sha256Pattern.MatchString(f.SHA256) {
		p.addf("%s: logic.source.sha256 must be 64 lower-case hex digits", where)
		return
	}
	if c.fsys == nil {
		return
	}
	raw, err := fs.ReadFile(c.fsys, "rules/"+f.File)
	if err != nil {
		p.addf("%s: the source form %s is missing: it is kept unchanged beside the rule (P5)", where, f.File)
		return
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != f.SHA256 {
		p.addf("%s: the source form %s differs from its recorded hash: it must be kept unchanged (P5)", where, f.File)
	}
}

func checkEnrichment(p *problems, v vocabIndex, where string, list []Enrichment) {
	for _, e := range list {
		at := fmt.Sprintf("%s, enrichment %s", where, e.Field)
		if _, ok := v.enrichments[e.Field]; !ok {
			p.addf("%s: field is not in the closed vocabulary (P14)", at)
		}
		if strings.TrimSpace(e.Value) == "" {
			p.addf("%s: says nothing", at)
		}
		if _, ok := v.enrichmentSources[e.Source]; !ok {
			p.addf("%s: source %q is not upstream, maintainer or method (P15)", at, e.Source)
		}
		if (e.Source == "method") != (strings.TrimSpace(e.Method) != "") {
			p.addf("%s: a method is named if and only if the source is method (P15)", at)
		}
	}
}

// checkTuning holds tuning to P12: its own fact, about a rule that exists,
// with its reason and its evidence.
func (c Catalogue) checkTuning(p *problems, v vocabIndex) {
	rules := map[string]bool{}
	for i := range c.Rules {
		rules[c.Rules[i].Key] = true
	}
	for i := range c.Tuning {
		t := &c.Tuning[i]
		where := fmt.Sprintf("tuning #%d (rule %s)", i+1, t.Rule)
		if !rules[t.Rule] {
			p.addf("%s: names a rule that is not in the catalogue", where)
		}
		if _, ok := v.tuningKinds[t.Kind]; !ok {
			p.addf("%s: kind %q is not in the closed vocabulary (P12)", where, t.Kind)
		}
		for field, val := range map[string]string{"value": t.Value, "reason": t.Reason, "evidence": t.Evidence} {
			if strings.TrimSpace(val) == "" {
				p.addf("%s: %s is empty: tuning has a reason and the evidence for it (P12)", where, field)
			}
		}
		if _, err := time.Parse(time.DateOnly, t.On); err != nil {
			p.addf("%s: on %q is not a date as YYYY-MM-DD", where, t.On)
		}
	}
}
