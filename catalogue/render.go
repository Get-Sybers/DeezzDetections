package catalogue

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// doc is a Markdown document under construction.
type doc struct{ strings.Builder }

// row writes a row of a table; an empty cell is one space.
func (d *doc) row(cells ...string) {
	d.f("|")
	for _, cell := range cells {
		if cell != "" {
			d.f(" %s", cell)
		}
		d.f(" |")
	}
	d.f("\n")
}

func (d *doc) f(format string, args ...any) { fmt.Fprintf(&d.Builder, format, args...) }

// cell makes text safe inside a Markdown table cell: a pipe would end the cell,
// and so would an escaped one behind a backslash, a line break the row, and a
// less-than sign followed by a word would be read as an HTML tag and vanish, as
// artex-<role> would.
func cell(s string) string {
	return strings.NewReplacer(`\`, `\\`, "|", `\|`, "<", "&lt;", "\n", " ", "\r", " ").Replace(s)
}

// Markdown renders the catalogue as docs/resources.md: every resource
// categorised, every principle with the resources that bear on it, and the
// matrix of both, from the data alone and in a fixed order, so that the same
// data always gives the same document.
func (c Catalogue) Markdown() string {
	var d doc
	c.writeHeader(&d)
	c.writeCategories(&d)
	c.writeInventories(&d)
	c.writePrinciples(&d)
	c.writeMatrix(&d)
	c.writeNotRead(&d)
	c.writeRules(&d)
	return d.String()
}

func (c Catalogue) writeHeader(d *doc) {
	state := map[string]int{}
	for i := range c.Sources {
		state[c.Sources[i].Checked.State]++
	}
	status := map[string]int{}
	for i := range c.Ledger {
		status[c.Ledger[i].Status]++
	}
	assignments := 0
	for i := range c.Sources {
		assignments += len(c.Sources[i].Principles)
	}
	d.f("# Resources and where they fit\n\n")
	d.f("Generated from [`catalogue/`](../catalogue/) by `go test ./catalogue -run TestResourcesDoc -update`. Edit the data, never this file: a test fails when the two differ.\n\n")
	d.f("**The intake.** ")
	for i, in := range c.Intake {
		if i > 0 {
			d.f("; ")
		}
		n, u := countDistinct(in.URLs)
		d.f("`%s` holds %d URLs (%d distinct)", in.Name, n, u)
	}
	d.f(". The register holds them as **%d resources**: a URL sits in one entry only, and a resource reached by two URLs, or listed twice, is one entry that names them all (P1).\n\n", len(c.Sources))
	d.f("**Reading.** %d resources were read in full and %d in part; %d were not read but are described elsewhere, and %d could not be identified at all (the last three groups are listed in [Not read](#5-not-read)).\n\n", state["read"], state["partial"], state["described"], state["unread"])
	d.f("**Rules.** %d held, and %d tuning facts. ", len(c.Rules), len(c.Tuning))
	if len(c.Rules) == 0 {
		d.f("None yet: a rule enters only when it is valid (P10), and the normal form and field set its last three conditions need are not defined.\n\n")
	} else {
		d.f("See [Rules](#6-rules).\n\n")
	}
	d.f("**Principles.** %d, each accounted for: %d stated, %d begun, %d held; %d assignments of resources to principles.\n\n", len(c.Ledger), status["stated"], status["begun"], status["held"], assignments)
	d.f("**Checks the gate runs on this data.** No resource without a principle (%s). No principle without a resource or a stated gap (%s). Every intake URL held once. The ledger matches PRINCIPLES.md.\n\n", noneOr(c.SourcesWithoutPrinciple()), noneOr(c.PrinciplesWithoutSource()))
	d.f("Resources are grouped by **role**, a closed vocabulary (P4). Where a resource's page was not read, its role rests on descriptions of it elsewhere, or is `unclassified` when there are none, and every claim made for it starts \"Provisional\".\n\n")
}

func noneOr(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

func countDistinct(urls []string) (total, distinct int) {
	seen := map[string]bool{}
	for _, u := range urls {
		seen[u] = true
	}
	return len(urls), len(seen)
}

// sourcesByRole returns the sources of one role, ordered by key.
func (c Catalogue) sourcesByRole(role string) []*Source {
	var out []*Source
	for i := range c.Sources {
		if c.Sources[i].Role == role {
			out = append(out, &c.Sources[i])
		}
	}
	slices.SortFunc(out, func(a, b *Source) int { return cmp.Compare(a.Key, b.Key) })
	return out
}

// licenceCell shows the class and, unless it only repeats the class, the name.
func licenceCell(l Licence) string {
	if strings.EqualFold(strings.ReplaceAll(l.Name, " ", "-"), l.Class) {
		return l.Class
	}
	return l.Class + ": " + cell(l.Name)
}

func resourceCell(s *Source) string {
	var b strings.Builder
	for i, u := range s.URLs {
		switch i {
		case 0:
			fmt.Fprintf(&b, "[%s](%s)", cell(s.Name), u)
		default:
			fmt.Fprintf(&b, " · [url %d](%s)", i+1, u)
		}
	}
	fmt.Fprintf(&b, "<br>`%s`", s.Key)
	return b.String()
}

func (c Catalogue) writeCategories(d *doc) {
	d.f("## 1. The resources, by role\n\n")
	d.f("| Role | What it is | Resources |\n| --- | --- | --- |\n")
	for _, r := range c.Vocab.Roles {
		d.f("| `%s` | %s | %d |\n", r.Term, cell(r.Means), len(c.sourcesByRole(r.Term)))
	}
	d.f("\n")
	for _, r := range c.Vocab.Roles {
		members := c.sourcesByRole(r.Term)
		d.f("### `%s` (%d)\n\n", r.Term, len(members))
		if len(members) == 0 {
			d.f("None.\n\n")
			continue
		}
		d.f("| Resource | Forms | Platforms | Licence | Ingest | Read |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, s := range members {
			d.f("| %s | %s | %s | %s | `%s` | `%s` |\n", resourceCell(s),
				cell(strings.Join(s.Forms, ", ")), cell(strings.Join(s.Platforms, ", ")),
				licenceCell(s.Licence), s.Ingest.Mode, s.Checked.State)
		}
		d.f("\n")
	}
}

// keysByTerm maps each term to the keys of the sources that name it in the
// field pick returns.
func (c Catalogue) keysByTerm(pick func(*Source) []string) map[string][]string {
	out := map[string][]string{}
	for i := range c.Sources {
		for _, t := range pick(&c.Sources[i]) {
			out[t] = append(out[t], c.Sources[i].Key)
		}
	}
	return out
}

func (c Catalogue) writeInventories(d *doc) {
	d.f("## 2. What the categories add up to\n\n")
	d.f("The sums the open decisions in PRINCIPLES.md turn on, computed from the register.\n\n")

	d.f("### Forms (P5: the n in n + m)\n\n")
	d.f("| Form | Kind | Runs over | Resources |\n| --- | --- | --- | --- |\n")
	forms := c.keysByTerm(func(s *Source) []string { return s.Forms })
	overCount := map[string]int{}
	for _, t := range c.Vocab.Forms {
		if len(forms[t.Term]) == 0 {
			continue
		}
		d.f("| `%s` | %s | %s | %d |\n", t.Term, t.Kind, dash(t.Over), len(forms[t.Term]))
		if t.Kind == "rule" {
			overCount[t.Over]++
		}
	}
	d.f("\nRule forms in use, by what they run over: %d over records, %d over bytes, %d over packets. P5's doubt is whether these kinds share one normal form or each has its own.\n\n",
		overCount["records"], overCount["bytes"], overCount["packets"])

	d.f("### Platforms and artefacts (P4, P6, P7)\n\n")
	d.f("| Platform | Resources | | Artefact | Resources |\n| --- | --- | --- | --- | --- |\n")
	plat := c.keysByTerm(func(s *Source) []string { return s.Platforms })
	art := c.keysByTerm(func(s *Source) []string { return s.Artefacts })
	for i := range max(len(c.Vocab.Platforms), len(c.Vocab.Artefacts)) {
		var pt, pn, at, an string
		if i < len(c.Vocab.Platforms) {
			t := c.Vocab.Platforms[i].Term
			pt, pn = "`"+t+"`", fmt.Sprint(len(plat[t]))
		}
		if i < len(c.Vocab.Artefacts) {
			t := c.Vocab.Artefacts[i].Term
			at, an = "`"+t+"`", fmt.Sprint(len(art[t]))
		}
		d.row(pt, pn, "", at, an)
	}

	d.f("\n### Licence classes and what may be done with a resource (P2)\n\n")
	d.f("| Licence class | Candidate | Fetch only | Reference | None | Blocked |\n| --- | --- | --- | --- | --- | --- |\n")
	for _, l := range c.Vocab.Licences {
		n := map[string]int{}
		for i := range c.Sources {
			if c.Sources[i].Licence.Class == l.Term {
				n[c.Sources[i].Ingest.Mode]++
			}
		}
		d.f("| `%s` | %d | %d | %d | %d | %d |\n", l.Term, n["candidate"], n["fetch-only"], n["reference"], n["none"], n["blocked"])
	}
	d.f("\nIngest postures are provisional, pending the maintainer's licence review: `candidate` may be brought in as rules once validated, `fetch-only` is fetched for use and never stored here, `blocked` waits on the blocker named in its entry, `reference` and `none` bring nothing in as rules.\n\n")
}

func dash(s string) string {
	if s == "" {
		return "–"
	}
	return s
}

// assignment is one placement of a source within a principle.
type assignment struct {
	source *Source
	Assignment
}

func (c Catalogue) assignmentsFor(id string) []assignment {
	var out []assignment
	for i := range c.Sources {
		for _, a := range c.Sources[i].Principles {
			if a.Principle == id {
				out = append(out, assignment{&c.Sources[i], a})
			}
		}
	}
	order := map[string]int{}
	for i, r := range c.Vocab.Relations {
		order[r.Term] = i
	}
	slices.SortFunc(out, func(a, b assignment) int {
		return cmp.Or(cmp.Compare(order[a.Relation], order[b.Relation]), cmp.Compare(a.source.Key, b.source.Key))
	})
	return out
}

func (c Catalogue) writePrinciples(d *doc) {
	d.f("## 3. Where each principle is met\n\n")
	d.f("Status: **stated** is written down and nothing enforces it; **begun** means something enforces part of it, none of it yet on rules; **held** means a named test enforces it as written. Relations: *input* the principle acts on the resource; *precedent* someone already does it; *challenge* bears on its wrong-if or doubt; *sample* test material; *aid* a tool or map that helps.\n\n")
	section := ""
	for i := range c.Ledger {
		l := &c.Ledger[i]
		if l.Section != section {
			section = l.Section
			d.f("### %s\n\n", section)
		}
		rows := c.assignmentsFor(l.ID)
		prov := 0
		for _, r := range rows {
			if notRead(r.source.Checked.State) {
				prov++
			}
		}
		d.f("#### %s. %s: %s\n\n", l.ID, l.Title, l.Status)
		d.f("**Build.** %s\n\n**Next.** %s\n\n", l.Build, l.Next)
		if l.Gap != "" {
			d.f("**Gap.** %s\n\n", l.Gap)
		}
		d.f("%d resources (%d provisional).\n\n", len(rows), prov)
		if len(rows) == 0 {
			continue
		}
		d.f("| Relation | Resource | Why |\n| --- | --- | --- |\n")
		for _, r := range rows {
			d.f("| %s | %s | %s |\n", r.Relation, resourceName(r.source), cell(r.Why))
		}
		d.f("\n")
	}
}

func resourceName(s *Source) string {
	return fmt.Sprintf("%s<br>`%s`", cell(s.Name), s.Key)
}

func (c Catalogue) writeMatrix(d *doc) {
	d.f("## 4. Where each resource fits\n\n")
	var legend []string
	for _, r := range c.Vocab.Relations {
		legend = append(legend, fmt.Sprintf("**%s** %s", strings.ToUpper(r.Term[:1]), r.Term))
	}
	d.f("%s; lower case marks a provisional claim about a resource whose page was not read. %s\n\n", strings.Join(legend, ", "), c.coverageSentence())
	d.f("| Resource |")
	sep := "| --- |"
	for i := range c.Ledger {
		d.f(" %s |", c.Ledger[i].ID)
		sep += " --- |"
	}
	d.f("\n%s\n", sep)
	all := slices.Clone(c.Sources)
	roleOrder := map[string]int{}
	for i, r := range c.Vocab.Roles {
		roleOrder[r.Term] = i
	}
	slices.SortFunc(all, func(a, b Source) int {
		return cmp.Or(cmp.Compare(roleOrder[a.Role], roleOrder[b.Role]), cmp.Compare(a.Key, b.Key))
	})
	for i := range all {
		s := &all[i]
		cells := []string{"`" + s.Key + "`"}
		for j := range c.Ledger {
			cells = append(cells, matrixMark(s, c.Ledger[j].ID))
		}
		d.row(cells...)
	}
	d.f("\n")
}

// coverageSentence says, from the data, whether every row and every column of
// the matrix has a mark: no resource left behind, no principle ignored.
func (c Catalogue) coverageSentence() string {
	bare := c.SourcesWithoutPrinciple()
	var empty []string
	for i := range c.Ledger {
		if len(c.assignmentsFor(c.Ledger[i].ID)) == 0 {
			empty = append(empty, c.Ledger[i].ID)
		}
	}
	rows := "Every row has a mark, so no resource is left behind."
	if len(bare) > 0 {
		rows = "Resources with no mark: " + strings.Join(bare, ", ") + "."
	}
	cols := "Every column has a mark, so no principle is ignored."
	if len(empty) > 0 {
		cols = "Principles with no resource, each accounted for by a stated gap in the ledger: " + strings.Join(empty, ", ") + "."
	}
	return rows + " " + cols
}

// matrixMark is the letters of the relations a source has to a principle.
func matrixMark(s *Source, id string) string {
	var marks []string
	for _, a := range s.Principles {
		if a.Principle != id || a.Relation == "" {
			continue
		}
		m := strings.ToUpper(a.Relation[:1])
		if notRead(s.Checked.State) {
			m = strings.ToLower(m)
		}
		marks = append(marks, m)
	}
	slices.Sort(marks)
	return strings.Join(marks, "")
}

func (c Catalogue) writeNotRead(d *doc) {
	d.f("## 5. Not read\n\n")
	d.f("A resource that was not read, or read in part, is kept out of the catalogue and listed here with what was not checked (P19). A described resource is known only from what others say of it, and every claim about it starts \"Provisional\"; an unclassified one is claimed to be nothing.\n\n")
	var rows []*Source
	for i := range c.Sources {
		if c.Sources[i].Checked.State != "read" {
			rows = append(rows, &c.Sources[i])
		}
	}
	order := map[string]int{}
	for i, t := range c.Vocab.States {
		order[t.Term] = i
	}
	slices.SortFunc(rows, func(a, b *Source) int {
		return cmp.Or(cmp.Compare(order[a.Checked.State], order[b.Checked.State]), cmp.Compare(a.Key, b.Key))
	})
	if len(rows) == 0 {
		d.f("None.\n")
		return
	}
	d.f("| Resource | Read | How it was checked | Not checked |\n| --- | --- | --- | --- |\n")
	for _, s := range rows {
		d.f("| %s | `%s` | %s | %s |\n", resourceCell(s), s.Checked.State, cell(s.Checked.By), cell(strings.Join(s.Checked.Gaps, "; ")))
	}
}

func (c Catalogue) writeRules(d *doc) {
	if len(c.Rules) == 0 {
		return
	}
	d.f("\n## 6. Rules\n\nA rule over records runs on a shape of source record only if the shape maps every field the rule names (P8); the shapes it cannot run on are reported as not run, with the reason (P19), and absence of a hit there is not evidence.\n\n| Rule | Method | Form | Origins | Detects | Runs on |\n| --- | --- | --- | --- | --- | --- |\n")
	rules := slices.Clone(c.Rules)
	slices.SortFunc(rules, func(a, b Rule) int { return cmp.Compare(a.Key, b.Key) })
	for i := range rules {
		r := &rules[i]
		var origins []string
		for _, o := range r.Origins {
			origins = append(origins, o.Source+" "+o.ID)
		}
		d.f("| %s<br>`%s` | %s | %s | %s | %s | %s |\n", cell(r.Title), r.Key, r.Method, r.Form,
			cell(strings.Join(origins, "; ")), cell(strings.Join(append(slices.Clone(r.Detects.Techniques), r.Detects.Traces...), ", ")),
			cell(c.runsOn(r)))
	}
}

// runsOn says where a rule can run: for a rule over records, the shapes of
// record that map every field it names.
func (c Catalogue) runsOn(r *Rule) string {
	n := r.Logic.Normal
	switch {
	case n == nil:
		return "nowhere: no normal form"
	case n.Over == "bytes":
		return "file contents"
	case n.Over == "packets":
		return "network captures"
	}
	var shapes []string
	for _, cv := range c.Coverage(r) {
		if cv.Runs {
			shapes = append(shapes, cv.Shape)
		}
	}
	if len(shapes) == 0 {
		return "nowhere"
	}
	return strings.Join(shapes, ", ")
}
