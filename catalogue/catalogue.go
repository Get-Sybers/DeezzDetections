// Package catalogue is the first layer of the DeezzDetections catalogue: the
// register of upstream sources, the closed vocabularies that organise it, and
// the ledger that accounts for every principle in PRINCIPLES.md.
//
// No rule is held yet. What is held is the ground the first rule will stand
// on: where each upstream resource came from and under what terms (P2), how it
// is organised (P4), what may be done with it, and where it bears on each
// principle, so that no resource is left behind and no principle ignored.
//
// The data (vocab.json, sources.json, principles.json and the intake lists)
// is embedded in the binary, so it travels with the scanner and loads with no
// file and no network (P20). [Catalogue.Problems] checks the data against
// itself, [Catalogue.ProblemsAgainst] against PRINCIPLES.md, and
// [Catalogue.Markdown] renders docs/resources.md from it, so that the
// document cannot drift from the data.
package catalogue

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
)

//go:embed vocab.json sources.json principles.json fields.json mappings.json intake rules tuning
var files embed.FS

// Term is one member of a closed vocabulary (P4).
type Term struct {
	Term   string   `json:"term"`
	Means  string   `json:"means"`
	Kind   string   `json:"kind,omitempty"`   // forms only: rule, program, data or config
	Over   string   `json:"over,omitempty"`   // rule forms only: records, bytes or packets
	Ingest []string `json:"ingest,omitempty"` // roles and licence classes only: the ingest postures allowed
}

// Vocab holds every closed vocabulary the register's fields draw from.
type Vocab struct {
	Roles     []Term `json:"roles"`
	Forms     []Term `json:"forms"`
	Platforms []Term `json:"platforms"`
	Artefacts []Term `json:"artefacts"`
	Licences  []Term `json:"licences"`
	Ingest    []Term `json:"ingest"`
	Relations []Term `json:"relations"`
	States    []Term `json:"states"`
	Statuses  []Term `json:"statuses"`

	// for the rule record
	Methods           []Term `json:"methods"`
	Traces            []Term `json:"traces"`
	Enrichments       []Term `json:"enrichments"`
	EnrichmentSources []Term `json:"enrichment_sources"`
	TuningKinds       []Term `json:"tuning_kinds"`

	// for the normal form
	Classes       []Term `json:"classes"`
	NotRunReasons []Term `json:"not_run_reasons"`
}

// Licence is the terms a source is under, as read.
type Licence struct {
	Name  string `json:"name"`  // as shown by the source, or "unverified"
	Class string `json:"class"` // from the licences vocabulary
	Note  string `json:"note"`  // what the terms require or forbid; required unless permissive
}

// Ingest is what the project may do with a source.
type Ingest struct {
	Mode string `json:"mode"` // from the ingest vocabulary
	Note string `json:"note"` // the reason; required for blocked and fetch-only
}

// Check records how the facts about a source were established (P2, P15).
type Check struct {
	State string   `json:"state"` // read, partial, described or unread
	On    string   `json:"on"`    // YYYY-MM-DD
	By    string   `json:"by"`    // the method
	Gaps  []string `json:"gaps"`  // what was not checked; required unless the state is read
}

// Assignment places a source within one principle.
type Assignment struct {
	Principle string `json:"principle"` // a ledger id, such as P4
	Relation  string `json:"relation"`  // from the relations vocabulary
	Why       string `json:"why"`       // one sentence; starts "Provisional" if and only if the source was not read
}

// Source is one upstream resource: a rule corpus, a tool, a map, a catalogue.
type Source struct {
	Key        string       `json:"key"`  // stable, stored, never worked out from the name or URL (P3)
	Name       string       `json:"name"` // for display only
	URLs       []string     `json:"urls"` // every URL that reaches this resource; each URL is in one source only (P1)
	Summary    string       `json:"summary"`
	Role       string       `json:"role"`
	Forms      []string     `json:"forms"`
	Platforms  []string     `json:"platforms"`
	Artefacts  []string     `json:"artefacts"`
	Licence    Licence      `json:"licence"`
	Ingest     Ingest       `json:"ingest"`
	Size       string       `json:"size"`
	Activity   string       `json:"activity"`
	Offline    string       `json:"offline"` // how to get it with no network; "unknown" if not known (P20)
	Checked    Check        `json:"checked"`
	Principles []Assignment `json:"principles"`
}

// Principle is the ledger's account of one principle in PRINCIPLES.md.
type Principle struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`   // as PRINCIPLES.md words it, without the final full stop
	Section string   `json:"section"` // the second-level heading it sits under
	Status  string   `json:"status"`  // stated, begun or held
	Build   string   `json:"build"`   // what exists for it now
	Next    string   `json:"next"`    // the next step
	Gap     string   `json:"gap,omitempty"`
	HeldBy  []string `json:"held_by,omitempty"` // the tests that enforce it; only with status held
}

// Intake is a list of resources as it was handed over, kept verbatim as
// provenance: the register must hold every URL in it exactly once.
type Intake struct {
	Name string   // the file's name under intake/
	Note []string // its comment lines: where the list came from
	URLs []string // one per non-comment line, repeats kept
}

// Catalogue is everything the package holds.
type Catalogue struct {
	Vocab    Vocab
	Sources  []Source
	Ledger   []Principle
	Intake   []Intake
	Fields   []Field   // the normal record fields (P6)
	Mappings []Mapping // how each shape of source record carries them (P8)
	Rules    []Rule    // one file each under rules/; none yet
	Tuning   []Tuning  // one file each under tuning/; none yet

	// fsys is where it was loaded from, so that the source forms kept beside
	// the rules can be checked; nil for a catalogue built in code.
	fsys fs.FS
}

// notRead reports whether the page of a source was never read: it is known
// from descriptions of it elsewhere (state described), or not at all (unread).
func notRead(state string) bool { return state == "described" || state == "unread" }

// Embedded loads the catalogue compiled into the binary.
func Embedded() (Catalogue, error) { return Load(files) }

// Load reads a catalogue from fsys: vocab.json, sources.json, principles.json,
// fields.json, mappings.json, the *.txt files under intake/, and the *.json files under rules/ and
// tuning/ (one record each; a missing directory means none). Unknown fields
// are an error, so a misspelt field cannot pass as an empty one.
func Load(fsys fs.FS) (Catalogue, error) {
	c := Catalogue{fsys: fsys}
	for _, f := range []struct {
		name string
		into any
	}{
		{"vocab.json", &c.Vocab},
		{"sources.json", &c.Sources},
		{"principles.json", &c.Ledger},
		{"fields.json", &c.Fields},
		{"mappings.json", &c.Mappings},
	} {
		if err := readJSON(fsys, f.name, f.into); err != nil {
			return Catalogue{}, err
		}
	}
	entries, err := fs.ReadDir(fsys, "intake")
	if err != nil {
		return Catalogue{}, fmt.Errorf("catalogue: read intake: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".txt") {
			continue
		}
		raw, readErr := fs.ReadFile(fsys, "intake/"+e.Name())
		if readErr != nil {
			return Catalogue{}, fmt.Errorf("catalogue: read intake/%s: %w", e.Name(), readErr)
		}
		c.Intake = append(c.Intake, parseIntake(e.Name(), string(raw)))
	}
	if c.Rules, err = loadDir[Rule](fsys, "rules"); err != nil {
		return Catalogue{}, err
	}
	if c.Tuning, err = loadDir[Tuning](fsys, "tuning"); err != nil {
		return Catalogue{}, err
	}
	return c, nil
}

// loadDir reads every *.json file directly under dir as one record each, in
// file-name order. Sub-directories (such as rules/source/) and other files
// are not records.
func loadDir[T any](fsys fs.FS, dir string) ([]T, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("catalogue: read %s: %w", dir, err)
	}
	var out []T
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		var v T
		if err := readJSON(fsys, dir+"/"+e.Name(), &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func readJSON(fsys fs.FS, name string, into any) error {
	raw, err := fs.ReadFile(fsys, name)
	if err != nil {
		return fmt.Errorf("catalogue: read %s: %w", name, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if decErr := dec.Decode(into); decErr != nil {
		return fmt.Errorf("catalogue: parse %s: %w", name, decErr)
	}
	if _, tokErr := dec.Token(); !errors.Is(tokErr, io.EOF) {
		return fmt.Errorf("catalogue: parse %s: data after the JSON value", name)
	}
	return nil
}

// parseIntake splits a list into its comment lines and its URLs. Blank lines
// are dropped; a repeated URL is kept.
func parseIntake(name, text string) Intake {
	in := Intake{Name: name}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case strings.HasPrefix(line, "#"):
			in.Note = append(in.Note, strings.TrimSpace(strings.TrimPrefix(line, "#")))
		default:
			in.URLs = append(in.URLs, line)
		}
	}
	return in
}
