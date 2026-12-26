// Package translate puts a rule from the form its source wrote it in into the
// normal form the catalogue holds (P5), completely or not at all.
//
// It is the only place that reads a source form. The scanner never imports it
// (a test in the root package holds it to that), so what the scanner reads is
// only the normal form (P16). A rule is translated whole or refused with the
// construct that does not fit named: a refusal is an answer, never a partial
// translation, because a rule half translated is a condition lost.
//
// Each translator then checks its own work against the source it was given:
// that every leaf, string or option of the source is in the result and the
// reverse. A failed check is a bug in the translator and is reported as one.
package translate

import (
	"fmt"

	"github.com/Get-Sybers/DeezzDetections/catalogue"
)

// Header is what a translator reads from a rule besides its logic: the facts
// the rule record keeps in its header and enrichment.
type Header struct {
	Title      string
	ID         string // the source's own identifier; empty if it has none
	Author     string // empty if the source names none
	Techniques []string
	Enrichment []catalogue.Enrichment // all from upstream
	Platforms  []string
	Artefacts  []string
}

// Result is a rule translated.
type Result struct {
	Normal catalogue.Normal
	Header Header
	// Source is the source form to keep unchanged beside the rule: the whole
	// file for a Sigma rule, the text of the one rule for YARA and Suricata.
	Source []byte
}

// Refusal says which construct of a source rule the subset does not hold.
type Refusal struct{ Construct string }

func (e *Refusal) Error() string { return "refused: " + e.Construct }

func refuse(format string, args ...any) error {
	return &Refusal{Construct: fmt.Sprintf(format, args...)}
}

// What the condition of one rule may ask for. Parentheses without an end fill
// the stack, which ends the process and cannot be caught, and a large selection
// named again and again fills the memory. A rule written to be read comes near
// neither.
const (
	maxNesting = 100     // parentheses inside one another
	maxTests   = 100_000 // tests, those of a selection counted at every mention
)

// lossError is returned when a translator's own check finds that its result
// does not match its source: a bug in the translator, not a property of the
// rule.
func lossError(format string, args ...any) error {
	return fmt.Errorf("translator lost something (a bug): "+format, args...)
}

// enrich adds an upstream enrichment unless its value is empty.
func enrich(list []catalogue.Enrichment, field, value string) []catalogue.Enrichment {
	if value == "" {
		return list
	}
	return append(list, catalogue.Enrichment{Field: field, Value: value, Source: "upstream"})
}

// addTechnique adds an ATT&CK technique id once, in upper case.
func addTechnique(list []string, id string) []string {
	for _, t := range list {
		if t == id {
			return list
		}
	}
	return append(list, id)
}
