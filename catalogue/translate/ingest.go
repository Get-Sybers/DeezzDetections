package translate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"regexp"
	"strings"

	"github.com/Get-Sybers/DeezzDetections/catalogue"
)

var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Picks is the record of what was chosen from one source: which rules, from
// which files. It is kept beside the rules (rules/picks/) so that the choice,
// like the rules, has an origin (P2) and the ingestion can be run again.
type Picks struct {
	Source         string `json:"source"`          // a key in the register
	Licence        string `json:"licence"`         // as the source states it
	FallbackAuthor string `json:"fallback_author"` // used where a rule names no author
	Picks          []Pick `json:"picks"`
}

// Pick is one rule to bring in.
type Pick struct {
	Form string `json:"form"`           // sigma, yara or suricata
	Path string `json:"path"`           // in the upstream repository
	Rule string `json:"rule,omitempty"` // yara: the rule's name
	SID  string `json:"sid,omitempty"`  // suricata: the rule's sid
}

// Ingested is a rule record and the source form to keep beside it.
type Ingested struct {
	Rule       catalogue.Rule
	SourceFile string // relative to rules/
	SourceText []byte
}

var extension = map[string]string{"sigma": ".yml", "yara": ".yar", "suricata": ".rules"}

// MintKey makes a rule's key from the source and the id the source gave it. It
// is worked out once, when the rule is brought in, and then stored: the key is
// never recomputed from the record, so it outlives a rename, a move and a
// retune of the rule (P3), and bringing the same rule in again gives the same
// key rather than a second record (P1).
func MintKey(source, id string) string {
	sum := sha256.Sum256([]byte(source + "\x00" + id))
	return "r-" + hex.EncodeToString(sum[:])[:16]
}

// Ingest translates every pick out of an upstream repository, pinned at a
// commit, into rule records. Each is translated whole or the whole ingestion
// stops with the refusal: nothing is brought in in part.
func Ingest(p Picks, repo fs.FS, commit, retrieved string, fields []catalogue.Field) ([]Ingested, error) {
	if !commitPattern.MatchString(commit) {
		return nil, fmt.Errorf("ingest: the commit %q is not a full 40-digit hash: a rule is taken from a pinned version", commit)
	}
	var out []Ingested
	for _, pick := range p.Picks {
		if !fs.ValidPath(pick.Path) || pick.Path == "." {
			return nil, fmt.Errorf("ingest: the path %q is not a relative path inside the repository", pick.Path)
		}
		ext, ok := extension[pick.Form]
		if !ok {
			return nil, fmt.Errorf("ingest: the form %q is not sigma, yara or suricata", pick.Form)
		}
		file, err := fs.ReadFile(repo, pick.Path)
		if err != nil {
			return nil, fmt.Errorf("ingest: %w", err)
		}
		res, err := translateOne(pick, file, fields)
		if err != nil {
			return nil, fmt.Errorf("ingest %s: %w", describe(pick), err)
		}
		if res.Header.ID == "" {
			return nil, fmt.Errorf("ingest %s: the source gives the rule no id to key it by", describe(pick))
		}
		author := res.Header.Author
		if author == "" {
			author = p.FallbackAuthor
		}
		key := MintKey(p.Source, res.Header.ID)
		sum := sha256.Sum256(res.Source)
		normal := res.Normal
		out = append(out, Ingested{
			Rule: catalogue.Rule{
				Key: key, Title: res.Header.Title, Method: "signature", Form: pick.Form,
				Origins: []catalogue.Origin{{
					Source: p.Source, ID: res.Header.ID, Path: pick.Path, Version: commit,
					Retrieved: retrieved, Author: author, Licence: p.Licence,
				}},
				Changes:    []catalogue.Change{},
				Detects:    catalogue.Detects{Techniques: res.Header.Techniques},
				Artefacts:  res.Header.Artefacts,
				Platforms:  res.Header.Platforms,
				Logic:      catalogue.Logic{Source: catalogue.SourceForm{File: "source/" + key + ext, SHA256: hex.EncodeToString(sum[:])}, Normal: &normal},
				Enrichment: nonNil(res.Header.Enrichment),
			},
			SourceFile: "source/" + key + ext,
			SourceText: res.Source,
		})
	}
	return out, nil
}

func nonNil(e []catalogue.Enrichment) []catalogue.Enrichment {
	if e == nil {
		return []catalogue.Enrichment{}
	}
	return e
}

func translateOne(p Pick, file []byte, fields []catalogue.Field) (Result, error) {
	switch p.Form {
	case "sigma":
		return Sigma(file, fields)
	case "yara":
		return YARA(file, p.Rule)
	default:
		return Suricata(file, p.SID)
	}
}

func describe(p Pick) string {
	switch {
	case p.Rule != "":
		return p.Path + " " + p.Rule
	case p.SID != "":
		return p.Path + " sid " + p.SID
	}
	return strings.TrimSpace(p.Path)
}
