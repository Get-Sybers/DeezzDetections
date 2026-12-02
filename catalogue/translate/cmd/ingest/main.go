// ingest brings rules from an upstream repository into the catalogue, as the
// picks file says, translating each into the normal form and writing it with
// its source form beside it. It then checks the whole catalogue as it now
// stands and exits non-zero if anything is wrong.
//
//	go run ./catalogue/translate/cmd/ingest \
//	    -picks catalogue/rules/picks/agentic-attack-detections.json \
//	    -repo /path/to/the/clone -commit <40-digit hash> -retrieved 2026-12-02
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Get-Sybers/DeezzDetections/catalogue"
	"github.com/Get-Sybers/DeezzDetections/catalogue/translate"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ingest:", err)
		os.Exit(1)
	}
}

func run() error {
	picksPath := flag.String("picks", "", "the picks file")
	repo := flag.String("repo", "", "a checkout of the upstream repository")
	commit := flag.String("commit", "", "the 40-digit commit the checkout is at")
	retrieved := flag.String("retrieved", "", "the date, as YYYY-MM-DD")
	dir := flag.String("catalogue", "catalogue", "the catalogue directory to write into")
	flag.Parse()
	if *picksPath == "" || *repo == "" || *commit == "" || *retrieved == "" {
		return fmt.Errorf("-picks, -repo, -commit and -retrieved are all required")
	}
	raw, err := os.ReadFile(*picksPath)
	if err != nil {
		return err
	}
	var picks translate.Picks
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&picks); err != nil {
		return fmt.Errorf("%s: %w", *picksPath, err)
	}
	here, err := catalogue.Load(os.DirFS(*dir))
	if err != nil {
		return err
	}
	rules, err := translate.Ingest(picks, os.DirFS(*repo), *commit, *retrieved, here.Fields)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if err := write(filepath.Join(*dir, "rules", r.SourceFile), r.SourceText); err != nil {
			return err
		}
		b, err := json.MarshalIndent(r.Rule, "", "  ")
		if err != nil {
			return err
		}
		if err := write(filepath.Join(*dir, "rules", r.Rule.Key+".json"), append(b, '\n')); err != nil {
			return err
		}
		fmt.Printf("%s  %-8s %s\n", r.Rule.Key, r.Rule.Form, r.Rule.Title)
	}
	after, err := catalogue.Load(os.DirFS(*dir))
	if err != nil {
		return err
	}
	if problems := after.Problems(); len(problems) > 0 {
		return fmt.Errorf("the catalogue has %d problem(s) now:\n  %s", len(problems), strings.Join(problems, "\n  "))
	}
	fmt.Printf("%d rules written; the catalogue has no problems\n", len(rules))
	return nil
}

func write(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}
