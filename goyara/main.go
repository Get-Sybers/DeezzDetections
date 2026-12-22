// goyara — scan gomount's tar stream with compiled YARA rules.
//
// goyara is the FIRST CONSUMER of gomount (GoDFIR-toolz epic #30). gomount walks
// an NTFS disk image in-process and emits a TAR archive — one entry per regular
// file, entry name = the file's path, body = the file's bytes. goyara reads that
// tar on STDIN and scans each file with a compiled YARA ruleset, writing one JSON
// match record per rule hit. It does NO disk or NTFS parsing itself; gomount owns
// all of that. The orchestration is a plain pipe — no mount, no FUSE, no /dev/kvm:
//
//	gomount stream disk.E01 | goyara --rules /opt/dxdfir/yara-rules/detectraptor/detectraptor.yar
//
// Given files instead (file mode, files.go), goyara scans each file's own bytes
// and, when gomount's archive package opens it as an archive, every member of
// it, nested archives included, with nothing unpacked to disk:
//
//	goyara --rules rules.yar -- download.rar book.epub
//
// The scan itself is the core (scan.go): LoadRules compiles the ruleset once,
// or loads one compiled before (--compile-to saves it), ScanTarStream reads the
// tar entry-by-entry and ScanFiles each file, and both scan with libyara (cgo,
// github.com/hillu/go-yara/v4). This file is only the CLI over that core.
//
// Exit codes: 0 = everything scanned cleanly; 1 = fatal (bad rules, bad args,
// corrupt tar, output failure); 2 = finished but at least one file failed to
// read or scan, or, in file mode, a member or archive could not be inspected
// (those are logged on stderr or reported, the rest are still scanned).
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	yara "github.com/hillu/go-yara/v4"

	"github.com/Get-Sybers/gomount/archive"
)

// DefaultRulesPath is where the get-sybers/signatures image bakes the merged
// DetectRaptor ruleset (one detectraptor.yar covering the whole set).
const DefaultRulesPath = "/opt/dxdfir/yara-rules/detectraptor/detectraptor.yar"

func main() { os.Exit(run(os.Args[1:])) }

func run(argv []string) int {
	fs := flag.NewFlagSet("goyara", flag.ContinueOnError)
	fs.Usage = usage
	rulesPath := fs.String("rules", DefaultRulesPath, "compiled YARA ruleset to scan with")
	jsonOut := fs.String("json", "-", "write JSONL match records here; - is stdout")
	maxBytes := fs.Int64("max-bytes", DefaultMaxBytes, "per-file scan cap in bytes")
	compileTo := fs.String("compile-to", "", "save the compiled rules here and exit, scanning nothing")
	limits := archive.DefaultLimits
	fs.IntVar(&limits.Members, "max-members", limits.Members, "file mode: stop an archive after this many members, nested ones included")
	fs.Int64Var(&limits.Bytes, "max-unpacked", limits.Bytes, "file mode: stop an archive after unpacking this many bytes")
	fs.IntVar(&limits.Depth, "max-depth", limits.Depth, "file mode: open archives inside archives this deep (0 = none)")
	if err := fs.Parse(argv); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	files := fs.Args()
	if *compileTo != "" && len(files) != 0 {
		fmt.Fprintln(os.Stderr, "goyara: --compile-to scans nothing; it takes no files")
		return 1
	}
	if *maxBytes <= 0 {
		fmt.Fprintln(os.Stderr, "goyara: --max-bytes must be positive")
		return 1
	}
	if limits.Members < 1 || limits.Bytes < 1 || limits.Depth < 0 {
		fmt.Fprintln(os.Stderr, "goyara: --max-members and --max-unpacked must be positive, --max-depth not negative")
		return 1
	}

	rules, err := LoadRules(*rulesPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "goyara: %v\n", err)
		return 1
	}
	defer rules.Destroy() // free libyara resources on every exit path

	if *compileTo != "" {
		if err := rules.Save(*compileTo); err != nil {
			fmt.Fprintf(os.Stderr, "goyara: save compiled rules: %v\n", err)
			return 1
		}
		summary, _ := json.Marshal(struct {
			Rules int `json:"rules"`
		}{len(rules.GetRules())})
		fmt.Fprintln(os.Stderr, string(summary))
		return 0
	}

	out := os.Stdout
	if *jsonOut != "-" {
		f, err := os.Create(*jsonOut)
		if err != nil {
			fmt.Fprintf(os.Stderr, "goyara: %v\n", err)
			return 1
		}
		defer f.Close()
		out = f
	}
	bw := bufio.NewWriter(out)
	enc := json.NewEncoder(bw)

	if len(files) != 0 {
		return runFiles(rules, files, enc, bw, FileOptions{Options: Options{MaxBytes: *maxBytes, Source: "file"}, Limits: limits})
	}

	matches := 0
	emit := func(m match) error {
		matches++
		// gomount trims the leading slash from each entry name; restore it so a
		// record points at the volume-absolute path (/Windows/System32/x.dll).
		m.Target = "/" + strings.TrimPrefix(m.Target, "/")
		return enc.Encode(m)
	}

	scanned, errs, scanErr := ScanTarStream(rules, os.Stdin, emit, Options{MaxBytes: *maxBytes})
	flushErr := bw.Flush()
	if scanErr != nil {
		fmt.Fprintf(os.Stderr, "goyara: %v\n", scanErr)
		return 1
	}
	if flushErr != nil {
		fmt.Fprintf(os.Stderr, "goyara: write output: %v\n", flushErr)
		return 1
	}

	summary, _ := json.Marshal(struct {
		Rules        int `json:"rules"`
		FilesScanned int `json:"files_scanned"`
		Matches      int `json:"matches"`
		Errors       int `json:"errors"`
	}{len(rules.GetRules()), scanned, matches, errs})
	fmt.Fprintln(os.Stderr, string(summary))

	if errs > 0 {
		return 2
	}
	return 0
}

// runFiles is run for file mode: the same output, a summary that also counts
// members and what could not be inspected.
func runFiles(rules *yara.Rules, files []string, enc *json.Encoder, bw *bufio.Writer, opts FileOptions) int {
	matches := 0
	emit := func(r any) error {
		if _, ok := r.(match); ok {
			matches++
		}
		return enc.Encode(r)
	}
	t, scanErr := ScanFiles(rules, files, emit, opts)
	flushErr := bw.Flush()
	if scanErr != nil {
		fmt.Fprintf(os.Stderr, "goyara: %v\n", scanErr)
		return 1
	}
	if flushErr != nil {
		fmt.Fprintf(os.Stderr, "goyara: write output: %v\n", flushErr)
		return 1
	}
	summary, _ := json.Marshal(struct {
		Rules          int `json:"rules"`
		FilesScanned   int `json:"files_scanned"`
		MembersScanned int `json:"members_scanned"`
		MembersCapped  int `json:"members_capped"`
		Matches        int `json:"matches"`
		Uninspected    int `json:"uninspected"`
		Errors         int `json:"errors"`
	}{len(rules.GetRules()), t.Files, t.Members, t.Capped, matches, t.Uninspected, t.Errors})
	fmt.Fprintln(os.Stderr, string(summary))
	if t.Errors > 0 || t.Uninspected > 0 {
		return 2
	}
	return 0
}

func usage() {
	fmt.Fprint(os.Stderr, "goyara — scan gomount's tar stream on stdin, or files and the archives among them, with YARA rules\n\n"+
		"Reads a tar archive on STDIN (one entry per file, as `gomount stream` emits),\n"+
		"scans each file's bytes with the compiled rules, and writes one JSON match\n"+
		"record per rule hit. Does NO disk/NTFS parsing itself — gomount owns that.\n\n"+
		"  gomount stream <image> | goyara [--rules FILE] [--json OUT] [--max-bytes N]\n"+
		"  goyara [--rules FILE] [--json OUT] [--max-bytes N] [archive limits] [--] FILE...\n"+
		"  goyara [--rules FILE] --compile-to OUT\n\n"+
		"Given FILEs, each file's own bytes are scanned, then, when gomount opens it as an\n"+
		"archive (ZIP, RAR, 7z, tar, ISO, CAB, ...), every member, nested archives included;\n"+
		"what cannot be read is reported as a {\"kind\":\"uninspected\"} record.\n\n"+
		"  --rules FILE      YARA rules, source or compiled (default /opt/dxdfir/yara-rules/detectraptor/detectraptor.yar)\n"+
		"  --json OUT        write JSONL records here; - is stdout (default -)\n"+
		"  --max-bytes N     per-file (per-member, in file mode) scan cap in bytes (default 33554432)\n"+
		"  --compile-to OUT  save the compiled rules to OUT and exit\n"+
		"  --max-members N, --max-unpacked N, --max-depth N   bound the work of one archive\n\n"+
		"A one-line JSON summary is written to stderr. Exit 0 clean, 1 fatal (bad rules or\n"+
		"args), 2 finished with per-file errors or, in file mode, something uninspected.\n")
}
