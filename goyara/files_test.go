package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// zipEntry is one member of a test archive.
type zipEntry struct {
	name   string
	body   []byte
	method uint16
	flags  uint16
}

// makeZip builds a ZIP of entries, in order.
func makeZip(t *testing.T, entries ...zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: e.method, Flags: e.flags})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeFile(t *testing.T, dir, name string, body []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// scanPaths runs ScanFiles over paths and returns the match targets, the
// uninspected records and the tally.
func scanPaths(t *testing.T, paths ...string) (hits []string, unins []uninspected, tally fileTally) {
	t.Helper()
	rules, err := LoadRules(writeRuleset(t))
	if err != nil {
		t.Fatal(err)
	}
	defer rules.Destroy()
	tally, err = ScanFiles(rules, paths, func(r any) error {
		switch r := r.(type) {
		case match:
			if r.Source != "file" {
				t.Errorf("source = %q, want file", r.Source)
			}
			hits = append(hits, r.Target)
		case uninspected:
			unins = append(unins, r)
		default:
			t.Fatalf("unexpected record %T", r)
		}
		return nil
	}, FileOptions{Options: Options{Source: "file"}})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(hits)
	return hits, unins, tally
}

var filler = bytes.Repeat([]byte("plain text that matches nothing. "), 64)

// A stored member's bytes sit in the file as they are: the whole-file scan and
// the member scan both find the marker, the member under file!/path.
func TestScanFilesStoredMember(t *testing.T) {
	dir := t.TempDir()
	zp := writeFile(t, dir, "a.zip", makeZip(t,
		zipEntry{name: "docs/hit.txt", body: []byte("x " + marker + " y"), method: zip.Store},
		zipEntry{name: "clean.txt", body: filler, method: zip.Store},
	))
	hits, unins, tally := scanPaths(t, zp)
	want := []string{zp, zp + "!/docs/hit.txt"}
	if !slices.Equal(hits, want) {
		t.Fatalf("hits = %q, want %q", hits, want)
	}
	if len(unins) != 0 || tally.Uninspected != 0 {
		t.Fatalf("nothing should be uninspected: %+v", unins)
	}
	if tally.Files != 1 || tally.Members != 2 {
		t.Fatalf("tally = %+v, want 1 file and 2 members", tally)
	}
}

// Compressed, the marker is not in the file's bytes: only reading the member
// out finds it. That is the point of the member scan.
func TestScanFilesCompressedMember(t *testing.T) {
	dir := t.TempDir()
	body := append(append(append([]byte{}, filler...), []byte(marker)...), filler...)
	zp := writeFile(t, dir, "a.zip", makeZip(t, zipEntry{name: "hit.txt", body: body, method: zip.Deflate}))
	raw, _ := os.ReadFile(zp)
	if bytes.Contains(raw, []byte(marker)) {
		t.Fatal("setup: the marker must not survive compression")
	}
	hits, _, _ := scanPaths(t, zp)
	if want := []string{zp + "!/hit.txt"}; !slices.Equal(hits, want) {
		t.Fatalf("hits = %q, want %q", hits, want)
	}
}

// An archive inside an archive is opened in turn, from the bytes the decoder
// gives, and its members are named beneath it.
func TestScanFilesNestedArchive(t *testing.T) {
	dir := t.TempDir()
	inner := makeZip(t, zipEntry{name: "deep/hit.txt", body: append([]byte(marker), filler...), method: zip.Deflate})
	zp := writeFile(t, dir, "outer.zip", makeZip(t,
		zipEntry{name: "readme.txt", body: filler, method: zip.Deflate},
		zipEntry{name: "inner.zip", body: inner, method: zip.Deflate},
	))
	hits, unins, _ := scanPaths(t, zp)
	if want := []string{zp + "!/inner.zip!/deep/hit.txt"}; !slices.Equal(hits, want) {
		t.Fatalf("hits = %q, want %q", hits, want)
	}
	if len(unins) != 0 {
		t.Fatalf("nothing should be uninspected: %+v", unins)
	}
}

// An encrypted member has no bytes to scan: it is reported, not passed as clean.
func TestScanFilesEncryptedMember(t *testing.T) {
	dir := t.TempDir()
	zp := writeFile(t, dir, "locked.zip", makeZip(t,
		zipEntry{name: "readme.txt", body: filler, method: zip.Store},
		zipEntry{name: "payload.bin", body: filler, method: zip.Store, flags: 0x1},
	))
	_, unins, tally := scanPaths(t, zp)
	if len(unins) != 1 || unins[0].Outcome != "encrypted" || unins[0].Target != zp+"!/payload.bin" || unins[0].Kind != "uninspected" {
		t.Fatalf("uninspected = %+v, want one encrypted record for payload.bin", unins)
	}
	if tally.Uninspected != 1 {
		t.Fatalf("tally = %+v, want 1 uninspected", tally)
	}
}

// A truncated archive does not read whole, and says so.
func TestScanFilesTruncatedArchive(t *testing.T) {
	dir := t.TempDir()
	whole := makeZip(t, zipEntry{name: "big.txt", body: bytes.Repeat(filler, 8), method: zip.Store})
	zp := writeFile(t, dir, "cut.zip", whole[:len(whole)/2])
	_, unins, tally := scanPaths(t, zp)
	if len(unins) == 0 || tally.Uninspected == 0 {
		t.Fatalf("a truncated archive must be reported, got %+v", unins)
	}
	for _, u := range unins {
		if u.Outcome == "" || !strings.HasPrefix(u.Target, zp) {
			t.Fatalf("bad record %+v", u)
		}
	}
}

// A file that is no archive has its own bytes scanned, and nothing more.
func TestScanFilesPlainFile(t *testing.T) {
	dir := t.TempDir()
	hit := writeFile(t, dir, "hit.txt", []byte("a "+marker))
	miss := writeFile(t, dir, "miss.txt", filler)
	hits, unins, tally := scanPaths(t, hit, miss)
	if want := []string{hit}; !slices.Equal(hits, want) || len(unins) != 0 {
		t.Fatalf("hits = %q, unins = %+v; want %q", hits, unins, want)
	}
	if tally.Files != 2 || tally.Members != 0 {
		t.Fatalf("tally = %+v", tally)
	}
}

// What cannot be opened is an error for that file; the rest are still scanned.
func TestScanFilesMissingFile(t *testing.T) {
	dir := t.TempDir()
	hit := writeFile(t, dir, "hit.txt", []byte(marker))
	hits, _, tally := scanPaths(t, filepath.Join(dir, "gone"), dir, hit)
	if tally.Errors != 2 || !slices.Equal(hits, []string{hit}) {
		t.Fatalf("tally = %+v, hits = %q; want 2 errors (missing, directory) and the hit", tally, hits)
	}
}

// Rules saved compiled load back as they were, without the source.
func TestCompiledRules(t *testing.T) {
	src, err := LoadRules(writeRuleset(t))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Destroy()
	out := filepath.Join(t.TempDir(), "rules.yarc")
	if err := src.Save(out); err != nil {
		t.Fatal(err)
	}
	compiled, err := LoadRules(out)
	if err != nil {
		t.Fatal(err)
	}
	defer compiled.Destroy()
	if got, want := len(compiled.GetRules()), len(src.GetRules()); got != want || got == 0 {
		t.Fatalf("compiled holds %d rules, source %d", got, want)
	}
}

// The command: file mode's exit codes, its records on --json, and --compile-to.
func TestRunFileMode(t *testing.T) {
	dir := t.TempDir()
	rules := writeRuleset(t)
	hit := writeFile(t, dir, "hit.txt", []byte(marker))
	locked := writeFile(t, dir, "locked.zip", makeZip(t, zipEntry{name: "x.bin", body: filler, method: zip.Store, flags: 0x1}))
	out := filepath.Join(dir, "out.jsonl")

	if rc := run([]string{"--rules", rules, "--json", out, "--", hit}); rc != 0 {
		t.Fatalf("a scanned file exits %d, want 0 (a hit is not an error)", rc)
	}
	if recs := readJSONL(t, out); len(recs) != 1 || recs[0]["rule"] != "m" || recs[0]["target"] != hit {
		t.Fatalf("records = %v", recs)
	}
	if rc := run([]string{"--rules", rules, "--json", out, locked}); rc != 2 {
		t.Fatalf("an uninspected member exits %d, want 2", rc)
	}
	if recs := readJSONL(t, out); len(recs) != 1 || recs[0]["kind"] != "uninspected" || recs[0]["outcome"] != "encrypted" {
		t.Fatalf("records = %v", recs)
	}

	compiled := filepath.Join(dir, "rules.yarc")
	if rc := run([]string{"--rules", rules, "--compile-to", compiled}); rc != 0 {
		t.Fatalf("--compile-to exits %d", rc)
	}
	if rc := run([]string{"--rules", compiled, "--json", out, hit}); rc != 0 {
		t.Fatalf("scanning with compiled rules exits %d", rc)
	}
	if recs := readJSONL(t, out); len(recs) != 1 || recs[0]["rule"] != "m" {
		t.Fatalf("records with compiled rules = %v", recs)
	}
	if rc := run([]string{"--rules", rules, "--compile-to", compiled, hit}); rc != 1 {
		t.Fatalf("--compile-to with files exits %d, want 1", rc)
	}
}

func readJSONL(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var recs []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("bad JSONL line %q: %v", sc.Text(), err)
		}
		recs = append(recs, m)
	}
	return recs
}
