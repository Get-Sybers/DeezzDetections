package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	yara "github.com/hillu/go-yara/v4"

	"github.com/Get-Sybers/gomount/archive"
)

// maxInput is the longest input worth a try: a longer one reaches nothing more,
// and Go takes up to a minute to cut one down that does.
const maxInput = 1024

func fuzzRules(f *testing.F) *yara.Rules {
	f.Helper()
	rules, err := LoadRules(writeRuleset(f))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(rules.Destroy)
	return rules
}

// FuzzScanTarStream: the evidence chooses the names and the bytes of its files.
// A hit names the file as gomount did, and every place the string stands in
// within the cap; a file without it is scanned and clean.
func FuzzScanTarStream(f *testing.F) {
	rules := fuzzRules(f)
	f.Add("Windows/System32/x.dll", []byte(marker+" "+marker))
	f.Add("/a\nb/"+strings.Repeat("n", 100), []byte("MZ"))
	f.Fuzz(func(t *testing.T, name string, body []byte) {
		const limit = 64
		if len(name)+len(body) > maxInput {
			return
		}
		var stream bytes.Buffer
		tw := tar.NewWriter(&stream)
		if tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(body)), Mode: 0o400, Typeflag: tar.TypeReg}) != nil {
			return // a name no tar can hold
		}
		if _, err := tw.Write(body); err != nil || tw.Close() != nil {
			t.Fatal("setup: the tar is not written")
		}
		var want []matchString
		read := body[:min(len(body), limit)]
		for at := bytes.Index(read, []byte(marker)); at >= 0; {
			want = append(want, matchString{Name: "$a", Offset: uint64(at), Data: marker})
			next := bytes.Index(read[at+1:], []byte(marker))
			if next < 0 {
				break
			}
			at += 1 + next
		}
		var got []match
		scanned, errs, err := ScanTarStream(rules, &stream, func(m match) error { got = append(got, m); return nil }, Options{MaxBytes: limit})
		if scanned != 1 || errs != 0 || err != nil {
			t.Fatalf("scanned %d, errors %d, %v", scanned, errs, err)
		}
		if want == nil && got == nil {
			return
		}
		if len(got) != 1 || got[0].Target != name || !slices.Equal(got[0].Strings, want) {
			t.Errorf("%q holding %q gives %+v, want %+v", name, body, got, want)
		}
	})
}

// FuzzScanFiles: whatever a file holds, its own bytes are scanned whole, the
// walk of the archive in it stays within its limits, and what could not be read
// is said to be so.
func FuzzScanFiles(f *testing.F) {
	rules := fuzzRules(f)
	f.Add([]byte(marker))
	f.Add(makeZip(f, zipEntry{name: "a", body: []byte(marker), method: zip.Deflate}))
	f.Add(makeZip(f, zipEntry{name: "a", body: []byte("b"), method: zip.Store, flags: 0x1}))
	f.Add(makeZip(f, zipEntry{name: "i.zip", body: makeZip(f, zipEntry{name: "a", body: []byte(marker), method: zip.Store}), method: zip.Deflate}))
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(marker))
	_ = zw.Close()
	f.Add(gz.Bytes())

	path := filepath.Join(f.TempDir(), "evidence")
	limits := archive.Limits{Members: 20, Bytes: 1 << 20, Depth: 2}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxInput {
			return
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		whole, said := false, 0
		tally, err := ScanFiles(rules, []string{path}, func(r any) error {
			switch r := r.(type) {
			case match:
				whole = whole || r.Target == path
				if r.Target != path && !strings.HasPrefix(r.Target, path+"!/") {
					t.Errorf("a hit on %q", r.Target)
				}
			case uninspected:
				said++
				if r.Outcome == "" || !strings.HasPrefix(r.Target, path) {
					t.Errorf("a record that does not say what or why: %+v", r)
				}
			}
			return nil
		}, FileOptions{Options: Options{MaxBytes: 4096, Source: "file"}, Limits: limits})
		if err != nil || tally.Files != 1 || tally.Errors != 0 {
			t.Errorf("tally %+v, %v", tally, err)
		}
		if whole != bytes.Contains(data, []byte(marker)) {
			t.Errorf("a hit on the file itself: %t", whole)
		}
		if tally.Members > limits.Members || said > tally.Uninspected || (said == 0) != (tally.Uninspected == 0) {
			t.Errorf("%d records of what could not be read, tally %+v", said, tally)
		}
	})
}
