package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// The names of files and the text matched in them are the evidence's own, and so
// is most of what the engines write. Whoever made the evidence chose them.

// maxInput is the longest input worth a try: a longer one reaches nothing more,
// and Go takes up to a minute to cut one down that does.
const maxInput = 256

// FuzzParseYaraOutput: a hit is reported on the file yara named and no other,
// with the string it printed, whatever the file is called.
func FuzzParseYaraOutput(f *testing.F) {
	f.Add("host/www/x.php", "<?php eval(")
	f.Add("a [b] 0x1:$s: c", "\x00:\n ")
	f.Add("..hidden/kernel32.dll\r", "")
	f.Add("a\nPlain /scan/a", "/scan/a")
	f.Add("a\nb\n0x1:$s: c\n", "")
	f.Fuzz(func(t *testing.T, name, data string) {
		// any text at all, as output that yara never writes
		if got := parseYaraOutput(strings.NewReader(name), "/scan", nil); len(got) > strings.Count(name, "\n")+1 {
			t.Errorf("%d hits in %q", len(got), name)
		}
		if !filepath.IsLocal(name) || filepath.Clean(name) != name {
			return
		}
		var broken []string
		if strings.Contains(name, "\n") {
			broken = []string{"/scan/" + name}
		}
		var printed strings.Builder
		for _, c := range []byte(data) { // as yara prints a string it found
			if c >= ' ' && c <= '~' {
				printed.WriteByte(c)
			} else {
				fmt.Fprintf(&printed, `\x%02X`, c)
			}
		}
		out := "Tagged [a,b] /scan/" + name + "\n0x1f:$s: " + printed.String() + "\nPlain /scan/" + name + "\n"
		want := []yaraMatch{
			{Tool: "yara", Rule: "Tagged", Tags: []string{"a", "b"}, Target: name, Strings: []yaraString{{Offset: "0x1f", Name: "$s", Data: printed.String()}}},
			{Tool: "yara", Rule: "Plain", Tags: []string{}, Target: name, Strings: []yaraString{}},
		}
		if got := parseYaraOutput(strings.NewReader(out), "/scan", broken); !reflect.DeepEqual(got, want) {
			t.Errorf("%q\n got  %+v\n want %+v", out, got, want)
		}
	})
}

// FuzzCopyDetections: a row leaves with every value it came with and the lane's
// own fields, or the timeline is refused.
func FuzzCopyDetections(f *testing.F) {
	f.Add([]byte("{\"Level\":\"high\"}\n\n{\"EventID\":4624,\"Match\":[{\"a\":null}]}\n"))
	f.Add([]byte("{\"RecordID\":18446744073709551615}"))
	f.Fuzz(func(t *testing.T, timeline []byte) {
		if len(timeline) > maxInput {
			return
		}
		var out bytes.Buffer
		enc := json.NewEncoder(&out)
		enc.SetEscapeHTML(false)
		n, err := copyDetections(bytes.NewReader(timeline), map[string]any{"LogType": "evtx"}, enc)
		written := strings.SplitAfter(out.String(), "\n")
		if written = written[:len(written)-1]; len(written) != n {
			t.Fatalf("%d rows counted, %d written", n, len(written))
		}
		row := 0
		for _, line := range strings.Split(string(timeline), "\n") {
			if line = strings.TrimSpace(line); line == "" {
				continue
			}
			if row == n {
				if err == nil || line[0] == '{' && json.Valid([]byte(line)) {
					t.Errorf("the row %q is lost: %v", line, err)
				}
				return
			}
			want := decodeRow(t, line)
			want["LogType"] = "evtx"
			if got := decodeRow(t, written[row]); !reflect.DeepEqual(got, want) {
				t.Errorf("the row %q became %q", line, written[row])
			}
			row++
		}
		if err != nil {
			t.Errorf("every row was copied, and yet: %v", err)
		}
	})
}

// decodeRow reads a row with its numbers as they are written.
func decodeRow(t *testing.T, line string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	var row map[string]any
	if err := dec.Decode(&row); err != nil || row == nil {
		t.Fatalf("%q was taken for a row: %v", line, err)
	}
	return row
}

// FuzzBatchItemNames: each item has an output folder of its own directly under
// the output root. An item that shares another's is taken for done, and never
// examined.
func FuzzBatchItemNames(f *testing.F) {
	f.Add("cap.pcap\ncap.pcapng\nnet/x.CAP\nplain")
	f.Add("C:\\Windows\n$MFT\n..d/" + strings.Repeat("n", 200))
	f.Add("a b\na_b\n...pcap")
	tool := batchTool{dropExts: captureExts}
	f.Fuzz(func(t *testing.T, list string) {
		var items []string
		seen := map[string]bool{}
		for _, rel := range strings.Split(list, "\n") {
			if item := filepath.Join("/in", rel); filepath.IsLocal(rel) && !seen[item] && len(items) < 100 {
				seen[item] = true
				items = append(items, item)
			}
		}
		names := tool.batchItemNames("/in", items)
		owner := map[string]string{}
		for _, item := range items {
			name := names[item]
			if name != filepath.Base(name) || name == "." || name == ".." || len(name) > 200 || !utf8.ValidString(name) {
				t.Errorf("%q gets the folder %q", item, name)
			}
			if other, taken := owner[name]; taken {
				t.Errorf("%q and %q share the folder %q", other, item, name)
			}
			owner[name] = item
		}
	})
}
