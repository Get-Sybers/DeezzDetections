package translate

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Get-Sybers/DeezzDetections/catalogue"
)

func fieldSet(t testing.TB) []catalogue.Field {
	t.Helper()
	c, err := catalogue.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	return c.Fields
}

// sigmaRule wraps a detection block in a complete Sigma rule for Linux process
// creation.
func sigmaRule(detection string) []byte {
	return []byte(`title: A test rule
id: 00000000-0000-4000-8000-000000000001
status: experimental
description: |
    What it is for.
references:
    - https://example.com/one
author: Someone
date: 2026-01-01
tags:
    - attack.credential-access
    - attack.t1558.001
    - attack.t1558.001
    - attack.t1550
logsource:
    category: process_creation
    product: linux
detection:
` + detection + `
falsepositives:
    - Authorised use
level: high
`)
}

func TestSigmaNormalForms(t *testing.T) {
	tests := []struct {
		name, detection, want string
	}{
		{"a list of values is an any",
			"    selection:\n        CommandLine|contains:\n            - 'a'\n            - 'b'\n    condition: selection",
			`{"any":[{"field":"process.command_line","op":"contains","value":"a"},{"field":"process.command_line","op":"contains","value":"b"}]}`},
		{"contains|all is an all, and 1 of is an any over a prefix",
			"    selection_x:\n        CommandLine|contains|all:\n            - 'one'\n            - 'two'\n    selection_y:\n        CommandLine|contains: 'three'\n    condition: 1 of selection_*",
			`{"any":[{"all":[{"field":"process.command_line","op":"contains","value":"one"},{"field":"process.command_line","op":"contains","value":"two"}]},{"field":"process.command_line","op":"contains","value":"three"}]}`},
		{"all of is an all",
			"    selection_a:\n        CommandLine|contains: 'tool'\n    selection_b:\n        CommandLine|re: 'x[0-9]{2}(\\s|$)'\n    condition: all of selection_*",
			`{"all":[{"field":"process.command_line","op":"contains","value":"tool"},{"field":"process.command_line","op":"re","value":"x[0-9]{2}(\\s|$)"}]}`},
		{"two keys of one map are an all",
			"    selection:\n        Image|endswith: '/curl'\n        CommandLine|startswith: 'curl '\n    condition: selection",
			`{"all":[{"field":"process.executable","op":"endswith","value":"/curl"},{"field":"process.command_line","op":"startswith","value":"curl "}]}`},
		{"a list of maps is an any of alls",
			"    selection:\n        - Image|endswith: '/a'\n          CommandLine|contains: 'x'\n        - Image|endswith: '/b'\n    condition: selection",
			`{"any":[{"all":[{"field":"process.executable","op":"endswith","value":"/a"},{"field":"process.command_line","op":"contains","value":"x"}]},{"field":"process.executable","op":"endswith","value":"/b"}]}`},
		{"and not, with a filter",
			"    selection:\n        CommandLine|contains: 'x'\n    filter:\n        User: 'root'\n    condition: selection and not filter",
			`{"all":[{"field":"process.command_line","op":"contains","value":"x"},{"not":{"field":"user.name","op":"equals","value":"root"}}]}`},
		{"or and parentheses",
			"    a:\n        CommandLine|contains: 'a'\n    b:\n        CommandLine|contains: 'b'\n    c:\n        CommandLine|contains: 'c'\n    condition: a and (b or c)",
			`{"all":[{"field":"process.command_line","op":"contains","value":"a"},{"any":[{"field":"process.command_line","op":"contains","value":"b"},{"field":"process.command_line","op":"contains","value":"c"}]}]}`},
		{"cased and a whole number",
			"    selection:\n        CommandLine|contains|cased: 'Tool'\n        ProcessId: 1234\n    condition: selection",
			`{"all":[{"field":"process.command_line","op":"contains","value":"Tool","cased":true},{"field":"process.pid","op":"equals","value":"1234"}]}`},
		{"1 of them",
			"    a:\n        CommandLine|contains: 'a'\n    b:\n        CommandLine|contains: 'b'\n    condition: 1 of them",
			`{"any":[{"field":"process.command_line","op":"contains","value":"a"},{"field":"process.command_line","op":"contains","value":"b"}]}`},
		{"not not is the thing",
			"    a:\n        CommandLine|contains: 'a'\n    condition: not not a",
			`{"field":"process.command_line","op":"contains","value":"a"}`},
	}
	fields := fieldSet(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Sigma(sigmaRule(tc.detection), fields)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := json.Marshal(res.Normal.Match)
			if string(got) != tc.want {
				t.Errorf("match\n got  %s\n want %s", got, tc.want)
			}
			if res.Normal.Over != "records" || res.Normal.Class != "process-start" || res.Normal.Platform != "linux" {
				t.Errorf("normal = %+v, want records / process-start / linux", res.Normal)
			}
		})
	}
}

func TestSigmaHeader(t *testing.T) {
	res, err := Sigma(sigmaRule("    selection:\n        CommandLine|contains: 'x'\n    condition: selection"), fieldSet(t))
	if err != nil {
		t.Fatal(err)
	}
	h := res.Header
	if h.Title != "A test rule" || h.ID != "00000000-0000-4000-8000-000000000001" || h.Author != "Someone" {
		t.Errorf("header = %+v", h)
	}
	if got := strings.Join(h.Techniques, ","); got != "T1558.001,T1550" {
		t.Errorf("techniques = %s, want each technique once, in order, and no tactic", got)
	}
	var got []string
	for _, e := range h.Enrichment {
		if e.Source != "upstream" {
			t.Errorf("%s has source %q, want upstream", e.Field, e.Source)
		}
		got = append(got, e.Field+"="+e.Value)
	}
	want := "severity=high description=What it is for. reference=https://example.com/one false-positive=Authorised use"
	if strings.Join(got, " ") != want {
		t.Errorf("enrichment = %v, want %s", got, want)
	}
	if len(h.Platforms) != 1 || h.Platforms[0] != "linux" || len(h.Artefacts) != 1 || h.Artefacts[0] != "event-log" {
		t.Errorf("platforms %v artefacts %v", h.Platforms, h.Artefacts)
	}
}

func TestSigmaRefusals(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  string
	}{
		{"keyword selection", sigmaRule("    keywords:\n        - 'a'\n    condition: keywords"), "a keyword selection"},
		{"a modifier outside the subset", sigmaRule("    s:\n        CommandLine|base64offset|contains: 'a'\n    condition: s"), `the modifier "base64offset"`},
		{"two matching modifiers", sigmaRule("    s:\n        CommandLine|contains|endswith: 'a'\n    condition: s"), "two matching modifiers"},
		{"cased on a regular expression", sigmaRule("    s:\n        CommandLine|re|cased: 'a'\n    condition: s"), "cased on a regular expression"},
		{"a wildcard in a plain value", sigmaRule("    s:\n        CommandLine|contains: 'a*b'\n    condition: s"), "a wildcard or a backslash"},
		{"a backslash in a plain value", sigmaRule("    s:\n        CommandLine|contains: 'C:\\x'\n    condition: s"), "a wildcard or a backslash"},
		{"a backslash in a regular expression is fine", nil, ""},
		{"a field outside the field set", sigmaRule("    s:\n        Hashes|contains: 'a'\n    condition: s"), `the field "Hashes", which is not in the field set`},
		{"an empty value", sigmaRule("    s:\n        CommandLine|contains: ''\n    condition: s"), "an empty value"},
		{"a null value", sigmaRule("    s:\n        CommandLine: null\n    condition: s"), "that is not text or a whole number"},
		{"timeframe", sigmaRule("    s:\n        CommandLine|contains: 'a'\n    timeframe: 5m\n    condition: s"), "timeframe"},
		{"a selection the condition never uses", sigmaRule("    a:\n        CommandLine|contains: 'a'\n    b:\n        CommandLine|contains: 'b'\n    condition: a"), `the selection "b", which the condition never uses`},
		{"a count other than 1 or all", sigmaRule("    a:\n        CommandLine|contains: 'a'\n    b:\n        CommandLine|contains: 'b'\n    condition: 2 of them"), "only 1 of and all of are in the subset"},
		{"a name that is no selection", sigmaRule("    a:\n        CommandLine|contains: 'a'\n    condition: a and zzz"), `"zzz", which is no selection`},
		{"a pattern matching nothing", sigmaRule("    a:\n        CommandLine|contains: 'a'\n    condition: 1 of zzz*"), "which matches no selection"},
		{"an aggregation", sigmaRule("    a:\n        CommandLine|contains: 'a'\n    condition: a | count() > 5"), "the condition text from"},
		{"an unclosed parenthesis", sigmaRule("    a:\n        CommandLine|contains: 'a'\n    condition: (a"), "unclosed parenthesis"},
		{"a condition that ends too soon", sigmaRule("    a:\n        CommandLine|contains: 'a'\n    condition: a and"), "ends too soon"},
		{"a logsource category", []byte(strings.Replace(string(sigmaRule("    a:\n        CommandLine|contains: 'a'\n    condition: a")), "process_creation", "file_event", 1)), `the logsource category "file_event"`},
		{"a logsource service", []byte(strings.Replace(string(sigmaRule("    a:\n        CommandLine|contains: 'a'\n    condition: a")), "product: linux", "product: linux\n    service: auditd", 1)), `the logsource key "service"`},
		{"a logsource product", []byte(strings.Replace(string(sigmaRule("    a:\n        CommandLine|contains: 'a'\n    condition: a")), "product: linux", "product: aws", 1)), `the logsource product "aws"`},
		{"a correlation key", []byte(string(sigmaRule("    a:\n        CommandLine|contains: 'a'\n    condition: a")) + "correlation:\n    type: event_count\n"), `the top-level key "correlation"`},
		{"two documents", []byte(string(sigmaRule("    a:\n        CommandLine|contains: 'a'\n    condition: a")) + "---\ntitle: second\n"), "more than one YAML document"},
		{"an anchor", sigmaRule("    a:\n        CommandLine|contains: &x 'a'\n    condition: a"), "a YAML anchor or alias"},
		{"a key twice", sigmaRule("    a:\n        CommandLine|contains: 'a'\n        CommandLine|contains: 'b'\n    condition: a"), "twice in one mapping"},
		{"no condition", sigmaRule("    a:\n        CommandLine|contains: 'a'"), "no condition"},
		{"parentheses that would fill the stack", sigmaRule("    a:\n        CommandLine|contains: 'a'\n    condition: " + strings.Repeat("(", 300_000) + "a"), "parentheses more than 100 deep"},
		{"a large selection named again and again", sigmaRule("    a:\n        CommandLine|contains: ['a'" + strings.Repeat(",'a'", 1000) + "]\n    condition: a" + strings.Repeat(" or a", 1000)), "more than 100000 tests"},
	}
	fields := fieldSet(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.input == nil {
				res, err := Sigma(sigmaRule("    s:\n        CommandLine|re: 'a\\sb\\\\c'\n    condition: s"), fields)
				if err != nil || res.Normal.Match.Value != `a\sb\\c` {
					t.Errorf("a regular expression keeps its backslashes: %v, %+v", err, res.Normal.Match)
				}
				return
			}
			_, err := Sigma(tc.input, fields)
			var r *Refusal
			if !errors.As(err, &r) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want a refusal containing %q, got %v", tc.want, err)
			}
		})
	}
}
