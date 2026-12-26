# `rules/` — the rules of the catalogue

Eight rules are held, all from one source,
[ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
(MIT) at a pinned commit: three Sigma, two YARA, three Suricata. They are listed,
with where each can run, in [docs/resources.md](../../docs/resources.md#6-rules).
Their licence notice is in [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md).

A rule is held twice. Its **source form**, exactly as its source wrote it, is in
`source/`, and its record's `logic.source.sha256` is how anyone can tell it has not
changed. Its **normal form**, in its record, is what the scanner will read: one
shape for each kind of thing a rule runs over.

| Runs over | Methods | Normal form |
| --- | --- | --- |
| `records` | Sigma (later Kusto, SPL) | a match tree of `all`, `any`, `not` and tests of named fields |
| `bytes` | YARA | text strings, and a condition over them and the file's size |
| `packets` | Suricata | a header and the matching options, in order |

## A rule's record

One JSON file per rule, any file name (the key is inside, not in the name).
`Rule` in [`../rules.go`](../rules.go) defines it and `go test ./catalogue` checks it.

| Part | What it is | Principle |
| --- | --- | --- |
| `key` | stable, made once from the source and the id the source gave the rule, then stored | P3 |
| `method`, `form` | how it detects (`signature` today) and in what rule form | P4, P5 |
| `origins` | every source it arrived from: source key, upstream id, path, version (the commit), retrieval date, author, licence | P1, P2 |
| `changes` | each change made to it here, with its reason | P2 |
| `detects`, `artefacts`, `platforms` | what it detects and reads, from closed vocabularies | P4 |
| `logic.source` | the source form's file under `source/` and its SHA-256 | P5 |
| `logic.normal` | the normal form | P5, P6 |
| `enrichment` | severity, description, references, known false positives, confidence, each with its source (and its method, named) | P14, P15 |
| `status` | **never stored**: it is worked out from test results | P13 |

A rule's **version** is the SHA-256 of its normal form, worked out and never
stored ([`Rule.Version`](../normal.go)), so a finding can name it (P18). A rule may
only come from a source the register marks `candidate`. Tuning is not part of a
rule: it lives in [`../tuning/`](../tuning/README.md).

## What a rule has to be, to be held (P10)

- its record is well formed and its source form is there and unchanged;
- its normal form is of the kind its form runs over, and well formed;
- for a rule over records, every field it names is in [`../fields.json`](../fields.json),
  and at least one shape in [`../mappings.json`](../mappings.json) maps all of them,
  or it could run nowhere;
- it parses: the translator put it in the normal form whole, and a test translates
  its source form again on every run and requires the same result. Where `yara` and
  `suricata` are installed the engines are asked too, about the source form and
  about the normal form written back out.

## Bringing rules in

The choice is recorded first, in [`picks/`](picks/), so that it has an origin and
can be run again. Then:

```sh
go run ./catalogue/translate/cmd/ingest \
    -picks catalogue/rules/picks/agentic-attack-detections.json \
    -repo /path/to/a/checkout -commit <the 40-digit hash it is at> -retrieved 2026-12-02
```

Each pick is translated whole or the run stops with the construct that does not fit
named: nothing comes in in part. The command then checks the catalogue as it now
stands and fails if anything is wrong. Run again on the same commit, it writes the
same records.
