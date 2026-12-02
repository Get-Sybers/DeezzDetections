# `rules/` — the rules of the catalogue

**Empty on purpose.** A rule enters only when it is valid (P10): it parses, names
only known fields, has a mapping for at least one source, and carries its key,
origin and organising fields. The last three conditions need the normal form (P5)
and the field set (P6, P8), which are not defined yet, so no rule is held.

What is ready is the record a rule will be held in, defined by `Rule` in
[`rules.go`](../rules.go) and checked by `go test ./catalogue`. One JSON file per
rule, any file name (the key is inside, not in the name):

| Part | What it is | Principle |
|---|---|---|
| `key` | stable, minted here, never taken from the title or the path | P3 |
| `method`, `form` | how it detects (`signature` today) and in what rule form | P4, P5 |
| `origins` | every source it arrived from: source key, upstream id, path, version, retrieval date, author, licence | P1, P2 |
| `changes` | each change made to it here, with its reason | P2 |
| `detects`, `artefacts`, `platforms` | what it detects and reads, from closed vocabularies | P4 |
| `logic.source` | the rule as its source wrote it, kept unchanged under `source/` beside this file; its SHA-256 is recorded and checked | P5 |
| `enrichment` | severity, references and notes on what to examine next, each with its source (and its method, named) | P14, P15 |
| `status` | **never stored**: it is worked out from test results | P13 |

A rule may only come from a source the register marks `candidate`. Tuning is not
part of a rule: it lives in [`../tuning/`](../tuning/README.md).
