# `tuning/` — exclusions and thresholds

Tuning is its own fact, never written over a rule's logic (P12). One JSON file
per fact, defined by `Tuning` in [`rules.go`](../rules.go):

| Field | What it is |
| --- | --- |
| `rule` | the key of the rule it applies to, which must exist |
| `kind` | `exclusion` or `threshold` |
| `value` | the exclusion or the threshold |
| `reason` | why it was needed |
| `evidence` | what shows it was needed |
| `on` | the date it was made, as YYYY-MM-DD |

An upstream update can then be taken without losing the tuning, because the rule
keeps its origin (P2) and the tuning keeps its rule key. None exists yet, because
no rule is held yet ([`../rules/`](../rules/README.md)).
