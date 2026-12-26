# `catalogue` — the register of sources, and the ledger of principles

The catalogue ([PRINCIPLES.md](../PRINCIPLES.md)): where each upstream resource came
from and under what terms, how it is organised, what may be done with it, and where
it bears on each of the twenty principles, so that no resource is left behind and no
principle is ignored; and the rules brought in from the sources whose licence allows
it. **Eight rules are held** (three Sigma, two YARA, three Suricata), each in its
source form and in the normal form the scanner will read.

The result, read as a document: [docs/resources.md](../docs/resources.md). It is
generated from this folder, and a test fails when the two differ.

| File | What it holds | Principles it serves |
| --- | --- | --- |
| [`vocab.json`](vocab.json) | The closed vocabularies: role, form, platform, artefact, licence class, ingest posture, relation, read state, principle status, and for the rule record detection method, trace, enrichment field and source, and tuning kind. Each role and licence class lists the ingest postures it allows | P4 |
| [`sources.json`](sources.json) | The register: one entry per resource, with a stored key, every URL that reaches it, its licence as read, how it may be used, how its facts were checked, and its assignments to principles | P1, P2, P3, P4, P19 |
| [`principles.json`](principles.json) | The ledger: for each principle its status (stated, begun, held), what exists for it now and what comes next | all twenty |
| [`intake/`](intake/) | The lists of resources as they were handed over, verbatim, with their provenance | P1, P2 |
| [`fields.json`](fields.json) | The normal record fields: nine, with ECS's spelling where ECS has a leaf of the same meaning and Sigma's spellings as aliases | P6 |
| [`mappings.json`](mappings.json) | How each shape of source record carries those fields, declared in one place | P8 |
| [`rules/`](rules/README.md) | The rules, one record each, with their source forms kept unchanged beside them, and the picks that chose them | P1–P6, P10, P13–P15 |
| [`translate/`](translate/translate.go) | The translators that put Sigma, YARA and Suricata rules into the normal form, and the command that ingests them. A build-time tool: the scanner may not import it | P5, P16 |
| [`tuning/`](tuning/README.md) | Exclusions and thresholds, each its own fact with its reason and evidence. None yet | P12 |

## What the gate checks

`go test ./catalogue` runs in `make conform`. It fails when:

- a URL in an intake list is held by no source, or by two, or a source holds a URL
  no list gave it (nothing left behind, one home);
- a source has no assignment to a principle (a resource left behind);
- a principle has no resource and no stated gap (a principle ignored), or the
  ledger and PRINCIPLES.md disagree on which principles exist, their titles or
  their order, so adding a principle to the document fails the gate until the
  ledger accounts for it;
- a field uses a term outside its vocabulary (P4), a key is not unique (P3), or a
  source is let in under terms its licence class does not allow (P2);
- a source whose page was not read is anything but `blocked`, is given a role it
  has no description for, or makes claims that do not say they are provisional
  (P19);
- a rule or a tuning fact breaks the record (a stored status, an origin the
  register does not allow in, a source form that is missing or changed, an
  enrichment without its source, tuning without its reason and evidence);
- a rule's normal form is malformed, names a field that is not in the field set, or
  could run on no source (no shape of record maps every field it names);
- a held rule's source form no longer translates to exactly its recorded normal form
  (and, where `yara` and `suricata` are installed, an engine refuses it);
- the scanner's source imports a translator or the YAML library;
- docs/resources.md differs from what the data renders.

The data is embedded in the Go package (`go:embed`), so it loads from an empty
directory with no network (P20).

## Adding to it

- **A resource.** Add its URLs to a new file under `intake/`, with comment lines
  saying where the list came from; add an entry to `sources.json`; give it at least
  one assignment. If its page was not read, say `described` (known from what others
  say of it, naming where) or `unread` (not even that, so role `unclassified`); set
  its licence class `unverified`, its ingest `blocked`, and start every reason with
  "Provisional". Then regenerate the document.
- **A rule.** Add the source to the register as a `candidate` first; record the
  choice in `rules/picks/`; run the `ingest` command ([`rules/`](rules/README.md)).
  It translates whole or refuses, naming the construct, and checks the catalogue.
- **A principle.** Add it to PRINCIPLES.md, then to `principles.json`: the gate
  fails until both agree and a resource, or a stated `gap`, accounts for it.
- **A term.** Add it to `vocab.json` with its definition. A term nobody defined
  cannot be used.

```sh
go test ./catalogue                                    # the gate
go test ./catalogue -run TestResourcesDoc -update      # rewrite docs/resources.md
```

## What it does not claim

Statuses are conservative: `begun` means something enforces part of the principle;
none is `held`. P5 is decided as one normal form for each kind of thing a rule runs
over, not one in all, and PRINCIPLES.md's wording is left for the maintainer to
amend. The translators accept closed subsets and refuse the rest, so most of the
surveyed corpora cannot come in yet; the refusal rate is to be measured as they are
widened.
Ingest postures are provisional, pending the maintainer's review of each licence. This folder records licence facts and links; it carries no upstream rule
text, so [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) is unchanged.
