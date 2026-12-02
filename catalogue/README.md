# `catalogue` — the register of sources, and the ledger of principles

The first layer of the catalogue ([PRINCIPLES.md](../PRINCIPLES.md), P1–P4 and
P10–P15). **No rule is held here yet.** What is held is the ground the first rule
will stand on: where each upstream resource came from and under what terms, how it
is organised, what may be done with it, and where it bears on each of the twenty
principles, so that no resource is left behind and no principle is ignored.

The result, read as a document: [docs/resources.md](../docs/resources.md). It is
generated from this folder, and a test fails when the two differ.

| File | What it holds | Principles it serves |
|---|---|---|
| [`vocab.json`](vocab.json) | The closed vocabularies: role, form, platform, artefact, licence class, ingest posture, relation, read state, principle status. Each role and licence class lists the ingest postures it allows | P4 |
| [`sources.json`](sources.json) | The register: one entry per resource, with a stored key, every URL that reaches it, its licence as read, how it may be used, how its facts were checked, and its assignments to principles | P1, P2, P3, P4, P19 |
| [`principles.json`](principles.json) | The ledger: for each principle its status (stated, begun, held), what exists for it now and what comes next | all twenty |
| [`intake/`](intake/) | The lists of resources as they were handed over, verbatim, with their provenance | P1, P2 |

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
- a source that was not read is anything but `blocked`, or its claims do not say
  they are provisional (P19);
- docs/resources.md differs from what the data renders.

The data is embedded in the Go package (`go:embed`), so it loads from an empty
directory with no network (P20).

## Adding to it

- **A resource.** Add its URLs to a new file under `intake/`, with comment lines
  saying where the list came from; add an entry to `sources.json`; give it at least
  one assignment. If it was not read, say so (`checked.state` `unread`), set its
  licence class `unverified`, its ingest `blocked`, and start every reason with
  "Provisional". Then regenerate the document.
- **A principle.** Add it to PRINCIPLES.md, then to `principles.json`: the gate
  fails until both agree and a resource, or a stated `gap`, accounts for it.
- **A term.** Add it to `vocab.json` with its definition. A term nobody defined
  cannot be used.

```sh
go test ./catalogue                                    # the gate
go test ./catalogue -run TestResourcesDoc -update      # rewrite docs/resources.md
```

## What it does not claim

Statuses are conservative: `begun` means the validator enforces part of the
principle **at resource level**; none is `held`, because no rule is in the
catalogue. Ingest postures are provisional, pending the maintainer's review of each
licence. This folder records licence facts and links; it carries no upstream rule
text, so [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) is unchanged.
