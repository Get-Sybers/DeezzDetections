# DeezzDetections

*De-fections: detect the thing.*

One repository of DFIR detections, consolidated, validated, tuned and
enriched, held in one normal form, and run by one scanner against any artefact
an examiner holds. It exists so that an examiner can rely on a hit, and on the
absence of one, whatever the rule's origin and whatever the evidence it ran on.

The principles it rests on are in [PRINCIPLES.md](PRINCIPLES.md). They are
grouped by the repository's three parts: **the catalogue**, **the normal
form** and **the scanner**. Each states what would show it to be wrong.

## Where it stands

This repository starts as the signatures lane of
[GoDFIR-toolz](https://github.com/Get-Sybers/GoDFIR-toolz), moved here with its
history. **No principle is held yet.** The principles are stated before the
first rule is brought in, and the work ahead brings the code in line with them.
Eleven are begun, none held: seven at the level of the register of sources
(P1–P4, P10, P19, P20) and four (P12–P15) at the level of the record a rule will
be held in, which no rule fills yet. The ledger in
[`catalogue/principles.json`](catalogue/principles.json) says, for each of the
twenty, what exists and what comes next.

What is here today, by part:

| Part | What exists | Files |
|---|---|---|
| Scanner | `signatures-entry`, a static Go dispatcher that drives five engines, one sub-tool each: YARA, Suricata, Hayabusa, Zircolite, and `goyara` over gomount's tar stream for disk images and UAC collections | [`main.go`](main.go), [`batch.go`](batch.go), [`contract.yml`](contract.yml), [`scan-list.sh`](scan-list.sh), [`goyara/`](goyara/README.md) |
| Normal form | A first, narrow mapping: SigmaHQ rules fitted onto goDaemonhunter's native record fields through declared pySigma pipelines. A rule that needs a field the records lack is dropped and counted, not half-matched | [`sigma_records.py`](sigma_records.py) |
| Catalogue | The register of upstream sources, begun: 38 resources from [issue 3](https://github.com/Get-Sybers/DeezzDetections/issues/3) categorised, each with its licence, what may be done with it and its place among the twenty principles, and the record a rule will be held in (shared by every detection method), held to that by a validator in the gate. **No rule is held yet**: the rules are still fetched and converted at image build | [`catalogue/`](catalogue/README.md), [docs/resources.md](docs/resources.md); [`detectraptor.py`](detectraptor.py) (YARA), [`suricata_rules.py`](suricata_rules.py) (ET Open), SigmaHQ at a pinned commit |

How to drive the scanner today (sub-tools, environment, output, exit codes):
[docs/signatures-entry.md](docs/signatures-entry.md).

## How it is built and run

The `get-sybers/signatures` image is built by GoDFIR-toolz from its
`signatures/Dockerfile`, on its shared hardening and release workflow. The
image's own pins (Hayabusa, Zircolite, SigmaHQ, gomount) live in that
Dockerfile. DX_DFIR runs the image through the `godfir_signatures` role of
`get_sybers.godfir_run`.

GoDFIR-toolz still builds from its own copy of this code, as of its commit
`55678a0`. The next step moves its build to a tagged release of this
repository and removes the copy there, as was done for godaemonhunter.

## Development

Two Go modules:

- the root, `github.com/Get-Sybers/DeezzDetections`, which builds
  `signatures-entry` (static, `CGO_ENABLED=0`);
- [`goyara`](goyara/README.md), `github.com/Get-Sybers/DeezzDetections/goyara`,
  which links libyara through cgo. It needs libyara and pkg-config to build
  (`apt-get install libyara-dev pkg-config`).

```sh
make conform   # the gate CI runs: gofmt, vet, build, test, tidy, cross-compile, structlint
               # (the tests include the catalogue's: every resource and every principle accounted for)
make lint      # golangci-lint, the version CI pins
make test
```

goyara's end-to-end pipe test also needs `ntfs-3g`:
[goyara/README.md](goyara/README.md#the-end-to-end-pipe-test).

## History

The commits that built the signatures lane in GoDFIR-toolz came across with
`git subtree split`, so each keeps its author, date and message. Their ids
differ from GoDFIR-toolz's, because the split rewrites them.

## Licence

Apache-2.0, as in GoDFIR-toolz where this code was written: [LICENSE](LICENSE).
The engines and rule sets the image fetches have their own terms:
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
