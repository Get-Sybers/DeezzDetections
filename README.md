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
history. **No principle is held yet.** The principles were stated before the
first rule was brought in, and the work ahead brings the code in line with them.
Sixteen are begun, none held: the ledger in
[`catalogue/principles.json`](catalogue/principles.json) says, for each of the
twenty, what exists and what comes next.

What is here today, by part:

| Part | What exists | Files |
| --- | --- | --- |
| Scanner | `signatures-entry`, a static Go dispatcher that drives five engines, one sub-tool each: YARA, Suricata, Hayabusa, Zircolite, and `goyara`, over gomount's tar stream for disk images and UAC collections, or over files and the members of the archives among them | [`main.go`](main.go), [`batch.go`](batch.go), [`contract.yml`](contract.yml), [`scan-list.sh`](scan-list.sh), [`goyara/`](goyara/README.md) |
| Normal form | One normal form for each kind of thing a rule runs over (records, bytes, packets), the nine-field set for records, and the mapping of four shapes of source record onto it, declared as data; translators for Sigma, YARA and Suricata that translate whole or refuse. Alongside, the older build-time fitting of SigmaHQ onto goDaemonhunter's fields | [`catalogue/fields.json`](catalogue/fields.json), [`mappings.json`](catalogue/mappings.json), [`catalogue/translate/`](catalogue/translate/translate.go); [`sigma_records.py`](sigma_records.py) |
| Catalogue | The register of upstream sources (38 resources from [issue 3](https://github.com/Get-Sybers/DeezzDetections/issues/3), each categorised, with its licence, what may be done with it and its place among the twenty principles) and **eight rules** held from one MIT source, each as it was written and in the normal form, with its origin. The rest of the rules the image uses are still fetched and converted at image build | [`catalogue/`](catalogue/README.md), [docs/resources.md](docs/resources.md); [`detectraptor.py`](detectraptor.py) (YARA), [`suricata_rules.py`](suricata_rules.py) (ET Open), SigmaHQ at a pinned commit |

How to drive the scanner today (sub-tools, environment, output, exit codes):
[docs/signatures-entry.md](docs/signatures-entry.md).

## How it is built and run

The `get-sybers/signatures` image is built by GoDFIR-toolz from its
`signatures/Dockerfile`, on its shared hardening and release workflow. It
installs `signatures-entry` and goyara from the releases of this repository, and
takes the rule importers and `scan-list.sh` from the root module at the same
version. The image's own pins (those two versions, YARA, Hayabusa, Zircolite,
SigmaHQ, DetectRaptor, gomount) live in that Dockerfile. DX_DFIR runs the image
through the `godfir_signatures` role of `get_sybers.godfir_run`.

## Releases

- **The root module** (`signatures-entry`): a pull request adds a version section
  to [CHANGELOG.md](CHANGELOG.md). Once CI has passed on `main`, that version is
  tagged `vX.Y.Z` and released.
- **goyara**: a tag `goyara/vX.Y.Z` pushed on `main`
  ([goyara/README.md](goyara/README.md#releases)).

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
