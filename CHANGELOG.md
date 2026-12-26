# Changelog

All notable changes are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the major version
is `0`, anything may change without notice.

## [Unreleased]

## [0.6.1] - 2026-12-26

goyara is released beside it as v0.1.2. Neither the scanner's results nor its contract change.

### Changed

- goyara v0.1.2 reads archives with gomount v0.6.1 (was v0.6.0) and gopinfo v0.7.1 (v0.5.1).
- **CI calls BalrogsGate's lint and docs tiers.** They hold every file to the shared rules: YAML,
  shell, workflows, Markdown, links, spelling, secrets over the whole history. The Go jobs stay here,
  because goyara builds against libyara. A pin of BalrogsGate that falls behind its latest release
  fails.
- **The linters, Go and the modules stay current by themselves.** `.github/workflows/update.yml` raises
  the hooks and the `go` directives every week, and Dependabot looks at goyara's module too.
- The tables of `docs/resources.md` are written in one style by their generator.

### Fixed

- A row of the table of common variables in `docs/signatures-entry.md` lost the names of the log
  levels when it was shown: the `|` between them was not escaped.
- A goyara release is built without the cache of an earlier run.

## [0.6.0] - 2026-12-26

The first release of the root module. `signatures-entry` continues the version
numbers it had in GoDFIR-toolz, where the published image carries 0.5.0. goyara is
released beside it as v0.1.1.

### Added

- **Releases of the root module.** A version section here, once CI has passed on
  `main`, is tagged and released by BalrogsGate's release workflow. The
  `get-sybers/signatures` image installs `signatures-entry` and goyara from these
  releases.
- **`detectraptor.py --checkout DIR`** reads DetectRaptor's rules from a git checkout
  at the commit it stands on, and downloads nothing: a build that pins the commit
  itself needs no hashes beside it. **`suricata_rules.py --engine-version X.Y`** takes
  ET Open's rules for the release series of the engine a build installed.
- **goyara scans files, and the members of archives, with nothing unpacked**
  ([#5](https://github.com/Get-Sybers/DeezzDetections/issues/5)). Given files,
  goyara scans each file's own bytes whole, then, when gomount's `archive`
  package (v0.5.0) opens it as an archive by its content, every member: ZIP and
  the formats built on it (EPUB, CBZ, OOXML), RAR 1.5 to 5, 7z, tar,
  ISO 9660, UDF and CAB, archives inside archives included. A member's bytes come
  from the decoder and are scanned in memory up to `--max-bytes`; a hit names it
  `<file>!<member>`. What could not be read (encrypted, truncated, corrupt,
  unsupported, over a limit) is an `uninspected` record and exit 2, never a clean
  scan. `--max-members`, `--max-unpacked` and `--max-depth` bound one archive.
- **goyara loads compiled rules, and saves them** (`--compile-to`), so a consumer
  that runs it once per file compiles the rules once.
- **Releases of goyara** (`goyara/vX.Y.Z` tags): the `Release goyara` workflow
  attaches the ruleset of the repository's YARA import, `detectraptor.yar`, and
  its sha256, after goyara has compiled it.
- **The repository, from GoDFIR-toolz's signatures lane.** The `signatures/`
  folder of [GoDFIR-toolz](https://github.com/Get-Sybers/GoDFIR-toolz) at
  `55678a0` moved here with its history (`git subtree split`):
  `signatures-entry` and its five sub-tools (YARA, Suricata, Hayabusa,
  Zircolite, the gomount→goyara scan), `goyara`, and the build-time rule
  fetchers and converters. Its earlier changes are recorded in GoDFIR-toolz's
  CHANGELOG, up to the `signatures v0.4.0` image.
- [`PRINCIPLES.md`](PRINCIPLES.md): the principles the repository is to rest
  on, for the catalogue, the normal form and the scanner. Each is stated with
  its basis and what would show it wrong. None is held yet.
- **The catalogue, begun** ([`catalogue/`](catalogue/README.md)). The 41 URLs of
  [issue 3](https://github.com/Get-Sybers/DeezzDetections/issues/3) are held as 38
  resources, each categorised by role, forms, platforms and artefacts from closed
  vocabularies, with its licence as read and what may be done with it, and each
  placed within the principles it bears on (126 assignments). A ledger accounts
  for all twenty principles of PRINCIPLES.md: what exists for each and what comes
  next. The record a rule will be held in is defined and checked: a stable key,
  every origin with its licence, a change log, a detection method (signature now;
  a linguistics model later), what it detects and reads, its source form kept
  unchanged beside it and checked by hash, enrichment with its source, and no
  stored status; tuning has its own record. `go test ./catalogue`, part of
  `make conform`, fails if a URL is left behind or held twice, a resource is
  assigned to no principle, a principle has neither a resource nor a stated gap,
  PRINCIPLES.md and the ledger disagree, a term is outside its vocabulary, a
  source is let in under terms its licence forbids, a source whose page was not
  read is anything but blocked, or a rule or tuning record breaks the above.
  Ten resources were not read in full: four in part, four described only by what
  others say of them, and two (rulehound.com and a SANS-hosted file) that could
  not be identified; their hosts are refused by the environment's network policy.
  [docs/resources.md](docs/resources.md) lists them and is generated from the
  data. No principle is yet `held`.
- **The first rules, and the normal form they are held in** ([`catalogue/rules/`](catalogue/rules/README.md)).
  Eight rules from [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
  (MIT, at a pinned commit): three Sigma, two YARA, three Suricata. Each is held in
  its source form, unchanged and checked by hash, and in a normal form, one for each
  kind of thing a rule runs over (records, bytes, packets) under one shared header.
  A field set of nine fields ([`fields.json`](catalogue/fields.json), ECS spelling
  where ECS has a leaf, Sigma aliases) and the mapping of four shapes of source
  record onto it ([`mappings.json`](catalogue/mappings.json), transcribed from
  `sigma_records.py`) are declared as data; a rule over records is held only if at
  least one shape maps every field it names, and the rows for the shapes it cannot
  run on are defined. Translators for the three methods
  ([`catalogue/translate`](catalogue/translate/translate.go)) accept closed subsets and
  refuse the rest by naming the construct, each checking its own work; a test
  translates every held rule's source form again on every run and requires exactly
  the recorded normal form, and asks the real `yara` and `suricata` where they are
  installed. A rule's version is worked out from its normal form, never stored. A
  test holds the scanner to never importing the translators. Dependency added:
  `go.yaml.in/yaml/v3`, used only by the translators.
- The Go gate godaemonhunter uses: `make conform`, `make lint` with the pinned
  golangci-lint, the structural lint, and CI with `all_green`. libyara is
  installed for goyara, and both modules are gated.

### Changed

- **The hayabusa lane asks for the rules that need file or registry auditing**
  (`--enable-sacl-rules`). Hayabusa 4.6 leaves them out by itself, and whether a host
  had auditing is in its evidence.
- goyara v0.1.1 reads archives with gomount v0.6.0 (v0.5.0), whose
  `golang.org/x/text` is free of CVE-2026-56851. Both modules name Go 1.27.5.
- `contract.yml` is written in block form, byte for byte the copy GoDFIR-toolz drives
  the image by, so that the image's build can compare the two. No variable, default or
  exit code changes.
- The rule importers take DetectRaptor of 20 December and ET Open's rules for
  Suricata 8.0 where a build names nothing else.
- The module paths are now `github.com/Get-Sybers/DeezzDetections` and
  `github.com/Get-Sybers/DeezzDetections/goyara`.
- goyara's end-to-end test installs gomount from its published module
  (`GOMOUNT_VERSION`, default the image's 0.4.0). `GOMOUNT_DIR` still builds
  it from a local checkout.

### Fixed

- **The disk image scan kept no hit when one file could not be read.** gomount ends
  with exit 2 then, and the lane took any exit but 0 for a failed item: on a freshly
  made NTFS image that was every scan. It is a warning now, as goyara's exit 2 is.
- The code now passes golangci-lint, with no change in behaviour:
  - errors are matched with `errors.As` and `errors.Is`, not type assertions;
  - ignored errors are discarded explicitly;
  - unused code is removed;
  - goyara no longer names the deprecated `tar.TypeRegA`, which the tar
    reader already reports as `TypeReg`.

### Removed

- The image's `Dockerfile` and its contract test with fixtures. GoDFIR-toolz
  builds and tests the image, as it does for godaemonhunter.
