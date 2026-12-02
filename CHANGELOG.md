# Changelog

All notable changes are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the major version
is `0`, anything may change without notice.

## [Unreleased]

### Added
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
- **The catalogue's register of sources, begun** ([`catalogue/`](catalogue/README.md)).
  The 41 URLs of [issue 3](https://github.com/Get-Sybers/DeezzDetections/issues/3)
  are held as 38 resources, each categorised by role, forms, platforms and
  artefacts from closed vocabularies, with its licence as read and what may be
  done with it, and each placed within the principles it bears on (122
  assignments). A ledger accounts for all twenty principles of PRINCIPLES.md:
  what exists for each and what comes next. `go test ./catalogue`, part of
  `make conform`, fails if a URL is left behind or held twice, a resource is
  assigned to no principle, a principle has neither a resource nor a stated gap,
  PRINCIPLES.md and the ledger disagree, a term is outside its vocabulary, a
  source is let in under terms its licence forbids, or a source that was not read
  is anything but blocked. Six resources could not be read (their hosts are
  refused by the environment's network policy) and four only in part; they are
  listed in [docs/resources.md](docs/resources.md), which is generated from the
  data. No rule is held yet, and no principle is yet `held`.
- The Go gate godaemonhunter uses: `make conform`, `make lint` with the pinned
  golangci-lint, the structural lint, and CI with `all_green`. libyara is
  installed for goyara, and both modules are gated.

### Changed
- The module paths are now `github.com/Get-Sybers/DeezzDetections` and
  `github.com/Get-Sybers/DeezzDetections/goyara`.
- goyara's end-to-end test installs gomount from its published module
  (`GOMOUNT_VERSION`, default the image's 0.4.0). `GOMOUNT_DIR` still builds
  it from a local checkout.

### Fixed
- The code now passes golangci-lint, with no change in behaviour:
  - errors are matched with `errors.As` and `errors.Is`, not type assertions;
  - ignored errors are discarded explicitly;
  - unused code is removed;
  - goyara no longer names the deprecated `tar.TypeRegA`, which the tar
    reader already reports as `TypeReg`.

### Removed
- The image's `Dockerfile` and its contract test with fixtures. GoDFIR-toolz
  builds and tests the image, as it does for godaemonhunter.
