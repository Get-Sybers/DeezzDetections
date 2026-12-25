# Third-party notices

What this repository holds of other people's work, and under whose terms.

**Rules held in the catalogue** are the one thing it ships: they are described
first, with the notice their licence requires. **Everything else below is only
fetched** by this repository's fetchers and converters when the `signatures`
image is built (URLs, commit pins, sha256 manifests; the content lands inside
the image, which [GoDFIR-toolz](https://github.com/Get-Sybers/GoDFIR-toolz)
builds). Whoever publishes a built image is redistributing what it bakes, and
these terms then bind them.

Each rule the catalogue holds carries its source, author, licence and upstream
version ([PRINCIPLES.md](PRINCIPLES.md), P1 and P2), and its licence binds this
repository too. A rule is brought in only from a source whose licence the
register ([`catalogue/sources.json`](catalogue/sources.json)) marks as allowing
it; sources under copyleft, source-available, unstated or conflicting terms are
at most fetched, never stored here.

## Rules held in the catalogue — ThreatDefence/agentic-attack-detections (MIT)

Eight rules, taken from
[ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
at commit `9c1e78f25bfe4feb66e2d9766c2b84da8cb0a788`, retrieved 2026-12-02: three
Sigma rules (`frameworks/ares/sigma/process_creation/`), two YARA rules
(`frameworks/artex/yara/artex.yar`) and three Suricata rules
(`frameworks/artex/suricata/artex.rules`, sids 3800001 to 3800003). Each is kept
twice: as its source wrote it, unchanged, under
[`catalogue/rules/source/`](catalogue/rules/source/), and in the normal form in
its record under [`catalogue/rules/`](catalogue/rules/README.md). Each record
names its upstream path, id, author and licence. The choice of rules is recorded
in [`catalogue/rules/picks/`](catalogue/rules/picks/agentic-attack-detections.json).

The licence is MIT, and its notice, which must stay with these rules, reads:

> MIT License
>
> Copyright (c) 2026 ThreatDefence Pty Ltd and contributors
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.

The Suricata rules name no author; their records say so, and give the
licence's copyright holder.

## DetectRaptor YARA content — fetched at the `signatures` image build

[`detectraptor.py`](detectraptor.py) downloads the YARA
rulesets from [mgreen27/DetectRaptor](https://github.com/mgreen27/DetectRaptor)
— commit-pinned, per-asset sha256-verified, or read from a checkout of the
commit a build chose — and merges them into the image at
`/opt/dxdfir/yara-rules/detectraptor/detectraptor.yar`. Terms are layered:

- **DetectRaptor itself declares no repository-level licence.** Treat the
  aggregation as all-rights-reserved beyond the fetching-for-use its README
  invites; do not redistribute the merged file.
- **Each rule carries its own provenance** — upstream is a YARA-Forge-style
  aggregation and every rule's `meta` block records `author`, `source_url`
  and `license_url` (Neo23x0 signature-base, Mandiant, Arkbird_SOLG, …). The
  merge keeps those blocks byte-for-byte; the per-rule licences (mostly
  DRL/CC/Apache) govern the rules.
- DetectRaptor's **VQL artifacts and CSV lookups are not fetched** — they
  need a Velociraptor server this pipeline does not run.

## Emerging Threats Open (Suricata rules) — fetched at the `signatures` image build

[`suricata_rules.py`](suricata_rules.py) downloads the
[ET Open](https://rules.emergingthreats.net/open/) ruleset — the
version-pinned tarball published per Suricata engine release — and
concatenates its `*.rules` into the image at
`/opt/dxdfir/suricata-rules/suricata.rules`. ET Open is published under the
BSD-style licence in the tarball's `LICENSE` file; it travels with the rules
inside the image.

## Hayabusa and its Sigma rules — fetched at the `signatures` image build

The pinned [Yamato-Security/hayabusa](https://github.com/Yamato-Security/hayabusa)
release zip (sha256-verified against the release's published checksums)
carries the binary (AGPL-3.0) and its bundled Sigma/Hayabusa rules (per-rule
licences, largely DRL); both stay inside the image at `/opt/dxdfir/hayabusa`.

## Zircolite and its Sigma rulesets — fetched at the `signatures` image build

The pinned [wagga40/Zircolite](https://github.com/wagga40/Zircolite) release
bundle (`ZIRCOLITE_VERSION`, sha256-verified against the release's
`SHA256SUMS`) lands in the image at `/opt/dxdfir/zircolite`. Terms are
layered:

- **Zircolite itself is LGPL-3.0-or-later** (`LICENSE` in the bundle). The
  standalone bundle also carries its embedded Python runtime and dependencies,
  each under its own terms, listed in the bundle's `THIRD_PARTY_LICENSES`.
  Both files stay in the image beside the binary.
- **The rulesets keep their sources' licences**: there is no single licence
  for `rules/`. The two the `zircolite` sub-tool runs by default,
  `rules_windows_merged.json` and `rules_linux.json`, are SigmaHQ rules
  converted with pySigma, under the
  [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License).
  The other community rulesets the bundle ships are selectable by path; each
  source's licence text is in `rules/licenses/`, and `rules/release-manifest.json`
  records every file's source, licence and revision. The build keeps both.
- The build drops only the bundle's manual (`docs/`, `pics/`) and the
  byte-identical second copies of `rules/` and `gui/` under `_internal/`.
- **Records mode's rulesets** (`/opt/dxdfir/zircolite/records`) are SigmaHQ
  rules too, under the same DRL-1.1: a build stage fetches
  [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) at the commit the
  bundle's own rulesets come from (`SIGMA_COMMIT`, checked against the
  fetched tree) and [`sigma_records.py`](sigma_records.py)
  converts them with pySigma (LGPL-2.1, build stage only, not in the image)
  onto the Go parsers' record fields. SigmaHQ's licence file travels beside
  them as `LICENSE.SigmaHQ`; each converted rule keeps its title, id, author
  and references.


## libyara and go-yara — linked by `goyara`

`goyara` links [VirusTotal/yara](https://github.com/VirusTotal/yara)
(BSD-3-Clause) through [hillu/go-yara](https://github.com/hillu/go-yara)
(BSD-2-Clause, the `go.mod` pin). The image builds libyara from the release tag
its Dockerfile pins.

## go.yaml.in/yaml/v3 — linked by the translators, not by the scanner

[`catalogue/translate`](catalogue/translate/translate.go) reads Sigma rules with
[go.yaml.in/yaml/v3](https://github.com/yaml/go-yaml) (MIT, with parts under
Apache-2.0; its `LICENSE` and `NOTICE` travel with the module). It is a
build-time tool: `signatures-entry` does not import it, and a test
(`boundary_test.go`) fails if it ever does.
