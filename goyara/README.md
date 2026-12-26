# `goyara` — scan gomount's tar stream, or files and their archives, with YARA

goyara reads a tar archive on stdin — one entry per file, as `gomount stream`
emits — and scans each file's bytes with a compiled YARA ruleset, writing one
JSON record per rule hit. It does no disk or NTFS parsing itself; `gomount`
walks the image and streams the files, goyara scans them:

```text
gomount stream evidence.E01 | goyara --rules detectraptor.yar
```

Given files instead, goyara scans each one where it lies, and the members of
the archives among them:

```text
goyara --rules detectraptor.yar -- download.rar book.epub
```

- Each file's own bytes are scanned whole, so a rule on a container (its
  headers, the member names it records) sees all of it.
- When gomount's [`archive`](https://github.com/Get-Sybers/gomount) package
  recognises the file as an archive by its content (ZIP and what is built on it,
  such as EPUB, CBZ and OOXML; RAR 1.5 to 5, CBR and solid archives included; 7z;
  tar, bare or compressed; ISO 9660, UDF and CAB), every member is scanned too.
  Its bytes come straight from gomount's decoder and are scanned in memory, up
  to `--max-bytes`. Archives inside archives are opened in turn. Nothing is
  unpacked to disk.
- A hit on a member names it `<file>!<member>`, and a member of a nested archive
  `<file>!/outer.zip!/inner/file`.
- What gomount could not read is reported, never passed as clean: an
  encrypted member, a truncated or corrupt archive, an unsupported method, or a
  limit reached. Each is one record:

  ```text
  {"tool":"goyara","kind":"uninspected","source":"file","target":<file or file!member>,"format":<archive format>,"outcome":"encrypted|truncated|corrupt|unsupported|limit","detail":...}
  ```

- `--max-members`, `--max-unpacked` and `--max-depth` bound the work one archive
  can cause (gomount's defaults: 500,000 members, 32 GiB, 5 levels).
- The summary on stderr adds `members_scanned`, `members_capped` (members longer
  than `--max-bytes`, scanned up to it) and `uninspected`. Exit 2 also means
  something was uninspected.

- `--rules FILE` — YARA rules, source or compiled (default `/opt/dxdfir/yara-rules/detectraptor/detectraptor.yar`). A source file is compiled, its `include`s resolved from its own directory; a file `--compile-to` (or `yarac`) saved is loaded as it is, and must come from the same libyara version.
- `--compile-to OUT` — compile `--rules`, save the result to OUT and exit. Loading compiled rules takes a fraction of the time compiling them does, which matters when goyara runs once per file.
- `--json OUT` — write JSONL match records here; `-` is stdout (default `-`).
- `--max-bytes N` — per-file scan cap in bytes (default 33554432); a larger file is scanned up to the cap.

Each hit is one JSON object:

```text
{"tool":"yara","source":"disk","rule":<name>,"namespace":<ns>,"target":<file path>,"tags":[...],"strings":[{"name":...,"offset":...,"data":...}]}
```

A `{"rules","files_scanned","matches","errors"}` summary prints on stderr (in
file mode with the counts above). The
exit code is 0 on a clean scan, 1 on a fatal error (bad rules or arguments), and
2 when the scan completed but some files could not be read.

goyara links libyara through cgo (`github.com/hillu/go-yara/v4`), so unlike the
static go\* tools it needs libyara at build and runtime: build it where it runs,
against the libyara it will load (Debian 13's `libyara-dev` 4.5.2 for
`libyara10`). It ships in the
`get-sybers/signatures` image, which installs libyara and bakes the DetectRaptor
ruleset, alongside the `gomount` binary it consumes.

## The end-to-end pipe test

`test/e2e.sh` proves the whole signature-scanning path —
`gomount stream <image> | goyara --rules <rules>` — without any real evidence
image and without any mount, FUSE, kernel driver, or privilege: an `mkntfs`
superfloppy in a plain file is walked in-process by gomount into a tar on
stdout, and goyara scans each entry's bytes with compiled libyara rules.
gomount owns ALL disk/NTFS parsing; goyara only consumes the tar (stdin —
it takes no positional tar argument; `--json -` puts records on stdout, the
summary JSON on stderr). A parser bug is a Go panic and a rules/file bug a
libyara return code, never host RCE, so like gomount's userspace test it has
**no environment SKIP path**: given `ntfs-3g` (fixture builders), libyara-dev
(the cgo build) and a Go toolchain it must reach a verdict, in CI included.
Unprivileged recipe:

```sh
docker run --rm -v "$PWD:/src" -w /src golang:trixie bash -c '
  export DEBIAN_FRONTEND=noninteractive PATH=$PATH:/usr/local/go/bin
  apt-get update -qq
  apt-get install -y -qq ntfs-3g libyara-dev pkg-config
  bash goyara/test/e2e.sh'
```

It asserts exactly ONE JSON match record, for rule `detectraptor_smoke` on
`/hit.txt`, a stderr summary with `matches>=1` and `files_scanned>=2`, and
the source image's sha256 unchanged across the pipe (exit 0 proven, exit 2
failed). The marker file is deliberately LARGE (>1 cluster) so its NTFS
`$DATA` is **non-resident**: the marker bytes then live only in the file's
data clusters, not inside the `$MFT` record — gomount's walk streams the
NTFS metafiles too, and a small resident `hit.txt` would surface the marker
in `/$MFT` as a second match. A diagnostic pass prints the marker's true
entry-count across the stream so the property is visible, not assumed.

## Releases

A release is a tag `goyara/vX.Y.Z` on main: the Go module proxy serves the
module at that version, for a consumer to build from and pin by checksum. The
`Release goyara` workflow then runs the repository's YARA import
([`detectraptor.py`](../detectraptor.py)), proves goyara compiles the result,
and attaches `detectraptor.yar` and its `detectraptor.yar.sha256` to the
release: the ruleset goyara is released with.
