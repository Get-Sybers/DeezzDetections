// goyara file mode — scan files on disk, and the members of the archives among
// them, with nothing unpacked to disk.
//
// Each file is scanned twice over. First its own bytes, whole: libyara reads
// the file itself, so a rule on the container (its headers, the member names it
// records) sees all of it. Then, when gomount's archive package recognises the
// file as an archive by its content, every member: each one's bytes come
// straight from gomount's decoder, nested archives are opened in turn, and each
// member is scanned in memory, bounded by the per-file cap. What gomount could
// not read (an encrypted member, a damaged or truncated archive, an unsupported
// method, a limit reached) is reported as an uninspected record, so a consumer
// can tell "scanned and clean" from "could not be looked at".
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	yara "github.com/hillu/go-yara/v4"

	"github.com/Get-Sybers/gomount/archive"
)

// uninspected is the record for what could not be scanned:
//
//	{"tool":"goyara","kind":"uninspected","source":"file","target":<file or file!/member>,
//	 "format":<the archive's format>,"outcome":<why>,"detail":<the decoder's words>}
//
// outcome is gomount's: encrypted, truncated, corrupt, unsupported or limit.
type uninspected struct {
	Tool    string `json:"tool"`
	Kind    string `json:"kind"`
	Source  string `json:"source"`
	Target  string `json:"target"`
	Format  string `json:"format,omitempty"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

// fileTally is what scanning files found, for the summary.
type fileTally struct {
	Files       int // files whose own bytes were scanned
	Members     int // archive members scanned
	Capped      int // members larger than the cap, scanned only up to it
	Uninspected int // members or archives that could not be read, past the reported ones included
	Errors      int // files that could not be opened or scanned
}

// FileOptions tunes a file scan: Options for the scan, Limits for the archives.
type FileOptions struct {
	Options
	Limits archive.Limits // the zero value is archive.DefaultLimits
}

func (o FileOptions) limits() *archive.Limits {
	if o.Limits == (archive.Limits{}) {
		l := archive.DefaultLimits
		return &l
	}
	l := o.Limits
	return &l
}

// memberTarget names a member as "<file>!<member path>". gomount roots a
// member's path at "/" and nests the members of an archive inside an archive
// under "<its path>!/", so a member two archives down reads
// "/dl/a.zip!/b.rar!/c.exe".
func memberTarget(file, member string) string {
	if member == "" || member == "/" {
		return file
	}
	return file + "!" + member
}

// ScanFiles scans each path in turn, calling emit for every match record and
// every uninspected record. A file that cannot be opened or scanned is counted
// in Errors and the rest are still scanned; err is non-nil only when emit
// itself failed.
func ScanFiles(rules *yara.Rules, paths []string, emit func(any) error, opts FileOptions) (fileTally, error) {
	var t fileTally
	for _, p := range paths {
		if err := scanFile(rules, p, emit, opts, &t); err != nil {
			var ee *emitError
			if errors.As(err, &ee) {
				return t, ee.err
			}
			t.Errors++
			fmt.Fprintf(os.Stderr, "goyara: %s: %v\n", p, err)
		}
	}
	return t, nil
}

// emitError marks a failure to write output, which ends the scan.
type emitError struct{ err error }

func (e *emitError) Error() string { return e.err.Error() }
func (e *emitError) Unwrap() error { return e.err }

func scanFile(rules *yara.Rules, path string, emit func(any) error, opts FileOptions, t *fileTally) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("not a regular file")
	}
	source := opts.source()
	timeout := opts.timeout()

	// The file's own bytes, whole: libyara reads them through the descriptor
	// already open, so the file scanned is the one walked below.
	var matches yara.MatchRules
	if err := rules.ScanFileDescriptor(f.Fd(), 0, timeout, &matches); err != nil {
		return fmt.Errorf("scan: %w", err)
	}
	t.Files++
	for _, m := range matches {
		if err := emit(record(m, path, source)); err != nil {
			return &emitError{err}
		}
	}

	a, ok := archive.Open(f, st.Size(), archive.Options{
		Name:   filepath.Base(path),
		Limits: opts.limits(),
		Dir:    os.DirFS(filepath.Dir(path)), // the other parts of a multi-part set
	})
	if !ok {
		return nil
	}
	limit := opts.maxBytes()
	var memberErr error
	rep, walkErr := a.Walk(func(it *archive.Item) error {
		if it.Type != archive.File || !it.Readable() {
			return nil // no bytes to scan; why not, if anything, is in the report
		}
		r, err := it.Open()
		if err != nil {
			return nil
		}
		// A read error ends the member early and is in the report; the bytes
		// before it are still scanned.
		buf, _ := io.ReadAll(io.LimitReader(r, limit))
		if int64(len(buf)) == limit && (it.Size < 0 || it.Size > limit) {
			t.Capped++
		}
		var mm yara.MatchRules
		if err := rules.ScanMem(buf, 0, timeout, &mm); err != nil {
			t.Errors++
			fmt.Fprintf(os.Stderr, "goyara: %s: scan: %v\n", memberTarget(path, it.Path), err)
			return nil
		}
		t.Members++
		for _, m := range mm {
			if err := emit(record(m, memberTarget(path, it.Path), source)); err != nil {
				memberErr = &emitError{err}
				return memberErr
			}
		}
		return nil
	})
	if memberErr != nil {
		return memberErr
	}
	if walkErr != nil {
		return fmt.Errorf("walk: %w", walkErr)
	}
	if rep == nil {
		return nil
	}
	for _, pr := range rep.Problems {
		if err := emit(uninspected{
			Tool:    "goyara",
			Kind:    "uninspected",
			Source:  source,
			Target:  memberTarget(path, pr.Path),
			Format:  string(pr.Format),
			Outcome: string(pr.Outcome),
			Detail:  pr.Detail,
		}); err != nil {
			return &emitError{err}
		}
	}
	t.Uninspected += rep.Count()
	return nil
}
