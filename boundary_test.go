package main

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// P16: the scanner reads only the normal form. The packages that read source
// forms (Sigma YAML, YARA, Suricata text) are the translators under
// catalogue/translate and the YAML library they use; the scanner binary must
// import neither, so that everything it can read of a rule is the JSON of its
// normal form. The translators are a build-time tool, in the same module only
// so that they share the catalogue's types.
func TestScannerDoesNotImportTheTranslators(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no source files to check: %v", err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(path, "catalogue/translate") || strings.Contains(path, "yaml") {
				t.Errorf("%s imports %s: the scanner may read only the normal form (P16)", name, path)
			}
		}
	}
}
