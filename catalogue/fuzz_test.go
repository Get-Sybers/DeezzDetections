package catalogue

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// FuzzRule: a stranger wrote the title, the id and the logic of a rule. Whatever
// they hold, the checks end and say the same twice, a form with nothing wrong is
// the same when it is read back, and the rule has its one row in the document.
func FuzzRule(f *testing.F) {
	base := map[string]func() Rule{}
	for _, rule := range []func() Rule{validRule, bytesRule, packetsRule} {
		r := rule()
		normal, err := json.Marshal(r.Logic.Normal)
		if err != nil {
			f.Fatal(err)
		}
		base[r.Logic.Normal.Over] = rule
		f.Add(r.Title, normal)
	}
	f.Add("a|b\\", []byte(`{"over":"records","class":"process-start","platform":"windows","match":{"not":{"field":"process.pid","op":"equals","value":"1"}}}`))
	f.Fuzz(func(t *testing.T, title string, record []byte) {
		var n Normal
		if readJSON(fstest.MapFS{"r.json": {Data: record}}, "r.json", &n) != nil {
			return
		}
		rule, ok := base[n.Over]
		if !ok {
			return
		}
		r := rule()
		r.Title, r.Origins[0].ID, r.Logic.Normal = title, title, &n
		c := valid()
		c.Rules = []Rule{r}
		wrong := c.Problems()
		if again := c.Problems(); !slices.Equal(wrong, again) {
			t.Errorf("the checks say %q and then %q", wrong, again)
		}
		if len(wrong) == 0 {
			written, err := json.Marshal(r.Logic.Normal)
			back := Rule{Logic: Logic{Normal: new(Normal)}}
			if err != nil || readJSON(fstest.MapFS{"r.json": {Data: written}}, "r.json", back.Logic.Normal) != nil || back.Version() != r.Version() {
				t.Errorf("%s reads back as another form: %s", record, written)
			}
		}
		_, table, _ := strings.Cut(c.Markdown(), "\n## 6. Rules\n")
		_, rows, _ := strings.Cut(table, "| --- |\n")
		if strings.IndexAny(rows, "\r\n") != len(rows)-1 || cellEnds(rows) != 7 {
			t.Errorf("not one row of six cells: %q", rows)
		}
	})
}

// cellEnds counts the pipes that end a cell: those with no backslash before
// them that is not itself escaped.
func cellEnds(row string) int {
	n := 0
	for i := 0; i < len(row); i++ {
		switch row[i] {
		case '\\':
			i++
		case '|':
			n++
		}
	}
	return n
}
