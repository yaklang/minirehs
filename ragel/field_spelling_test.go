package ragel

import "testing"

func TestFormSpellingRequiresSourceAndPolicy(t *testing.T) {
	for _, tc := range []struct {
		v                 string
		form, escaped, ok bool
	}{
		{"Te%41+%2B", true, false, true},
		{"Te%41%2B", false, false, true},
		{"Te%41+%2B", false, false, false},
		{"Te%41+%2B", true, true, false},
		{"%25", true, false, true},
		{"%0A", true, false, false},
		{"%00", true, false, false},
		{"Tea%2", true, false, false},
		{"茶", true, false, false},
	} {
		p := CompilePercentPlan(PercentOptions{PlusAsSpace: tc.form, EscapedPlusAsSpace: tc.escaped, AllowMalformed: true, PreserveEscapedNUL: true})
		v := []byte(tc.v)
		dst := make([]byte, len(v))
		plain := p.Project(dst[:0], v, nil)
		if plain.FormSpelling(v).Valid() {
			t.Fatal("unbound projection shared a field")
		}
		q := p.ProjectField(dst[:0], v, nil)
		f := q.FormSpelling(v)
		if f.Valid() != tc.ok {
			t.Fatalf("%v validity %t", tc, f.Valid())
		}
		var cursor LexemeCursor
		cursor, ok := cursor.WithForm(v, f)
		if ok != tc.ok {
			t.Fatal("unexpected cursor acceptance")
		}
		if tc.ok {
			if value, width := cursor.FormByte(v[2:], 2, 2); len(v) > 4 && (value != 'A' || width != 3) {
				t.Fatal("lost case/width")
			}
		}
		copyV := append([]byte(nil), v...)
		_, copied := cursor.WithForm(copyV, f)
		_, sliced := cursor.WithForm(v[1:], f)
		if q.FormSpelling(copyV).Valid() || q.FormSpelling(v[1:]).Valid() || copied || sliced {
			t.Fatal("borrowed another source or partial view")
		}
	}
}
