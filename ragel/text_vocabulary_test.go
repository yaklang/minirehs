package ragel

import (
	"reflect"
	"testing"
)

func TestTextVocabularyBothReaders(t *testing.T) {
	ep, err := CompileEscapePlan(EscapeOptions{ByteOnly: true, KeepUnknown: true, Hex8: "xX", Hex16: "uU", Codes: []EscapeCode{{Code: 't', Value: '\t'}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "a b", "a\\b"} {
		if _, err := CompileTextVocabulary([]string{bad}, true, " ", ep); err == nil {
			t.Fatal("accepted reserved spelling")
		}
	}
	v, err := CompileTextVocabulary([]string{"name", "light", "shade", "NAME"}, true, " \t", ep)
	if err != nil {
		t.Fatal(err)
	}
	for k, id := range map[string]uint16{"NAME": 1, " LiGht ": 2, "sha de": 0, "\\u0073hade": 3, "sh\\x61de": 3, "\\x4": 0, "namez": 0, "\\unone": 0, "\\u016eame": 0} {
		if got := v.Lookup([]byte(k)); got.ID != id {
			t.Fatalf("got %v for %q", got, k)
		}
	}
	base := testRecordPlan(t)
	q, err := base.WithWords(v)
	if err != nil {
		t.Fatal(err)
	}
	text, err := q.JSONStrings()
	if err != nil {
		t.Fatal(err)
	}
	p := jsonTestPlan(t, JSONContainerSpec{Keys: text, Strings: text, TextMarks: true})
	data := []byte("{\"Name\":\" light \",\"ignored\":[\"night\",{\"\\u0073HADE\":\"\\tname\"}],\"shAde\":\"lightBlue\"}")
	ids := []uint16{1, 2, 0, 0, 3, 1, 3, 0}
	want := func(i int, w QuotedWord) {
		if i >= len(ids) || w.ID != ids[i] || w.ID != 0 && w.Escaped != (i == 4 || i == 5) {
			t.Fatalf("word %d %+v", i, w)
		}
	}
	for _, count := range []bool{true, false} {
		var a, b QuoteCounts
		var lhs, rhs *QuoteCounts
		if count {
			lhs, rhs = &a, &b
		}
		x, y := base.Quotes(data), q.Quotes(data)
		var idx JSONRecordIndex
		_ = idx.Reset(0, len(data))
		i := 0
		for {
			left, ok := x.Next(lhs)
			right, ok2 := y.NextRecord(rhs, &idx)
			if left != right || ok != ok2 || !reflect.DeepEqual(a, b) {
				t.Fatal("vocabulary changed other observations")
			}
			if !ok {
				break
			}
			want(i, y.Word())
			i++
		}
		if i != len(ids) || !idx.Complete() || y.Word().ID != 0 {
			t.Fatal("quote scope")
		}
	}
	var r JSONContainerReader
	for split := 0; split <= len(data); split++ {
		if err = r.Reset(p, 0); err != nil {
			t.Fatal(err)
		}
		i, pos := 0, 0
		for j, end := range []int{split, len(data)} {
			for {
				var e JSONEvent
				n, ok, err := r.Next(data[pos:end], j == 1, &e)
				if err != nil {
					t.Fatal(err)
				}
				pos += n
				if !ok {
					break
				}
				if e.Kind == JSONKey || e.Kind == JSONStringValue {
					want(i, r.QuotedWord())
					i++
				}
			}
		}
		if i != len(ids) || pos != len(data) {
			t.Fatalf("split %d read %d keys %d", split, pos, i)
		}
	}
}
