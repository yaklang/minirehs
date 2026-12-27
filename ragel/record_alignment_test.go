package ragel

import "testing"

func TestJSONRecordFoldAlignment(t *testing.T) {
	q := testRecordPlan(t)
	text, err := q.JSONStrings()
	if err != nil {
		t.Fatal(err)
	}
	p := jsonTestPlan(t, JSONContainerSpec{Keys: text, Strings: text, TextMarks: true})
	layer := CompilePercentPlan(PercentOptions{})
	var a, b JSONRecordIndex
	var c JSONCursor
	for _, tc := range []struct {
		src  string
		want bool
	}{
		{"{\"key\":\"true\"}", true},
		{"{\"key\":true}", false},
		{"{\"key\":false}", false},
		{"{\"key\":[1,null]}", false},
		{"{\"key\":\"\\u0061\"}", false},
		{"{\"key\":1e2}", true},
		{"{\"key\":[1,2,3]}", true},
		{"{\"key\":true", false},
		{"{\"key\":\"val\"}", true},
	} {
		data := []byte(tc.src)
		_ = a.Reset(0, len(data))
		_ = b.Reset(0, len(data))
		cursor := q.Quotes(data)
		for {
			if _, ok := cursor.NextRecord(nil, &a); !ok {
				break
			}
		}
		p.ReadInto(data, 0, &c)
		var e JSONEvent
		for c.Next(&e) {
			b.Observe(&c, e)
		}
		b.Finish()
		for _, idx := range []*JSONRecordIndex{&a, &b} {
			if idx.FoldStable() != tc.want {
				t.Fatalf("input %q status %v stable %v", tc.src, idx.Status(), idx.FoldStable())
			}
			sc := &Scratch{}
			s := &sc.Stats
			s.NormLen = len(data)
			s.BytesTotal = len(data) + 2
			s.SingleLayerURL = true
			s.HasDecoded = true
			s.URLEncBytes = 3
			s.RawByteMask[0] = 1 << '%'
			s.NormByteMask[0] = 1 << '"'
			if layer.AlignedRecord(sc, len(data), idx) != tc.want {
				t.Fatal("aligned", tc.src)
			}
			s.RawByteMask[0] |= 1 << '+'
			s.QueryPlusDecoded = true
			if layer.AlignedRecord(sc, len(data), idx) {
				t.Fatal("mixed plus policy")
			}
			s.QueryPlusDecoded = false
			if layer.AlignedRecord(sc, len(data)-1, idx) {
				t.Fatal("truncated")
			}
			s.NormByteMask[0] |= 1 << '%'
			if layer.AlignedRecord(sc, len(data), idx) {
				t.Fatal("new layer")
			}
		}
	}
}
