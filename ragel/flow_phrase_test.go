package ragel

import "testing"

type flowProof struct {
	n, omitted   int
	raw, derived [3]PhraseFacts
	status       GrammarStatus
}

func (s *flowProof) CommitField(v FlowOutput) {
	f := v.Facts()
	r, ok := v.Phrase(RawView)
	if !ok {
		s.omitted++
		return
	}
	s.raw[s.n] = r
	s.status |= r.Status
	if f.Derived.View != RawView {
		d, ok := v.Phrase(f.Derived.View)
		if ok {
			s.derived[s.n] = d
			s.status |= d.Status
		}
	}
	s.n++
}

func TestFlowPhraseOneSource(t *testing.T) {
	p, err := CompilePhrase(PhraseSpec{MaxBytes: 16, Separators: " ", States: []PhraseState{
		{Name: "book", Rules: []PhraseRule{{Pattern: "book", Next: "title", Entered: 1}}},
		{Name: "title", Rules: []PhraseRule{{Pattern: "[a-z]+", Output: 2}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	spec := FlowSchema{Grammar: Schema{Grammar: Grammar{Triggers: []Trigger{
		{When: InRole(1), Enable: ProjectPercent}, {When: InRole(2), Enable: ProjectForm},
	}}}, Bindings: []FlowBinding{
		{Part: FlowContent, Role: 1, Phrase: p},
		{Part: entryEscapedName, Role: 3},
		{Part: entryEscapedValue, Role: 2, Phrase: p},
	}}
	plan, err := fixtureFlow(spec)
	if err != nil {
		t.Fatal(err)
	}
	var cursor FlowCursor
	var sink flowProof
	for _, tc := range []struct {
		text                                  string
		kind                                  FlowKind
		starts, forks, bytes, shared, omitted int
		raw, derived                          uint64
		status                                GrammarStatus
	}{
		{"book title", entryPlain, 1, 0, 10, 10, 0, 2, 2, 0},
		{"book%20title", entryPlain, 1, 1, 11, 4, 0, 0, 2, 0},
		{"book ti%74le", entryPlain, 1, 1, 11, 7, 0, 0, 2, 0},
		{"%62ook title", entryPlain, 1, 1, 11, 0, 0, 0, 2, 0},
		{"n=book+title&z=bad", entryEscaped, 2, 1, 13, 6, 2, 0, 2, 0},
		{"n=bad&z=book+title", entryEscaped, 2, 1, 13, 6, 2, 0, 0, 0},
		{"n=red+title", entryEscaped, 1, 1, 1, 1, 1, 0, 0, 0},
		{"book abcdefghijklmnop", entryPlain, 1, 0, 16, 16, 0, 0, 0, Overflow},
	} {
		data := []byte(tc.text)
		for cut := 0; cut <= len(data); cut++ {
			sink = flowProof{}
			if err := cursor.Reset(plan, tc.kind, 31, &sink); err != nil {
				t.Fatal(err)
			}
			if _, err := cursor.Feed(data[:cut], false); err != nil {
				t.Fatal(err)
			}
			if _, err := cursor.Feed(data[cut:], true); err != nil {
				t.Fatal(err)
			}
			a := cursor.Stats()
			if sink.n != tc.starts || sink.omitted != tc.omitted || sink.raw[0].Output != tc.raw || sink.derived[0].Output != tc.derived ||
				sink.status != tc.status || a.PhraseStarts != tc.starts || a.PhraseForks != tc.forks || a.PhraseBytes != tc.bytes || a.PhraseShared != tc.shared {
				t.Fatalf("input %q cut %d: %+v %+v", tc.text, cut, sink, a)
			}
		}
	}
	b := []byte("n=book%20title&z=blue")
	if a := testing.AllocsPerRun(200, func() {
		sink = flowProof{}
		_ = cursor.Reset(plan, entryEscaped, 31, &sink)
		_, _ = cursor.Feed(b, true)
		if sink.derived[0].Output != 2 {
			panic("lost phrase")
		}
	}); a != 0 {
		t.Fatal("allocations", a)
	}
}
