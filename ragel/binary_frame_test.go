package ragel

import "testing"

func testSpanLexicon(t *testing.T) *BinaryLexicon {
	t.Helper()
	cls, e := CompileASCIIClassifier([]string{"cat"}, 12)
	if e != nil {
		t.Fatal(e)
	}
	nodes := []FrameNode{
		{Op: FrameSelect, Choices: []FrameChoice{{Bytes: "a", Emit: 4, Next: 2}}},
		{Op: FrameCount, Width: 2, Next: 3, Empty: 4, Max: 3},
		{Op: FrameBlob, Width: 1, Min: 1, Next: 3, Advance: true, Empty: 4, Whole: cls},
		{Op: FrameSelect, Choices: []FrameChoice{{Bytes: "!"}}},
	}
	p, e := CompileBinaryLexicon(BinarySpec{Prefixes: [][]string{{"z"}}, Layout: &BinaryFrame{Prefix: 1, Nodes: nodes}})
	if e != nil {
		t.Fatal(e)
	}
	nodes[0].Choices[0].Next = 0
	return p
}
func TestCountedFramePartialAndBounds(t *testing.T) {
	p := testSpanLexicon(t)
	for _, tc := range []struct {
		s      string
		status GrammarStatus
		end    int
		bits   uint64
	}{
		{"za\x00\x02\x03cat\x02go!extra", 0, 12, 5},
		{"za\x00\x00!", 0, 5, 4},
		{"za\x00\x04", Invalid, 0, 4},
		{"za\x00\x01\x00!", Invalid, 0, 4},
		{"za\x00\x01\x03ca", Partial, 0, 4},
		{"za\x00\x01\x03ca!", Partial, 0, 4},
		{"za\x00\x01\x03cat", Partial, 0, 5},
		{"zb", Invalid, 0, 0},
	} {
		var s binaryObserver
		for i := 0; i < len(tc.s); i++ {
			s.put(p, tc.s[i])
		}
		if x := s.facts.Layout; !x.Started || x.Status != tc.status || x.End != tc.end || x.Classes != tc.bits {
			t.Errorf("%q: %+v", tc.s, x)
		}
	}
	for _, node := range []FrameNode{
		{Op: FrameCount, Width: 8},
		{Op: FrameSelect, Choices: []FrameChoice{{Bytes: "ab"}, {Bytes: "b"}}},
		{Op: FrameBlob, Width: 9},
		{Op: FrameSkip, Width: 1, Next: 2},
	} {
		if _, e := compileBinaryFrame(&BinaryFrame{Prefix: 1, Nodes: []FrameNode{node}}, 1); e == nil {
			t.Errorf("accepted invalid node %v", node.Op)
		}
	}
}

func TestOctetSeriesSpellingBoundaries(t *testing.T) {
	spec := &OctetSeries{Prefix: "z", Views: 3, Limit: 8, Search: 16, Spaces: [4]uint64{1 << 32}, Lexicon: testSpanLexicon(t)}
	q, e := CompileLanguages(LanguageSpec{Terms: languageWords(t), Views: []LanguageView{{Percent: CompilePercentPlan(PercentOptions{AllowMalformed: true})}}, Octets: spec})
	if e != nil {
		t.Fatal(e)
	}
	var r languageCursor
	a := FlowActions{state: &flowActionReader{plan: &FlowActionPlan{languages: q}}}
	a.state.lang[0] = &r
	for _, tc := range []struct {
		s          string
		raw, child int
		status     GrammarStatus
	}{
		{"!7a61000021", 5, 5, 0}, {"77a61", 0, 0, 0}, {"7 a61", 0, 0, 0}, {"7A 61", 2, 2, 0},
		{"7a6%31000021", 1, 5, Partial}, {"7a6162636465666768", 8, 8, Truncated},
	} {
		r.reset(q)
		for i := 0; i < len(tc.s); i++ {
			r.push(tc.s[i])
		}
		if _, ok := a.Octets(0, 0); ok {
			t.Fatal("uncommitted")
		}
		r.finish()
		raw, ok := a.Octets(0, 0)
		child, known := a.Octets(0, 1)
		if !ok || !known || raw.Decoded.Bytes != tc.raw || child.Decoded.Bytes != tc.child || raw.Status != tc.status {
			t.Errorf("%q: %+v %+v", tc.s, raw, child)
		}
		if tc.child == 5 && child.Decoded.Layout.End != 5 {
			t.Fatal(child)
		}
	}
}

func TestBinaryFrameAlternativesAndBias(t *testing.T) {
	sizes := []FrameNode{{Op: FrameBlob, Width: 1, Bias: 5, Min: 1, Max: 6}}
	spec := BinarySpec{
		Prefixes:     [][]string{{"xy"}, {"q", "y"}},
		Layout:       &BinaryFrame{Prefix: 1, Nodes: []FrameNode{{Op: FrameSkip, Width: 2}}},
		Alternatives: []BinaryFrame{{Prefix: 2, Nodes: sizes}},
	}
	p, err := CompileBinaryLexicon(spec)
	if err != nil {
		t.Fatal(err)
	}
	sizes[0].Bias = 0
	for _, tt := range []struct {
		value  string
		status GrammarStatus
		end    int
		size   uint64
	}{
		{"x01", 0, 3, 0}, {"y0", Partial, 0, 0}, {"qx", 0, 0, 0},
		{"qy\x07ab.", 0, 5, 2}, {"qy\x07a", Partial, 0, 2}, {"qy\x05", Invalid, 0, 0},
		{"qy\x04", Invalid, 0, 0}, {"qy\x0c", Invalid, 0, 0},
	} {
		var b binaryObserver
		for j := range tt.value {
			b.put(p, tt.value[j])
		}
		f := b.facts.Layout
		if f.Status != tt.status || f.End != tt.end || f.Size != tt.size || f.Started != (tt.value != "qx") {
			t.Fatalf("%q: %+v", tt.value, f)
		}
	}
	for _, v := range [][]string{{"x"}, {"y", " "}, {"", "b"}} {
		spec.Prefixes[1] = v
		if _, err := CompileBinaryLexicon(spec); err == nil {
			t.Errorf("accepted competing activations %q", v)
		}
	}
	if _, err := compileBinaryFrame(&BinaryFrame{Prefix: 1, Nodes: []FrameNode{{Op: FrameSkip, Bias: 1, Width: 1}}}, 1); err == nil {
		t.Fatal("accepted skip bias")
	}
}
