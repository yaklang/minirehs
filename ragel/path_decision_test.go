package ragel

import (
	"math/rand"
	"testing"
)

func pathDecisionSchema() PathSchema {
	var s PathSchema
	s.Segment.Words = []Word{
		{ID: 1, Text: "catalog", Match: WordExact, FoldASCII: true, Class: 1},
		{ID: 2, Text: "cat", Match: WordPrefix, FoldASCII: true, Class: 2},
		{ID: 3, Text: "Cat", Match: WordExact, FoldASCII: true, Class: 4},
		{ID: 4, Text: "g", Match: WordSuffix, FoldASCII: true, Class: 8},
		{ID: 5, Text: "tag", Match: WordExact, FoldASCII: true, Class: 16},
		{ID: 6, Text: "c", Match: WordPrefix, FoldASCII: true, Class: 1},
		{ID: 64, Text: "s", Match: WordSuffix, FoldASCII: true, Class: 16},
	}
	s.Segment.Grammar.Rules = []Production{
		{ID: 62, Export: true, Test: AllOf(InRole(PathDirectory), HasWord(1))},
		{ID: 64, Export: true, Test: HasClass(16)},
		When(1, AllOf(Prior(62), Not(HasWord(3)))),
		When(2, AllOf(Prior(64), Ref(1), InRole(PathLeaf))),
		When(3, AllOf(InRole(PathDirectory), Not(HasClass(1)))),
	}
	s.Whole, _ = CompileLiteralMask([]LiteralBit{{0, "/Cat"}, {1, "s/"}})
	s.Window, s.CountBits = 18, [2]uint64{1, 2}
	s.Tags['+'], s.Count, s.Base64, s.UUID = 3, '+', true, true
	return s
}

// Compare each suspension and each emitted segment against the unmodified
// general grammar, including a nonzero base offset and empty final chunks.
func comparePathCuts(t *testing.T, p *PathPlan, text string, cuts ...int) {
	t.Helper()
	ref := *p
	ref.words, ref.decisions = nil, pathDecisions{}
	var a, b PathReader
	_ = a.Reset(p, 73)
	_ = b.Reset(&ref, 73)
	raw := []byte(text)
	start := 0
	for k, stop := range append(cuts, len(raw)) {
		final := k == len(cuts)
		for {
			var x, y PathSegment
			n, ok, err := a.Next(raw[start:stop], final, &x)
			m, want, other := b.Next(raw[start:stop], final, &y)
			if err != nil || other != nil || n != m || ok != want || x != y || a.Status() != b.Status() || a.Facts() != b.Facts() {
				t.Fatalf("%q cuts %v at %d: %+v %+v, facts %+v %+v, errors %v/%v", text, cuts, start, x, y, a.Facts(), b.Facts(), err, other)
			}
			start += n
			if a.Status() == 0 || start == stop && !final {
				break
			}
			if n == 0 {
				t.Fatal("stalled")
			}
		}
	}
	if p.Segment(raw) != ref.Segment(raw) {
		t.Fatalf("single segment %q", text)
	}
}

func TestPathCompiledDecisions(t *testing.T) {
	s := pathDecisionSchema()
	p, err := CompilePathSchema(s)
	if err != nil || p.words == nil || p.decisions.empty == nil {
		t.Fatal("expected specialization", err)
	}
	for _, text := range []string{"", "/", "c", "CAT", "cats", "cATalog", "caTAG", "as", "catalogs", "catalog//tag/x", "/Catalog///TAG/item/", "/cats/green/leaf", "//xcat/CA/t", "/café/蓝/图", "/one+a//two++/three///"} {
		for cut := 0; cut <= len(text); cut++ {
			comparePathCuts(t, p, text, cut)
		}
	}
	r := rand.New(rand.NewSource(129))
	parts := []string{"cat", "Catalog", "ca", "tags", "files", "list", "TAG", "page", "s", "g", "green", "", "图"}
	for i := 0; i < 80; i++ {
		text := "/"
		for j := 0; j < 7; j++ {
			text += parts[r.Intn(len(parts))] + "/"
		}
		var cuts []int
		for cut := r.Intn(4); cut < len(text); cut += 1 + r.Intn(6) {
			cuts = append(cuts, cut)
		}
		comparePathCuts(t, p, text, cuts...)
	}
}

func TestPathSpecializationGuards(t *testing.T) {
	for _, mode := range []string{"boundary", "mixed", "suffix", "bounds", "wide", "role", "exact"} {
		s := pathDecisionSchema()
		switch mode {
		case "boundary":
			s.Segment.Words[4].Match = WordBoundary
		case "mixed":
			s.Segment.Words[0].FoldASCII = false
		case "suffix":
			s.Segment.Words[3].Text = "ag"
		case "bounds":
			s.Segment.Grammar.Rules = append(s.Segment.Grammar.Rules, When(4, HasBoundary(MorphBoundEOF)))
		case "wide":
			s.Segment.Grammar.Rules = append(s.Segment.Grammar.Rules, Production{ID: 5, Export: true, Test: Always()}, When(4, Prior(5)))
		case "role":
			s.Segment = Schema{Grammar: Grammar{Rules: []Production{When(1, InRole(PathDirectory))}}}
		case "exact":
			for i := range s.Segment.Words {
				s.Segment.Words[i].FoldASCII = false
			}
		}
		p, err := CompilePathSchema(s)
		if err != nil {
			t.Fatal(mode, err)
		}
		if (p.decisions.empty == nil) != (mode == "bounds" || mode == "wide") {
			t.Fatal(mode, "decision guard")
		}
		if (p.words == nil) != (mode == "boundary" || mode == "mixed" || mode == "suffix" || mode == "role") {
			t.Fatal(mode, "word guard")
		}
		comparePathCuts(t, p, "/CATalog//catalog/tag/items/one", 1, 4, 8, 15, 19)
	}
}

func TestPathSharedTags(t *testing.T) {
	s := PathSchema{}
	s.Tags['/'], s.Tags['a'], s.Tags['b'], s.Tags['c'] = 1, 2, 4, 8
	p, err := CompilePathSchema(s)
	if err != nil {
		t.Fatal(err)
	}
	var r PathReader
	_ = r.Reset(p, 17)
	path := []byte("/a//bc/")
	var seg PathSegment
	var tags uint16
	for i, c := range path {
		tags |= s.Tags[c]
		n, ok, err := r.Next(path[i:i+1], false, &seg)
		if n != 1 || err != nil || r.Facts().Tags != tags || ok != (i == 4) {
			t.Fatal(i, seg, r.Facts(), err)
		}
		if ok && (seg.Tags != 2 || !seg.More) {
			t.Fatal(seg)
		}
	}
	if _, ok, err := r.Next(nil, true, &seg); err != nil || !ok || seg.Tags != 12 || seg.More || !seg.Terminated {
		t.Fatal(seg, err)
	}
	if p.Segment(path).Tags != tags {
		t.Fatal("slash is data in a framed segment")
	}
}
