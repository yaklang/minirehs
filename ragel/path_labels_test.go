package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func testLabelPlan(t *testing.T) *LabelPlan {
	t.Helper()
	p, err := CompilePathSchema(PathSchema{Segment: Schema{Words: []Word{{ID: 1, Text: "folder", Match: WordExact, FoldASCII: true}}, Grammar: Grammar{Rules: []Production{
		{ID: 1, Export: true, Test: AllOf(InRole(PathDirectory), HasWord(1))},
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := CompileASCIIClassifier([]string{"(?i:abc|def)", "(?i:def)", "x+"}, 80)
	if err != nil {
		t.Fatal(err)
	}
	s := LabelSchema{Separator: '.', Classes: c}
	for i := byte('a'); i <= 'z'; i++ {
		s.Alphabet[i], s.Alphabet[i-32] = true, true
		s.Repetition[i], s.Repetition[i-32] = i, i
	}
	r, err := p.CompileLabels(s)
	if err != nil {
		t.Fatal(err)
	}
	s.Alphabet['a'] = false
	return r
}

func TestPathLabelsEveryCut(t *testing.T) {
	p := testLabelPlan(t)
	for _, input := range []string{"", "/", "X", "a/b/c", "abc/x/zz/FOlder///xXxx.ABc.DeF", "folder/", "folder..x", "x.bad-/abc.def", "a/" + strings.Repeat("abc.", 17) + "x", strings.Repeat("x.", 32) + "/def"} {
		b := []byte(input)
		v := p.Read(b)
		base := input[strings.LastIndexByte(input, '/')+1:]
		parts := strings.Split(base, ".")
		if v.Leaf != len(input)-len(base) || v.Last != len(input)-len(parts[len(parts)-1]) || v.End != len(input) || v.Count != len(parts) || (v.Status&Overflow != 0) != (len(parts) > 16) {
			t.Fatalf("leaf offsets for %q: %+v", input, v)
		}
		if v.Terminal != p.labels.Classes.Classify([]byte(parts[len(parts)-1])) {
			t.Fatal("terminal")
		}
		for i, part := range parts[:min(len(parts), 16)] {
			if v.Parts[i] != p.labels.Classes.Classify([]byte(part)) {
				t.Fatalf("label %q at %d", input, i)
			}
		}
		v.Leaf += 27
		v.Last += 27
		v.End += 27
		for cut := 0; cut <= len(input); cut++ {
			var r LabelReader
			var split LabelFacts
			if r.Reset(p, 27) != nil || r.Feed(b[:cut], false, &split) != nil || split.Status&Partial == 0 || split.Count != 0 || r.Feed(b[cut:], true, &split) != nil || v != split || r.Feed(nil, true, &split) == nil {
				t.Fatalf("split %q at %d got %+v want %+v", input, cut, split, v)
			}
		}
	}
	a := p.Read([]byte("abc/x/zz/FOlder///xXxx.ABc.DeF"))
	if a.Status != 0 || a.Path.Exports != 1 || a.LongestRepeat != 4 || a.SingleDirectories != 1 || a.Parts[1] != 1 || a.Terminal != 3 {
		t.Fatalf("path roles: %+v", a)
	}
	if p.Read([]byte("abc//folder")).Path.Exports != 0 || p.Read([]byte("abc..x")).Status != Invalid || p.Read([]byte("%/abc.def")).Status != 0 {
		t.Fatal("role or invalidity escaped its scope")
	}
}

func TestPathLabelsByteAtATime(t *testing.T) {
	p := testLabelPlan(t)
	rng := rand.New(rand.NewSource(9133))
	const chars = "aAa..bb/cc/def./\x00\xffx-"
	var r LabelReader
	var got LabelFacts
	b := make([]byte, 256)
	for i := 0; i < 500; i++ {
		for j := range b {
			b[j] = chars[rng.Intn(len(chars))]
		}
		x := b[:rng.Intn(len(b))]
		if r.Reset(p, 0) != nil {
			t.Fatal("reset")
		}
		for j := range x {
			if r.Feed(x[j:j+1], false, &got) != nil {
				t.Fatal("chunk")
			}
		}
		if r.Feed(nil, true, &got) != nil || got != p.Read(x) {
			t.Fatal("chunk state lost")
		}
	}
	if a := testing.AllocsPerRun(100, func() { got = p.Read(b) }); a != 0 {
		t.Errorf("allocs: %v", a)
	}
	var empty *PathPlan
	if _, err := empty.CompileLabels(LabelSchema{}); err == nil {
		t.Fatal("nil accepted")
	}
	if r.Reset(nil, 0) == nil || r.Reset(p, -1) == nil || r.Reset(p, 0) != nil || r.Feed(nil, true, nil) == nil {
		t.Fatal("invalid lifecycle")
	}
}
