package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func TestLexicalOutput(t *testing.T) {
	words := []Word{
		{ID: 1, Text: "alpha", Match: WordPrefix, FoldASCII: true, Class: 8},
		{ID: 2, Text: "<q>", Match: WordContains, FoldASCII: true, Class: 16},
		{ID: 3, Text: "end", Match: WordSuffix, FoldASCII: true, Class: 8},
		{ID: 64, Text: "Red", Match: WordExact},
		{ID: 5, Text: "tea", Match: WordBoundary, FoldASCII: true},
		{ID: 6, Text: "ANA", Match: WordContains},
	}
	runs := []WordRun{{Head: 1, Alphabet: BuildByteSetMask("0123456789")}, {Head: 2, Alphabet: BuildByteSetMask("0123456789abc")}}
	plan, err := CompileLexicalPlan(words, runs...)
	if err != nil {
		t.Fatal(err)
	}
	alias, _ := CompileLexicalPlan(words, runs...)
	foreign, _ := CompileLexicalPlan(words, runs...)
	words[0].Text = "zzz"
	runs[0].Alphabet = [4]uint64{}
	b := NewBuilder()
	b.ObserveLexicon(plan)
	b.ObserveLexicon(plan)
	b.ObserveLexicon(alias)
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.NumFlags() != 64 || p.NumSubMachines() != 2 {
		t.Fatal("duplicated passive outputs")
	}
	if out := plan.Read([]byte("  ALPHA123<q>a1!<q>4 tEa end \n")); out.Words != 23 || out.Classes != 24 || out.Runs[0] != (WordRange{2, 10, true}) || out.Runs[1] != (WordRange{10, 15, true}) {
		t.Fatalf("first extents %+v", out)
	}
	for _, prog := range []*Program{p, p.PureGoView()} {
		s, e := prog.NewScratch()
		if e != nil {
			t.Fatal(e)
		}
		list := []string{"ALPHA", "alpha2", "<q>", "<Q>42", "<q>3a<q>7", "Tea", "tea_", "xtea", "Tea!", "  Red\t", "red", "Red", "end", "%61lpha", "%3cq%3e5", "\v\fALpha", "Alpha7", "TEA%20end", "BANANA", "ana", "END", "  ", "\t", " ", "\n", "!", "😀", "abc", "4", "%31"}
		r := rand.New(rand.NewSource(52))
		for i := 0; i < 700; i++ {
			var text string
			if i < len(list) {
				text = list[i]
			} else {
				text = strings.Repeat(" ", i%101)
				for j := 0; j < i%14+1; j++ {
					text += list[r.Intn(len(list))]
				}
			}
			data := []byte(text)
			if _, err := prog.ScanStream(data, 0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, s); err != nil {
				t.Fatal(err)
			}
			for tr, v := range [][]byte{data, s.NormBytes()} {
				if len(v) == 0 {
					continue
				}
				m := s.ProjectLiterals(TrackKind(tr), len(v))
				out, ok := m.Lexical(plan)
				if !ok || out != plan.Read(v) {
					t.Fatalf("case %d track %d %q: %#v want %#v", i, tr, v, out, plan.Read(v))
				}
				if old, ok := m.Lexical(alias); !ok || old != out {
					t.Fatal("broken alias")
				}
				if _, ok := m.Lexical(foreign); ok {
					t.Fatal("unregistered lexicon")
				}
				if !s.ZeroDecisionEffects() {
					t.Fatal("passive words reached decisions")
				}
			}
		}
		s.Close()
	}
}

func TestLexicalInvalid(t *testing.T) {
	for _, w := range []Word{{ID: 1, Text: " "}, {ID: 1, Text: "end\t"}, {ID: 0, Text: "aaa"}, {ID: 1, Text: ""}} {
		if _, err := CompileLexicalPlan([]Word{w}); err == nil {
			t.Fatalf("invalid word %v", w)
		}
	}
	if _, err := CompileLexicalPlan([]Word{{ID: 1, Text: "red", Match: WordExact}}, WordRun{Head: 1}); err == nil {
		t.Fatal("run on EOF")
	}
}

func TestAlignedLexicalProjection(t *testing.T) {
	b := NewBuilder()
	var plans [3]*LexicalPlan
	for i := range plans {
		alpha := "abcABC"
		if i == 1 {
			alpha = "abc"
		}
		p, err := CompileLexicalPlan([]Word{{ID: 1, Text: "alpha", Match: WordContains, FoldASCII: i != 0}}, WordRun{Head: 1, Alphabet: BuildByteSetMask(alpha)})
		if err != nil {
			t.Fatal(err)
		}
		plans[i] = p
		b.ObserveLexicon(p)
	}
	x, e := b.Compile()
	if e != nil {
		t.Fatal(e)
	}
	defer x.Close()
	s, e := x.NewScratch()
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if _, e = x.ScanStream([]byte("alphaAbc"), 0, StreamOptions{}, s); e != nil {
		t.Fatal(e)
	}
	v := s.ProjectLiterals(TrackRaw, 8)
	v.foldedOnly = true
	for i, p := range plans {
		f, ok := v.Lexical(p)
		if ok != (i == 2) || ok && (!f.Has(1) || f.Runs[0].End != 8) {
			t.Fatal("folded range reused without proof", i, f, ok)
		}
	}
}
