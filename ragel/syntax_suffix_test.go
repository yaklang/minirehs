package ragel

import (
	"strings"
	"testing"
)

// Each view must match an isolated scan with its own grammar and decoder
// budgets, including when the enclosing decoder has already failed.
func TestSuffixIndependent(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	engines := []*Program{p, p.PureGoView()}
	var batch []*Scratch
	for _, eng := range engines {
		sc, err := eng.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		batch = append(batch, sc)
	}
	for j, tc := range []struct {
		prefix, value string
		bytes, tokens int
	}{
		{"name=", "one%2520two+words%2B", 0, 0},
		{"k%ZZ=", "YWJjZA==", 0, 0},
		{"bad+%4=", "%4", 0, 0},
		{"k=", `xy\uD83D\uDC26tail\nmore`, 0, 0},
		{"α.属性=", `<i title="width%20cm">标签 &amp; test</i>`, 0, 0},
		{"a=", "", 0, 0},
		{"x=", "one%2520two+words%2B", 6, 0},
		{"A,B,C,D,E=", "a(b,c)", 0, 3},
		{"=", "\xff\x00%20%4+hi", 0, 0},
		{"tag=", `{"field":"value%20x","item":10}`, 0, 0},
		{"foo%=", "SELECT item FROM stock WHERE x %3E= 8", 0, 0},
		{strings.Repeat("x", 127) + "=", strings.Repeat("abc%20z+", 88) + "%4", 551, 50},
	} {
		raw := []byte(tc.prefix + tc.value)
		cut := len(tc.prefix)
		o := alternateTestOptions()
		o.Field, o.FieldGrams = FieldEncoding(j%7), j%3 != 1
		o.MaxBytes, o.MaxTokens = tc.bytes, tc.tokens
		var visits int
		outer, err := NewSyntaxState(o, func(SyntaxEvent) { visits++ })
		if err != nil {
			t.Fatal(err)
		}
		outer.SetTokenReducer(alternateTestReduce)
		outer.Push(raw)
		outer.Finish()
		innerOptions := outer.opts
		innerOptions.MaxBytes -= cut
		inner, err := NewSyntaxState(innerOptions, nil)
		if err != nil {
			t.Fatal(err)
		}
		inner.Push(raw[cut:])
		inner.Finish()
		check := func(parent func(FieldEncoding) (FieldView, bool), suffix func(FieldEncoding) (FieldView, uint32, bool)) {
			t.Helper()
			for mode := FieldIdentity; mode <= FieldHTMLReferences; mode++ {
				got, ok := parent(mode)
				base, valid := outer.FieldView(mode)
				if !ok || !valid {
					t.Fatal(j, mode, "missing parent")
				}
				verifyAlternate(t, got, base)
				got, offset, ok := suffix(mode)
				if cut == len(raw) {
					if ok || offset != 0 {
						t.Fatal("empty suffix")
					}
					continue
				}
				if !ok || int(offset) != cut {
					t.Fatal(j, mode, offset, ok)
				}
				want, _ := inner.FieldView(mode)
				verifyAlternate(t, got, want)
			}
		}
		o.SuffixStart = cut
		var callbacks int
		s, err := NewSyntaxState(o, func(SyntaxEvent) { callbacks++ })
		if err != nil {
			t.Fatal(err)
		}
		s.SetTokenReducer(alternateTestReduce)
		for split := 0; split <= len(raw); split += max(1, len(raw)/40) {
			callbacks = 0
			s.Reset()
			s.Push(raw[:split])
			if _, _, ok := s.SuffixView(FieldIdentity); ok {
				t.Fatal("unfinished")
			}
			s.Push(raw[split:])
			s.Finish()
			s.Finish()
			if callbacks != visits {
				t.Fatal(j, split, "callback count", callbacks, visits)
			}
			check(s.FieldView, s.SuffixView)
		}
		for i, eng := range engines {
			sc := batch[i]
			if err := sc.SetSyntaxReducer(o, alternateTestReduce); err != nil {
				t.Fatal(err)
			}
			if _, _, ok := sc.SuffixView(FieldForm); ok {
				t.Fatal("stale suffix")
			}
			opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, SkipLegacyMaterialize: true}
			if _, err := eng.ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			check(sc.FieldView, sc.SuffixView)
			if err := sc.SetSyntax(SyntaxOptions{}); err != nil {
				t.Fatal(err)
			}
			if _, _, ok := sc.SuffixView(FieldIdentity); ok {
				t.Fatal("disabled")
			}
		}
	}
}

func TestSuffixBudgetAndReuse(t *testing.T) {
	for _, o := range []SyntaxOptions{
		{Languages: SyntaxAll, FieldAlternatives: AllFieldEncodings, SuffixStart: -1},
		{Languages: SyntaxAll, FieldAlternatives: AllFieldEncodings, SuffixStart: 4, MaxBytes: 4},
		{Languages: SyntaxAll, FieldAlternatives: AllFieldEncodings, SuffixStart: 8192},
		{Languages: SyntaxAll, SuffixStart: 1},
		{FieldAlternatives: AllFieldEncodings, SuffixStart: 1},
	} {
		if _, err := o.limits(); err == nil {
			t.Fatal("accepted invalid offset", o)
		}
	}
	var nilState *SyntaxState
	var nilScratch *Scratch
	if _, _, ok := nilState.SuffixView(FieldIdentity); ok {
		t.Fatal("nil state")
	}
	if _, _, ok := nilScratch.SuffixView(FieldIdentity); ok {
		t.Fatal("nil scratch")
	}
	opt := SyntaxOptions{Languages: SyntaxTokens, FieldAlternatives: 1 << FieldPercent, FieldGrams: true, MaxFieldEdits: 128}
	s, err := NewSyntaxState(opt, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := percentRuns(180)
	s.Push(raw)
	s.Finish()
	if _, _, ok := s.SuffixView(FieldPercent); ok || s.alternatives.suffix != nil {
		t.Fatal("default allocated a suffix")
	}
	opt.SuffixStart = 9 * 80
	s, err = NewSyntaxState(opt, nil)
	if err != nil {
		t.Fatal(err)
	}
	run := func() { s.Reset(); s.Push(raw); s.Finish() }
	run()
	v, start, ok := s.SuffixView(FieldPercent)
	if !ok || start != 9*80 {
		t.Fatal("missing suffix")
	}
	checkPercentRuns(t, v.Mapping, 100, 128)
	base, _ := s.FieldView(FieldPercent)
	checkPercentRuns(t, base.Mapping, 180, 128)
	if _, _, ok := s.SuffixView(FieldForm); ok {
		t.Fatal("unrequested")
	}
	if n := testing.AllocsPerRun(20, run); n != 0 {
		t.Fatalf("warm allocations %g", n)
	}
	s.Reset()
	s.Push(raw[:7])
	s.Finish()
	if _, _, ok := s.SuffixView(FieldIdentity); ok {
		t.Fatal("short field exposed a stale suffix")
	}
}

func TestSuffixRegionPlan(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, eng := range []*Program{p, p.PureGoView()} {
		r, err := eng.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		plan := func(i int) SyntaxOptions {
			o := SyntaxOptions{Languages: SyntaxAll, Field: FieldEncoding(i % 7),
				FieldGrams: i%2 != 1, FieldAlternatives: 1<<FieldPercent | 1<<FieldForm, MaxBytes: 19}
			if i%5 != 0 {
				o.SuffixStart = i%13 + 1
			}
			if i%3 == 0 {
				o.FieldAlternatives = AllFieldEncodings
			}
			return o
		}
		if err := r.SetSyntaxPlan(plan); err != nil {
			t.Fatal(err)
		}
		seen := 0
		visit := func(i int, b []byte, sc *Scratch) {
			seen++
			o := plan(i)
			start := o.SuffixStart
			if start == 0 || start >= len(b) {
				if _, _, ok := sc.SuffixView(FieldIdentity); ok {
					t.Fatal(i, "stale slot")
				}
				return
			}
			o.SuffixStart = 0
			o.MaxBytes -= start
			ref, err := NewSyntaxState(o, nil)
			if err != nil {
				t.Fatal(err)
			}
			ref.Push(b[start:])
			ref.Finish()
			for j := FieldIdentity; j <= FieldHTMLReferences; j++ {
				v, off, ok := sc.SuffixView(j)
				want, present := ref.FieldView(j)
				if ok != present || ok && int(off) != start {
					t.Fatal(i, j, off, ok)
				}
				if ok {
					verifyAlternate(t, v, want)
				}
			}
		}
		if err := r.Begin(0, StreamOptions{EnableInlineDecode: true, SkipLegacyMaterialize: true}, RegionLimits{}, visit); err != nil {
			t.Fatal(err)
		}
		items := []string{"abc%20x%2520y+z", "a", "%", "name=TWVzc2FnZQ%3D%3D", "1234++%2", "text=&amp; &#x6211;"}
		for i := range 99 {
			if ok, err := r.Push(i, []byte(items[i%len(items)])); err != nil || !ok {
				t.Fatal(i, err)
			}
		}
		if _, err := r.Finish(); err != nil || seen != 99 {
			t.Fatal(seen, err)
		}
	}
}

func FuzzSuffixView(f *testing.F) {
	for _, sample := range []string{"query=one%2520two+", "k=YWJjZA==", "n=%4", "%Z=percent%20value", "n=\\u00FF", "k=&amp;&#x432;"} {
		f.Add([]byte(sample), uint8(1), uint16(99), uint8(22))
	}
	f.Fuzz(func(t *testing.T, b []byte, k uint8, limit uint16, split uint8) {
		if len(b) < 2 || len(b) > 4096 {
			t.Skip()
		}
		o := alternateTestOptions()
		o.SuffixStart = 1 + int(k)%(len(b)-1)
		o.Field = FieldEncoding(split % 7)
		o.FieldGrams = k&1 != 0
		o.MaxTokens = int(split)
		o.MaxBytes = o.SuffixStart + 1 + int(limit%4097)
		s, err := NewSyntaxState(o, nil)
		if err != nil {
			t.Fatal(err)
		}
		mid := min(len(b), int(split))
		s.Push(b[:mid])
		s.Push(b[mid:])
		s.Finish()
		start := o.SuffixStart
		o.SuffixStart = 0
		o.MaxBytes -= start
		reference, err := NewSyntaxState(o, nil)
		if err != nil {
			t.Fatal(err)
		}
		reference.Push(b[start:])
		reference.Finish()
		for j := FieldIdentity; j <= FieldHTMLReferences; j++ {
			v, off, ok := s.SuffixView(j)
			w, present := reference.FieldView(j)
			if !ok || !present || int(off) != start {
				t.Fatal(j, off)
			}
			verifyAlternate(t, v, w)
		}
	})
}
