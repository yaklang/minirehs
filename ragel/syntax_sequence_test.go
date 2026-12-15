package ragel

import (
	"math"
	"strings"
	"testing"
)

func checkSequence(t testing.TB, v *SyntaxSummary, a *SyntaxSequence) {
	t.Helper()
	if v == nil || a == nil {
		t.Fatal("missing sequence")
	}
	var events, tokens, lang uint32
	for j, x := range a.Roles.Counts {
		events += x
		tokens += a.Tokens.Counts[j]
	}
	for _, x := range a.ByLanguage {
		lang += x
	}
	if events != v.Events || lang != events || tokens != uint32(v.Tokens) {
		t.Fatalf("roles %d/%d/%d tokens %d/%d", events, lang, v.Events, tokens, v.Tokens)
	}
	for _, q := range []*SyntaxTransitions{&a.Tokens, &a.Roles} {
		r := q.Complexity()
		if !(r.Entropy >= 0 && r.Entropy < 3.00001 && r.Conditional >= 0 && r.Conditional < 3.00001 && r.Prediction >= 0 && r.Prediction <= 1 && r.Bigram >= 0 && r.Bigram < 6.00001) {
			t.Fatal(r)
		}
		for i, n := range q.Counts {
			var in, out uint32
			for j := range q.Counts {
				in += q.Pairs[j][i]
				out += q.Pairs[i][j]
			}
			if in > n || out > n {
				t.Fatal("pair accounting", i, n, in, out)
			}
		}
	}
	n := max(0, int(tokens)-1)
	if v.Request.HeadEnd != 0 && v.Tokens > v.Request.HeadTokens {
		n--
	}
	if a.Tokens.Complexity().Pairs != n {
		t.Fatal("token pairs", n, a.Tokens.Complexity())
	}
}

func TestSyntaxSequence(t *testing.T) {
	o := SyntaxOptions{Languages: SyntaxTokens}
	s, _ := NewSyntaxState(o, nil)
	s.Push([]byte("a=1"))
	s.Finish()
	if s.sequence != nil || s.Sequence() != nil || s.FieldSequence() != nil {
		t.Fatal("unexpected default observer")
	}
	o.Sequence = true
	s, _ = NewSyntaxState(o, nil)
	s.Push([]byte("a=1 b=2"))
	if s.Sequence() != nil {
		t.Fatal("unfinished")
	}
	checkSequence(t, s.Finish(), s.Sequence())
	a := s.Sequence()
	var want SyntaxTransitions
	want.Counts[TokenNameClass] = 2
	want.Counts[TokenNumberClass] = 2
	want.Counts[TokenOperatorClass] = 2
	want.Pairs[TokenNameClass][TokenOperatorClass] = 2
	want.Pairs[TokenOperatorClass][TokenNumberClass] = 2
	want.Pairs[TokenNumberClass][TokenNameClass] = 1
	if a.Tokens != want || a.Roles != (SyntaxTransitions{}) {
		t.Fatal(a)
	}
	r := a.Tokens.Complexity()
	if math.Abs(r.Entropy-math.Log2(3)) > 1e-12 || r.Conditional != 0 || r.Prediction != 1 || r.Pairs != 5 {
		t.Fatal(r)
	}
	s.Reset()
	if s.Sequence() != nil {
		t.Fatal("stale observer")
	}
	s.Finish()
	if *s.Sequence() != (SyntaxSequence{}) {
		t.Fatal(s.Sequence())
	}
}

// Pass a mixed-language event trace through the actual observer, including
// parent completion, recovery, an embedded grammar and an HTTP boundary.
func TestSyntaxSequenceBoundaries(t *testing.T) {
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, Sequence: true}, nil)
	s.event(SyntaxSQL, RoleIdentifier, 0, 2, 0)
	s.event(SyntaxJavaScript, RoleIdentifier, 0, 2, 0)
	s.event(SyntaxSQL, RoleOperator, 3, 4, 0)
	s.event(SyntaxSQL, RoleLiteral, 4, 7, 0)
	s.event(SyntaxSQL, RoleExpression, 0, 7, 0)
	s.event(SyntaxSQL, RoleRecovery, 7, 8, 1)
	s.event(SyntaxSQL, RoleLiteral, 9, 10, 0)
	s.startEmbedded(SyntaxJavaScript, true)
	s.event(SyntaxJavaScript, RoleOperator, 3, 4, 0)
	s.endEmbedded(SyntaxJavaScript, 4, true)
	s.event(SyntaxJavaScript, RoleLiteral, 4, 7, 0)
	v := &s.sequence.out
	if v.Roles.Complexity().Pairs != 4 || v.Parents != 1 || v.DepthChanges != 1 || v.OperandLinks != 1 || v.Gaps != [5]uint32{2, 1} || v.GapBytes != 1 || v.GapSquares != 1 {
		t.Fatalf("boundary accounting %+v", v)
	}
	s.Reset()
	s.Push([]byte(requestPrefixExample + "hello"))
	checkSequence(t, s.Finish(), s.Sequence())
	if s.Sequence().Tokens.Pairs[TokenBreakClass][TokenNameClass] != 3 {
		t.Fatal("unexpected pair across HTTP boundary")
	}
}

func TestSyntaxSequenceViews(t *testing.T) {
	o := SyntaxOptions{Languages: SyntaxAll, Sequence: true, InnerLanguages: SyntaxAll, Field: FieldPercent}
	raw := []byte(`{"msg":"green tea","src":"view%28item%29"}`)
	decoded := []byte(`{"msg":"green tea","src":"view(item)"}`)
	s, _ := NewSyntaxState(o, nil)
	d, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, Sequence: true}, nil)
	d.Push(decoded)
	d.Finish()
	for j := 0; j <= len(raw); j++ {
		s.Reset()
		s.Push(raw[:j])
		s.Push(raw[j:])
		checkSequence(t, s.Finish(), s.Sequence())
		checkSequence(t, s.FieldSyntax().Summary, s.FieldSequence())
		if s.Sequence() == s.FieldSequence() || *s.FieldSequence() != *d.Sequence() || *s.FieldSequence() == *s.Sequence() {
			t.Fatal("fork drift", j)
		}
	}
	p := syntaxProgram(t)
	defer p.Close()
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, on := range []bool{true, false, true} {
			o.Sequence = on
			if err = sc.SetSyntax(o); err != nil {
				t.Fatal(err)
			}
			if sc.TrackSequence(TrackRaw) != nil || sc.FieldSequence() != nil {
				t.Fatal("stale result")
			}
			if _, err = engine.ScanStream(raw, 0, StreamOptions{EnableInlineDecode: true, SkipLegacyMaterialize: true}, sc); err != nil {
				t.Fatal(err)
			}
			a, b := sc.TrackSequence(TrackRaw), sc.FieldSequence()
			if !on {
				if a != nil || b != nil {
					t.Fatal("disabled")
				}
				continue
			}
			if a == nil || b == nil || *a != *s.Sequence() || *b != *d.Sequence() {
				t.Fatal("backend mismatch")
			}
			if q := sc.TrackSyntax(TrackDecoded); q != nil {
				checkSequence(t, q, sc.TrackSequence(TrackDecoded))
			}
		}
	}
}

func TestSyntaxSequenceLimits(t *testing.T) {
	for _, o := range []SyntaxOptions{
		{Languages: SyntaxAll, Sequence: true, MaxTokens: 3},
		{Languages: SyntaxAll, Sequence: true, MaxBytes: 7},
		{Languages: SyntaxAll, Sequence: true, MaxDepth: 1},
		{Languages: SyntaxAll, Sequence: true, Field: FieldPercent},
	} {
		s, _ := NewSyntaxState(o, nil)
		b := []byte(strings.Repeat("view((abc)) + ", 64) + "%2")
		// Measure collection separately from the optional logarithms.
		run := func() { s.Reset(); s.Push(b); s.Finish(); _ = s.Sequence() }
		if n := testing.AllocsPerRun(20, run); n != 0 {
			t.Fatalf("sequence collection allocated %g times per scan", n)
		}
		checkSequence(t, s.Finish(), s.Sequence())
		if o.Field != FieldIdentity {
			f := s.FieldSyntax()
			if f.ErrorAt < 0 {
				t.Fatal("expected truncated escape")
			}
			checkSequence(t, f.Summary, s.FieldSequence())
		}
	}
}

func TestSyntaxSequenceComplexityAllocations(t *testing.T) {
	// ASan instruments math.Log2 on Linux. A marginal with two classes
	// (n,1) and no transitions needs just the costs for n and n+1.
	// The reducer itself must add no allocations, including on ASan.
	for _, n := range []int{63, 4097} {
		var q SyntaxTransitions
		q.Counts[0], q.Counts[1] = uint32(n), 1
		var want, got float64
		base := testing.AllocsPerRun(20, func() {
			want = (roleCost(n+1) - roleCost(n)) / float64(n+1)
		})
		alloc := testing.AllocsPerRun(20, func() { got = q.Complexity().Entropy })
		if got != want || alloc > base {
			t.Fatalf("n=%d entropy=%g want=%g allocations=%g math=%g", n, got, want, alloc, base)
		}
	}
}

func FuzzSyntaxSequence(f *testing.F) {
	for _, s := range []string{"select id from catalog where units = 2", requestPrefixExample + "abc", htmlAttributeInput, `{"x":"a%20b"}`, "%2"} {
		f.Add([]byte(s), uint16(len(s)), uint16(512))
	}
	f.Fuzz(func(t *testing.T, b []byte, cut, n uint16) {
		if len(b) > 4096 {
			t.Skip()
		}
		o := SyntaxOptions{Languages: SyntaxAll, Sequence: true, Field: FieldPercent, MaxTokens: int(n)}
		s, _ := NewSyntaxState(o, nil)
		c := min(int(cut), len(b))
		s.Push(b[:c])
		s.Push(b[c:])
		v := *s.Finish()
		q := *s.Sequence()
		checkSequence(t, &v, &q)
		checkSequence(t, s.FieldSyntax().Summary, s.FieldSequence())
		y := *s.FieldSequence()
		s.Reset()
		s.Push(b)
		s.Finish()
		if q != *s.Sequence() || y != *s.FieldSequence() {
			t.Fatal("chunk dependence")
		}
		o.Sequence = false
		d, _ := NewSyntaxState(o, nil)
		d.Push(b)
		if v != *d.Finish() || *d.FieldSyntax().Summary != *s.FieldSyntax().Summary {
			t.Fatal("observer drift")
		}
	})
}
