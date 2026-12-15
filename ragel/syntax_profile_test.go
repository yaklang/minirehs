package ragel

import (
	"bytes"
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestProfileEntropyCache(t *testing.T) {
	var p FieldProfile
	var sum float64
	for j, n := range []uint32{0, 1, 2, 9, 127, 255, 256, 257, 511, 1023, 1024, 1025, 4095, 4096, 4097, 65536, 1 << 31} {
		p.Frequency[j], p.Bytes = n, p.Bytes+n
		if n > 1 {
			sum += float64(n) * math.Log2(float64(n))
		}
		var want float64
		if p.Bytes > 1 {
			want = max(0, math.Log2(float64(p.Bytes))-sum/float64(p.Bytes))
		}
		if got := p.Entropy(); got != want {
			t.Fatalf("count %d entropy %.17g want %.17g", n, got, want)
		}
	}
}

// Compare the original multiplication and addition order, including on
// architectures where the compiler can use fused multiply-add.
func TestProfileEntropyBoundaries(t *testing.T) {
	for total := uint32(2); total <= 8192; total++ {
		p := FieldProfile{Bytes: total}
		p.Frequency[0], p.Frequency[127] = total/3, total/5
		p.Frequency[255] = total - p.Frequency[0] - p.Frequency[127]
		var sum float64
		for _, n := range p.Frequency[:] {
			if n > 1 {
				sum += float64(n) * math.Log2(float64(n))
			}
		}
		want := max(0, math.Log2(float64(total))-sum/float64(total))
		if got := p.Entropy(); math.Float64bits(got) != math.Float64bits(want) {
			t.Fatalf("bytes %d entropy %.17g want %.17g", total, got, want)
		}
	}
}

func verifyProfile(t testing.TB, p *FieldProfile, mode FieldEncoding, expected string, complete bool) {
	t.Helper()
	if p == nil || p.Encoding != mode || p.Complete != complete || int(p.Bytes) != len(expected) || p.ValidUTF8 != utf8.ValidString(expected) {
		if p == nil {
			t.Fatal("missing profile")
		}
		t.Fatalf("mode %d got bytes=%d complete=%v valid=%v, wanted %d %v %v", mode, p.Bytes, p.Complete, p.ValidUTF8, len(expected), complete, utf8.ValidString(expected))
	}
	var freq [256]uint32
	var pairs, adj, flips, same uint32
	var sketch sketchAccum
	for i := 0; i < len(expected); i++ {
		b := expected[i]
		freq[b]++
		sketch.push(b)
		if i > 0 {
			a := expected[i-1]
			if a == b {
				same++
			}
			upper := func(b byte) bool { return b >= 'A' && b <= 'Z' }
			alpha := func(b byte) bool { return upper(b) || b >= 'a' && b <= 'z' }
			if alpha(a) && alpha(b) {
				adj++
				if upper(a) != upper(b) {
					flips++
				}
			}
		}
	}
	var vec [12]float32
	sketch.finish(&vec)
	for _, r := range p.Transitions {
		for _, c := range r {
			pairs += c
		}
	}
	if freq != p.Frequency || vec != p.Sketch || int(pairs) != max(0, len(expected)-1) || adj != p.AdjacentLetters || flips != p.CaseFlips || same != p.Repeats {
		t.Fatal("profile lost or duplicated output bytes", mode, len(expected), pairs)
	}
	var want float64
	for _, c := range freq {
		if c != 0 {
			prob := float64(c) / float64(len(expected))
			want -= prob * math.Log2(prob)
		}
	}
	if math.Abs(p.Entropy()-want) > 1e-12 {
		t.Fatal("entropy", p.Entropy(), want)
	}
}

func TestFieldProfile(t *testing.T) {
	cases := []struct {
		mode       FieldEncoding
		wire, want string
		partial    bool
	}{
		{FieldIdentity, "", "", false},
		{FieldIdentity, "AS+12\tAaB <0> \xff", "AS+12\tAaB <0> \xff", false},
		{FieldPercent, "AS+%20%00name", "AS+ \x00name", false},
		{FieldPercent, "as%20x%2", "as x", true},
		{FieldPercent, "ab%00%zrest", "ab\x00", true},
		{FieldForm, "field+AS+%2B%4A", "field AS +J", false},
		{FieldJSONString, `AS\u0041\uD83D\uDC26\u0000\nA`, "ASA🐦\x00\nA", false},
		{FieldJSONString, `ab\uD83D`, "ab", true},
		{FieldHTMLReferences, "a&#65;&amp;&#x1F426;AS", "aA&🐦AS", false},
		{FieldHTMLReferences, "prefix&amp", "prefix", true},
		{FieldPercentBase64, "YQ%3D%3D", "a", false},
		{FieldPercentBase64, "YQ", "a", true},
		{FieldDoublePercent, "AS%25%34%31%2520x", "ASA x", false},
		{FieldPercent, strings.Repeat("a", 510) + "AS%20x" + strings.Repeat("Bb", 333), strings.Repeat("a", 510) + "AS x" + strings.Repeat("Bb", 333), false},
		{FieldJSONString, strings.Repeat("q", 124) + strings.Repeat(`\uD83D\uDC26`, 55), strings.Repeat("q", 124) + strings.Repeat("🐦", 55), false},
	}
	p := syntaxProgram(t)
	defer p.Close()
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, x := range cases {
			raw := []byte(x.wire)
			o := SyntaxOptions{Languages: SyntaxAll, Field: x.mode, Sequence: true, FieldProfile: true, IncludeBase64: true, InnerLanguages: SyntaxAll}
			s, err := NewSyntaxState(o, nil)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i <= len(raw); i += max(1, len(raw)/32) {
				s.Reset()
				s.Push(raw[:i])
				if s.FieldProfile() != nil {
					t.Fatal("unfinished")
				}
				s.Push(raw[i:])
				s.Finish()
				verifyProfile(t, s.FieldProfile(), x.mode, x.want, !x.partial)
				prev := *s.FieldProfile()
				s.Finish()
				if prev != *s.FieldProfile() {
					t.Fatal("double finish")
				}
			}
			if err = sc.SetSyntax(o); err != nil {
				t.Fatal(err)
			}
			if sc.FieldProfile() != nil {
				t.Fatal("stale data")
			}
			opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, SkipLegacyMaterialize: true}
			if _, err = engine.ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			verifyProfile(t, sc.FieldProfile(), x.mode, x.want, !x.partial)
			if *sc.FieldProfile() != *s.FieldProfile() {
				t.Fatal("field byte transition mismatch")
			}
			summary := *sc.TrackSyntax(TrackRaw)
			o.FieldProfile = false
			if err = sc.SetSyntax(o); err != nil {
				t.Fatal(err)
			}
			if _, err = engine.ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			if sc.FieldProfile() != nil || summary != *sc.TrackSyntax(TrackRaw) {
				t.Fatal("observer changed syntax or leaked state")
			}
		}
	}
}

func TestFieldProfileLimits(t *testing.T) {
	for _, mode := range []FieldEncoding{FieldIdentity, FieldPercent} {
		for _, n := range []int{1, 8, 10, 32} {
			s, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, Field: mode, FieldProfile: true, MaxTokens: 1, MaxBytes: n}, nil)
			if err != nil {
				t.Fatal(err)
			}
			raw := "a 1 a 2 bb"
			s.Push([]byte(raw[:4]))
			s.Push([]byte(raw[4:]))
			s.Finish()
			verifyProfile(t, s.FieldProfile(), mode, raw[:min(n, len(raw))], n >= len(raw))
		}
	}
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxTokens, FieldProfile: true, MaxBytes: 100000}, nil)
	s.Push(bytes.Repeat([]byte("a"), 70000))
	s.Finish()
	if p := s.FieldProfile(); !p.Complete || p.Frequency['a'] != 70000 || p.Entropy() != 0 || p.Transitions[0][0] != 69999 {
		t.Fatal("wide counters")
	}
}

func TestFieldProfileRegionPlans(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, engine := range []*Program{p, p.PureGoView()} {
		reg, err := engine.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer reg.Close()
		raw := [][]byte{[]byte("AS%20a+b"), []byte("abc%2"), bytes.Repeat([]byte("as%20AS"), 90), []byte("raw"), []byte(`\uD83D\uDC26AS`), []byte("YQ%3D%3D"), []byte("&#97;")}
		for _, set := range []func(func(int) (SyntaxOptions, TokenReducer)) error{reg.SetFieldTokenPlan, reg.SetTokenPlan} {
			plan := func(i int) (SyntaxOptions, TokenReducer) {
				return SyntaxOptions{Languages: SyntaxAll, Field: FieldEncoding(i % 7), FieldProfile: i%5 != 0, MaxTokens: 5, Sequence: true}, nil
			}
			if err = set(plan); err != nil {
				t.Fatal(err)
			}
			seen := 0
			visit := func(i int, b []byte, sc *Scratch) {
				o, _ := plan(i)
				s, _ := NewSyntaxState(o, nil)
				s.Push(b)
				s.Finish()
				a, v := sc.FieldProfile(), s.FieldProfile()
				if (a == nil) != (v == nil) || a != nil && *a != *v {
					t.Fatal("batch drift", i, o.Field, len(b))
				}
				seen++
			}
			if err = reg.Begin(0, StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, SkipLegacyMaterialize: true}, RegionLimits{}, visit); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 256; i++ {
				if ok, err := reg.Push(i, raw[(i/7)%len(raw)]); !ok || err != nil {
					t.Fatal(err)
				}
			}
			if _, err = reg.Finish(); err != nil || seen != 256 {
				t.Fatal(err, seen)
			}
		}
	}
}

func FuzzFieldProfile(f *testing.F) {
	f.Add([]byte("aAS+%20z"), uint8(2), uint8(3))
	f.Add([]byte(`\u0041\uD83D\uDC26`), uint8(3), uint8(123))
	p := syntaxProgram(f)
	defer p.Close()
	f.Fuzz(func(t *testing.T, b []byte, k, n uint8) {
		if len(b) > 8192 {
			t.Skip()
		}
		mode := FieldEncoding(k % 7)
		o := SyntaxOptions{Languages: SyntaxAll, Field: mode, FieldProfile: true, Sequence: true, MaxBytes: int(n) * 8, MaxTokens: int(k)}
		s, _ := NewSyntaxState(o, nil)
		i := int(n) % (len(b) + 1)
		s.Push(b[:i])
		s.Push(b[i:])
		s.Finish()
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		if err = sc.SetSyntax(o); err != nil {
			t.Fatal(err)
		}
		if _, err = p.ScanStream(b, 0, StreamOptions{EnableInlineDecode: true}, sc); err != nil {
			t.Fatal(err)
		}
		a, v := sc.FieldProfile(), s.FieldProfile()
		if a == nil || v == nil || *a != *v || int(a.Bytes) > len(b) || a.Complete && len(b) > s.opts.MaxBytes {
			t.Fatal("inconsistent output")
		}
	})
}

func TestIdentityProfileStreamStats(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		alphabet := make([]byte, 1024)
		for j := range alphabet {
			alphabet[j] = byte(j)
		}
		inputs := [][]byte{alphabet, bytes.Repeat([]byte("Z"), 65538), nil, []byte("a"), []byte("foo bar baz test data")}
		for _, n := range []int{63, 64, 65, 124, 125, 126, 2048} {
			inputs = append(inputs, bytes.Repeat([]byte("AaA 123/\x00é\xff?A\t"), n)[:n])
		}
		for _, limit := range []int{11, 8192, MaxSyntaxBytes} {
			o := SyntaxOptions{Languages: SyntaxAll, MaxTokens: 4, MaxBytes: limit, FieldProfile: true, FieldGrams: true, ResourceRelations: true}
			if err := sc.SetSyntax(o); err != nil {
				t.Fatal(err)
			}
			for _, data := range inputs {
				var want FieldProfile
				for n, opts := range []StreamOptions{{}, {CollectMorphology: true, EnableSketch12: true}, {EnableSketch12: true}, {CollectMorphology: true}} {
					if _, err := engine.ScanStream(data, 0, opts, sc); err != nil {
						t.Fatal(err)
					}
					got := *sc.FieldProfile()
					if n == 0 {
						want = got
					} else if got != want {
						t.Fatalf("size=%d limit=%d opts=%d profile mismatch", len(data), limit, n)
					}
				}
			}
		}
	}
}

func BenchmarkIdentityProfileStream(b *testing.B) {
	p := syntaxProgram(b)
	defer p.Close()
	sc, err := p.NewScratch()
	if err != nil {
		b.Fatal(err)
	}
	defer sc.Close()
	if err := sc.SetSyntax(SyntaxOptions{Languages: SyntaxAll, FieldProfile: true, ResourceRelations: true}); err != nil {
		b.Fatal(err)
	}
	data := bytes.Repeat([]byte("Blue summer sky"), 128)
	o := StreamOptions{CollectMorphology: true, EnableSketch12: true}
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := p.ScanStream(data, 0, o, sc); err != nil {
			b.Fatal(err)
		}
	}
}

func TestAlternativeProfileStreamStats(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, declared := range []FieldEncoding{FieldIdentity, FieldForm, FieldPercent, FieldJSONString, FieldHTMLReferences} {
			for _, limit := range []int{65, 2048} {
				o := SyntaxOptions{Languages: SyntaxAll, MaxTokens: 32, MaxBytes: limit, Field: declared,
					FieldAlternatives: AllFieldEncodings, FieldGrams: true, Sequence: true}
				if err := sc.SetSyntax(o); err != nil {
					t.Fatal(err)
				}
				ref, err := NewSyntaxState(o, nil)
				if err != nil {
					t.Fatal(err)
				}
				for _, change := range []string{"", "%20", "%20+%2520&amp;\t", "\\u0020", "%2", "&amp;", "++", "\xff\x00\n"} {
					for _, at := range []int{0, 62, 64, 125, 128, 257} {
						prefix := strings.Repeat("AA Ab café 91 ", 20)
						data := []byte(prefix[:at] + change + " " + prefix)
						ref.Reset()
						ref.Push(data)
						ref.Finish()
						if _, err := engine.ScanStream(data, 0, StreamOptions{CollectMorphology: true, EnableSketch12: true, EnableInlineDecode: true}, sc); err != nil {
							t.Fatal(err)
						}
						for mode := FieldIdentity; mode <= FieldHTMLReferences; mode++ {
							v, ok := sc.FieldView(mode)
							want, has := ref.FieldView(mode)
							if !ok || !has {
								t.Fatal("missing view", mode)
							}
							verifyAlternate(t, v, want)
						}
					}
				}
			}
		}
	}
}

// Exercise both sides of the raw-statistics reuse threshold. A late
// fork has to inherit every byte preceding its own first edit.
func TestShortProfileStreamStats(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, alternatives := range []FieldSet{0, AllFieldEncodings} {
			for _, limit := range []int{16, 63, 128} {
				o := SyntaxOptions{Languages: SyntaxAll, FieldProfile: true, FieldGrams: true, Sequence: true, FieldAlternatives: alternatives, MaxBytes: limit}
				if err := sc.SetSyntax(o); err != nil {
					t.Fatal(err)
				}
				ref, err := NewSyntaxState(o, nil)
				if err != nil {
					t.Fatal(err)
				}
				for _, n := range []int{15, 16, 17, 31, 32, 33, 62, 63, 64, 65} {
					for _, suffix := range []string{"", "%20", "%2", "%2520+", "&amp;", "\\u002e", "\xff\x00", "%2f+&amp;\\u0031"} {
						data := append(bytes.Repeat([]byte("aβ/09."), 10)[:n-len(suffix)], suffix...)
						ref.Reset()
						ref.Push(data)
						ref.Finish()
						opts := StreamOptions{CollectMorphology: true, EnableSketch12: true, EnableInlineDecode: true}
						if _, err := engine.ScanStream(data, 0, opts, sc); err != nil {
							t.Fatal(err)
						}
						for mode := FieldIdentity; mode <= FieldHTMLReferences; mode++ {
							if mode != FieldIdentity && alternatives == 0 {
								continue
							}
							got, ok := sc.FieldView(mode)
							want, has := ref.FieldView(mode)
							if !ok || !has {
								t.Fatalf("missing %d-byte view %d", n, mode)
							}
							verifyAlternate(t, got, want)
						}
					}
				}
			}
		}
	}
}
