package ragel

import (
	"bytes"
	"reflect"
	"testing"
)

func testReduce(r *TokenRegisters, t SyntaxToken) {
	r[0]++
	r[1] = r[1]*31 + uint64(t.End()-t.Start())
	if t.Name() {
		r[2]++
	}
	if t.Number() {
		r[3]++
	}
	if b, ok := t.Symbol(); ok {
		r[4]++
		r[5] = r[5]*17 + uint64(b)
	}
	if t.EqualFold("as") {
		r[6]++
	}
	if t.EqualFold("xYzAbCdEfG") {
		r[7]++
	}
	if t.EqualFold("") || t.EqualFold("@s") || t.EqualFold("A1") || t.EqualFold("xyzabcdefgh") {
		r[8]++
	}
	if uint64(t.Start()) < r[9] || t.Start() >= t.End() {
		r[10]++
	}
	r[9] = uint64(t.End())
	r[11] = r[11]*37 ^ t.WordID()
	if t.ASCIIIdentifier() {
		r[11]++
	}
	if t.UpperIdentifier() {
		r[11] += 3
	}
	if u, ok := t.UnicodeUnit(); ok {
		r[11] += uint64(u) + 2
	}
}
func testReduceOther(r *TokenRegisters, t SyntaxToken) { r[11]++ }

func TestTokenASCIIName(t *testing.T) {
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxTokens}, nil)
	for _, tc := range []struct {
		input string
		ok    bool
	}{
		{"x", true}, {"A2", true}, {"Z_total_13", true},
		{"measure_2026_east", true}, {"4q", false}, {"_name", false},
		{"9", false}, {"abc月", false}, {"?", false},
	} {
		s.SetTokenReducer(func(_ *TokenRegisters, tok SyntaxToken) {
			if tok.ASCIIName() != tc.ok {
				t.Errorf("name of %q", tc.input)
			}
		})
		for i := 0; i < len(tc.input); i++ {
			s.Push([]byte(tc.input[i : i+1]))
		}
		if s.Finish().Tokens != 1 {
			t.Fatal(tc.input)
		}
	}
}

func TestTokenUpperIdentifier(t *testing.T) {
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxTokens}, nil)
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"A", true}, {"TOTAL_2", true}, {"COLUMN_WEIGHT_2", true},
		{"Column", false}, {"COLUMN_WEIGHT_2x", false}, {"a", false},
		{"_A", false}, {"39", false}, {"A月", false}, {"?", false},
	} {
		s.SetTokenReducer(func(_ *TokenRegisters, tok SyntaxToken) {
			if tok.UpperIdentifier() != tc.want {
				t.Errorf("case of %q", tc.name)
			}
		})
		s.Push([]byte(tc.name))
		if s.Finish().Tokens != 1 {
			t.Fatal(tc.name)
		}
	}
}

func TestTokenUnits(t *testing.T) {
	st, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxTokens}, nil)
	for _, tc := range []struct {
		raw             string
		unit            uint16
		ok, ascii, word bool
	}{
		{"u00e9tude", 0xe9, true, true, false},
		{"uDC01", 0xdc01, true, true, false},
		{"u0000", 0, true, true, false},
		{"uABcD語", 0xabcd, true, false, false},
		{"uabcd", 0xabcd, true, true, true},
		{"Uabcd", 0, false, true, true},
		{"ua2Cfgh", 0xa2cf, true, true, false},
		{"ua2Cgh", 0, false, true, false},
		{"u_ffF", 0, false, true, false},
		{"u01A", 0, false, true, false},
		{"u123語", 0, false, false, false},
		{"_", 0, false, true, false},
		{"0", 0, false, true, false},
		{"longerNameHere", 0, false, true, false},
		{"?", 0, false, false, false},
	} {
		st.SetTokenReducer(func(r *TokenRegisters, tok SyntaxToken) {
			r[0]++
			u, ok := tok.UnicodeUnit()
			if u != tc.unit || ok != tc.ok || tok.ASCIIIdentifier() != tc.ascii || (tok.WordID() != 0) != tc.word || tc.word && tok.WordID() != keywordID(tc.raw) {
				t.Errorf("%q: unit=%04x ok=%v ascii=%v word=%x", tc.raw, u, ok, tok.ASCIIIdentifier(), tok.WordID())
			}
		})
		for i := 0; i < len(tc.raw); i++ {
			st.Push([]byte(tc.raw[i : i+1]))
		}
		st.Finish()
		if st.Reduction()[0] != 1 {
			t.Fatal(tc.raw)
		}
	}
	cfg := SyntaxOptions{Languages: SyntaxAll, Field: FieldPercent, IncludeBase64: true}
	b := bytes.Repeat([]byte("u0000\t\\u00E9tude %5Cu%34%65%30%30%5cuD800 %5cu_0ff%09A2 語 u0012"), 12)
	cs, _ := NewSyntaxState(cfg, nil)
	cs.Push(b)
	if cs.Finish().Tabs != 12 || cs.FieldSyntax().Summary.Tabs != 24 {
		t.Fatal("lost tab at field fork")
	}
	p := syntaxProgram(t)
	defer p.Close()
	for _, cut := range []int{1, 5, 12, 31, len(b) - 1} {
		checkTokenParity(t, p, b, cfg, cut)
	}
}

func TestTokenClasses(t *testing.T) {
	for _, words := range []map[string]byte{{"": 1}, {"a": 0}, {"1a": 1}, {"a": 1, "A": 1}, {"abcdefghijk": 1}} {
		if _, err := NewTokenClasses(words); err == nil {
			t.Fatalf("accepted %v", words)
		}
	}
	words := map[string]byte{"As": 3, "abcdefghij": 5}
	d, err := NewTokenClasses(words)
	if err != nil {
		t.Fatal(err)
	}
	clear(words)
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxTokens}, nil)
	s.SetTokenReducer(func(r *TokenRegisters, t SyntaxToken) {
		r[0] = r[0]*10 + uint64(d.Class(t))
	})
	s.Push([]byte("AS as AbCdEFgHIJ abcdefghijk as_ 1 . ab"))
	s.Finish()
	if s.Reduction()[0] != 33500000 {
		t.Fatal(s.Reduction()[0])
	}
}

func TestTokenRegisters(t *testing.T) {
	cfg := SyntaxOptions{Languages: SyntaxTokens, Field: FieldPercent}
	st, err := NewSyntaxState(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.SetTokenReducer(testReduce)
	raw := []byte("AS xyzabcdefg %41s.0\x00 @s A1 xyzabcdefgh é")
	st.Push(raw)
	if st.Reduction() != nil || st.FieldReduction() != nil {
		t.Fatal("unfinished token stream")
	}
	if v := st.Finish(); v.Languages != 0 || v.Events != 0 || v.Tokens == 0 {
		t.Fatal("unexpected grammar events")
	}
	r, q := st.Reduction(), st.FieldReduction()
	if r == nil || q == nil || r == q || r[6] != 1 || q[6] != 2 || r[7] != 1 || q[7] != 1 || q[4] != 3 || q[3] != 1 || r[8]+q[8]+r[10]+q[10] != 0 {
		t.Fatal(r, q)
	}
	st.Reset()
	st.Push([]byte("as"))
	st.Finish()
	if st.Reduction() != st.FieldReduction() || st.Reduction()[0] != 1 {
		t.Fatal("unchanged layer")
	}
	if a := testing.AllocsPerRun(100, func() { st.Reset(); st.Push(raw); st.Finish() }); a != 0 {
		t.Fatal("per-field allocations", a)
	}
	st.SetTokenReducer(nil)
	st.Push(raw)
	st.Finish()
	if st.Reduction() != nil || st.FieldReduction() != nil {
		t.Fatal("stale reduction")
	}
	if _, e := NewSyntaxState(SyntaxOptions{Languages: SyntaxTokens | SyntaxSQL}, nil); e == nil {
		t.Fatal("mixed token-only mask")
	}
}

func checkTokenParity(t testing.TB, p *Program, b []byte, cfg SyntaxOptions, cut int) {
	t.Helper()
	st, err := NewSyntaxState(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.SetTokenReducer(testReduce)
	st.Push(b[:cut])
	st.Push(b[cut:])
	raw := *st.Finish()
	view := st.FieldSyntax()
	if st.Reduction()[0] != uint64(raw.Tokens) || st.Reduction()[10] != 0 || st.FieldReduction()[0] != uint64(view.Summary.Tokens) || st.FieldReduction()[10] != 0 {
		t.Fatal("non-monotone or missing events")
	}
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, CollectMorphology: true, SkipLegacyMaterialize: true}
		if err = sc.SetSyntaxReducer(cfg, testReduce); err != nil {
			t.Fatal(err)
		}
		if _, err = engine.ScanStream(b, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(st.Reduction(), sc.TrackReduction(TrackRaw)) || !reflect.DeepEqual(st.FieldReduction(), sc.FieldReduction()) || !reflect.DeepEqual(&raw, sc.TrackSyntax(TrackRaw)) || !reflect.DeepEqual(view, sc.FieldSyntax()) {
			t.Fatalf("raw or field divergence, size %d split %d options %+v", len(b), cut, cfg)
		}
		a := sc.Actions()
		var rs TokenRegisters
		var qs SyntaxSummary
		for _, k := range []TrackKind{TrackRaw, TrackDecoded, TrackBase64} {
			got := a.Reduction(k)
			if a.Available(k) && (!reflect.DeepEqual(got.Registers.Read(&rs), sc.TrackReduction(k)) || !reflect.DeepEqual(got.Summary.Read(&qs), sc.TrackSyntax(k))) {
				t.Fatalf("committed reduction mismatch for %v", k)
			}
			if got.Coverage().Mapped {
				t.Fatal("physical track borrowed field mapping")
			}
		}
		r := a.FieldReduction()
		f := r.Coverage()
		lo, hi, mapped := view.RawRange(0, view.Summary.Processed)
		if !reflect.DeepEqual(r.Summary.Read(&qs), view.Summary) || !reflect.DeepEqual(r.Registers.Read(&rs), st.FieldReduction()) || f.Encoding != view.Encoding || f.Runs != view.EditRuns() || f.ErrorAt != view.ErrorAt || f.Limited != view.MapLimited || f.Changes != view.Changes || f.From != lo || f.To != hi || f.Mapped != mapped {
			t.Fatal("field observations or mapping differ")
		}
		for _, tr := range []TrackKind{TrackDecoded, TrackBase64} {
			v := sc.TrackSyntax(tr)
			got := sc.TrackReduction(tr)
			if v == nil {
				if got != nil {
					t.Fatal("reduction without a track")
				}
				continue
			}
			buf := sc.NormBytes()
			if tr == TrackBase64 {
				buf = sc.B64Bytes()
			}
			o := cfg
			o.Field = FieldIdentity
			ref, _ := NewSyntaxState(o, nil)
			ref.SetTokenReducer(testReduce)
			ref.Push(buf)
			ref.Finish()
			if !reflect.DeepEqual(got, ref.Reduction()) {
				t.Fatal("derived token divergence", tr, got, ref.Reduction())
			}
		}
		if err = sc.SetSyntax(cfg); err != nil {
			t.Fatal(err)
		}
		if _, err = engine.ScanStream(b, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		if sc.TrackReduction(TrackRaw) != nil || sc.FieldReduction() != nil || !reflect.DeepEqual(&raw, sc.TrackSyntax(TrackRaw)) {
			t.Fatal("reducer changed the grammar")
		}
	}
}
func TestTokenPlan(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	data := bytes.Repeat([]byte("AS k, a%20AS.. z;"), 45)
	cfg := SyntaxOptions{Languages: SyntaxTokens, Field: FieldPercent}
	for _, n := range []int{0, 2, 4, 6, 7, len(data) / 2, len(data)} {
		checkTokenParity(t, p, data, cfg, n)
	}
	for _, engine := range []*Program{p, p.PureGoView()} {
		reg, err := engine.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer reg.Close()
		plan := func(i int) (SyntaxOptions, TokenReducer) {
			switch i % 4 {
			case 1:
				return cfg, testReduce
			case 2:
				return cfg, testReduceOther
			case 3:
				return cfg, nil
			}
			return SyntaxOptions{}, nil
		}
		for pass := 0; pass < 3; pass++ {
			if pass == 2 {
				err = reg.SetSyntaxPlan(func(i int) SyntaxOptions { return cfg })
			} else {
				err = reg.SetTokenPlan(plan)
			}
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			err = reg.Begin(0, StreamOptions{EnableInlineDecode: true}, RegionLimits{}, func(i int, data []byte, sc *Scratch) {
				n++
				r := sc.FieldReduction()
				switch {
				case pass == 2 || i%4 == 0 || i%4 == 3:
					if r != nil || sc.TrackReduction(TrackRaw) != nil {
						t.Fatal("wrong owner")
					}
				case i%4 == 1:
					if r == nil || r[6] != 90 || r[11] == 0 {
						t.Fatal(i, r)
					}
				case i%4 == 2:
					if r == nil || r[0] != 0 || r[11] == 0 {
						t.Fatal(i, r)
					}
				}
			})
			if err != nil || reg.SetTokenPlan(plan) == nil {
				t.Fatal(err)
			}
			for j := 0; j < 18; j++ {
				if ok, err := reg.Push(j+pass, data); err != nil || !ok {
					t.Fatal(err)
				}
			}
			if _, err = reg.Finish(); err != nil || n != 18 {
				t.Fatal(n, err)
			}
		}
	}
}
func FuzzTokenReducer(f *testing.F) {
	p := syntaxProgram(f)
	defer p.Close()
	for _, s := range []string{"", "AS%41S%00", "\\u0041S", "%EA%20data", "ZW1iZWRkZWQ=", "xYzABCDEFG", "AA=="} {
		f.Add([]byte(s), uint16(0), uint8(0), uint8(0))
	}
	f.Fuzz(func(t *testing.T, data []byte, cut uint16, budget, mode uint8) {
		if len(data) > 4096 {
			t.Skip()
		}
		languages := SyntaxAll
		if mode&4 != 0 {
			languages = SyntaxTokens
		}
		cfg := SyntaxOptions{Languages: languages, Field: 1 + FieldEncoding(mode)%FieldHTMLReferences, IncludeBase64: true, MaxTokens: int(budget), MaxBytes: int(cut)}
		checkTokenParity(t, p, data, cfg, int(cut)%(len(data)+1))
	})
}
