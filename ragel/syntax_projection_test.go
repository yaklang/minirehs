package ragel

import (
	"bytes"
	"encoding/base64"
	"slices"
	"testing"
)

func checkProjectedLane(t testing.TB, ref, got *Scratch, cfg SyntaxOptions, only bool) {
	t.Helper()
	if ref.Stats != got.Stats || !bytes.Equal(ref.NormBytes(), got.NormBytes()) || !bytes.Equal(ref.B64Bytes(), got.B64Bytes()) ||
		ref.TrackSlot(TrackRaw, 0) != got.TrackSlot(TrackRaw, 0) || ref.TrackSlot(TrackDecoded, 0) != got.TrackSlot(TrackDecoded, 0) {
		t.Fatal("lexical behavior changed")
	}
	for _, tr := range []TrackKind{TrackRaw, TrackDecoded, TrackBase64} {
		a, b := ref.TrackSyntax(tr), got.TrackSyntax(tr)
		r, z := ref.TrackReduction(tr), got.TrackReduction(tr)
		if only && (tr != TrackRaw || cfg.Field != FieldIdentity) {
			a, r = nil, nil
		}
		if (a == nil) != (b == nil) || a != nil && *a != *b || (r == nil) != (z == nil) || r != nil && *r != *z {
			t.Fatalf("track %v ownership or statistics changed with %+v", tr, cfg)
		}
	}
	a, b := ref.FieldSyntax(), got.FieldSyntax()
	r, z := ref.FieldReduction(), got.FieldReduction()
	if (a == nil) != (b == nil) || (r == nil) != (z == nil) || r != nil && *r != *z {
		t.Fatal("field ownership or reduction changed")
	}
	if a == nil {
		return
	}
	if a.Summary == nil || b.Summary == nil || *a.Summary != *b.Summary || a.Encoding != b.Encoding || a.ErrorAt != b.ErrorAt ||
		a.Changes != b.Changes || a.Mapped != b.Mapped || a.MapLimited != b.MapLimited || a.count != b.count ||
		!slices.Equal(a.edits[:a.count], b.edits[:b.count]) {
		t.Fatalf("field projection differs, mode %d, error %d/%d, offsets %d/%d", cfg.Field, a.ErrorAt, b.ErrorAt, a.Mapped, b.Mapped)
	}
}

func TestFieldTokenPlan(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, EnableWindowEntropy: true, EnableSketch12: true, CollectMorphology: true, SkipLegacyMaterialize: true}
	data := [][]byte{
		nil, []byte("title AS name"), []byte("AS%20name"), []byte("item+AS+item"),
		[]byte(`title\u0020AS\u0020item\uD83D\uDC26`), []byte("a%2"), []byte("AA%3D%3D"),
		[]byte(base64.StdEncoding.EncodeToString([]byte("select title AS name from catalog"))),
		[]byte("AS%25%34%31%2520name"), []byte("AS&#x26;&lt;title&gt;"),
		[]byte("SELECT x=2 AS y FROM t WHERE a%3D2 AND b IS NOT NULL"),
		[]byte("AS%2Q"), []byte(`left\uD801\wrong`), bytes.Repeat([]byte("AS%20token%3B"), 150),
		[]byte(`{"data":"SELECT id%20FROM%20data"}`), []byte(`<pre>{&quot;item&quot;:true}</pre>`),
	}
	for _, engine := range []*Program{p, p.PureGoView()} {
		reg, err := engine.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer reg.Close()
		ref, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer ref.Close()
		for pass := 0; pass < 6; pass++ {
			only := pass%3 != 1
			plan := func(i int) (SyntaxOptions, TokenReducer) {
				o := SyntaxOptions{Languages: SyntaxAll, Field: FieldEncoding((i + pass/3) % (1 + int(FieldHTMLReferences)))}
				if i%7 != 1 && pass != 2 {
					o.InnerLanguages = SyntaxAll
					o.SQLRelations = true
				}
				switch i % 7 {
				case 1:
					o.Languages = SyntaxTokens
				case 2:
					o.MaxTokens = 3
				case 3:
					o.MaxBytes = 6
				case 4:
					o.MaxDepth = 1
				case 5:
					return o, nil
				case 6:
					return SyntaxOptions{}, nil
				}
				return o, testReduce
			}
			if only {
				err = reg.SetFieldTokenPlan(plan)
			} else {
				err = reg.SetTokenPlan(plan)
			}
			if err != nil {
				t.Fatal(err)
			}
			seen := 0
			visit := func(i int, b []byte, sc *Scratch) {
				if i != seen {
					t.Fatal("out of order")
				}
				seen++
				o, reducer := plan(i)
				if err := ref.SetSyntaxReducer(o, reducer); err != nil {
					t.Fatal(err)
				}
				if _, err := engine.ScanStream(b, 0, opts, ref); err != nil {
					t.Fatal(err)
				}
				checkProjectedLane(t, ref, sc, o, only)
				u, w := ref.FieldSQLRelations(), sc.FieldSQLRelations()
				if (u == nil) != (w == nil) || u != nil && *u != *w || only && o.Field != FieldIdentity && sc.SQLRelations(TrackRaw) != nil {
					t.Fatal("SQL relation view changed", i, pass)
				}
				a, bInner := ref.FieldInnerSyntax(), sc.FieldInnerSyntax()
				if (a == nil) != (bInner == nil) || a != nil && *a != *bInner {
					t.Fatal("field child changed", i, pass)
				}
				if only && o.Field != FieldIdentity && sc.InnerSyntax(TrackRaw) != nil {
					t.Fatal("single-view plan leaked raw child", i, pass)
				}
				if pass == 0 && sc.rawTrack.grammar != nil && sc.rawTrack.grammar.field != nil && sc.rawTrack.grammar.field.dst != nil {
					t.Fatal("unrequested second parser")
				}
			}
			if err = reg.Begin(0, opts, RegionLimits{}, visit); err != nil || reg.SetFieldTokenPlan(plan) == nil {
				t.Fatal(err)
			}
			for i := 0; i < 7*5*len(data); i++ {
				if ok, err := reg.Push(i, data[i%len(data)]); !ok || err != nil {
					t.Fatal(i, err)
				}
			}
			if _, err = reg.Finish(); err != nil || seen != 7*5*len(data) {
				t.Fatal(seen, err)
			}
		}
		if err = reg.SetFieldTokenPlan(nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFieldTokenPlanRejectsExtraTracks(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	r, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	plan := func(i int) (SyntaxOptions, TokenReducer) {
		return SyntaxOptions{Languages: SyntaxSQL, Field: FieldPercent, IncludeBase64: i == 1}, testReduce
	}
	if err := r.SetFieldTokenPlan(plan); err != nil {
		t.Fatal(err)
	}
	seen := 0
	run := func() error {
		if err := r.Begin(0, StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true}, RegionLimits{}, func(i int, _ []byte, sc *Scratch) {
			if sc.FieldSyntax() != nil || sc.FieldReduction() != nil || sc.TrackSyntax(TrackRaw) != nil {
				t.Fatal("stale observer after aborted batch")
			}
			seen++
		}); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if ok, err := r.Push(i, []byte("pending%20field")); !ok || err != nil {
				t.Fatal(i, err)
			}
		}
		_, err := r.Finish()
		return err
	}
	if err := run(); err != errSyntaxLimits || seen != 0 {
		t.Fatal("invalid field plan accepted", err, seen)
	}
	if err := r.SetFieldTokenPlan(nil); err != nil {
		t.Fatal(err)
	}
	if err := run(); err != nil || seen != 2 {
		t.Fatal("scanner did not recover", err, seen)
	}
}

func BenchmarkFieldTokenPlan(b *testing.B) {
	p := syntaxProgram(b)
	defer p.Close()
	opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, CollectMorphology: true, SkipLegacyMaterialize: true}
	data := []byte("SELECT%20sum%28amount%29%20AS%20total%20FROM%20receipts%20GROUP%20BY%20region")
	plan := func(int) (SyntaxOptions, TokenReducer) {
		return SyntaxOptions{Languages: SyntaxSQL, Field: FieldPercent}, testReduce
	}
	for _, mode := range []string{"lexical", "field", "all"} {
		b.Run(mode, func(b *testing.B) {
			r, err := p.NewRegionScanner()
			if err != nil {
				b.Fatal(err)
			}
			defer r.Close()
			switch mode {
			case "field":
				err = r.SetFieldTokenPlan(plan)
			case "all":
				err = r.SetTokenPlan(plan)
			}
			if err != nil {
				b.Fatal(err)
			}
			var last *Scratch
			visit := func(_ int, _ []byte, sc *Scratch) { last = sc }
			const width = 8
			run := func() {
				if err := r.Begin(0, opts, RegionLimits{}, visit); err != nil {
					b.Fatal(err)
				}
				for i := 0; i < width; i++ {
					if ok, err := r.Push(i, data); !ok || err != nil {
						b.Fatal(i, err)
					}
				}
				if _, err := r.Finish(); err != nil {
					b.Fatal(err)
				}
			}
			run()
			b.SetBytes(int64(width * len(data)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				run()
			}
			b.StopTimer()
			if last == nil || (last.FieldReduction() != nil) != (mode != "lexical") {
				b.Fatal("unexpected field reduction")
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/(float64(b.N)*width), "ns/field")
		})
	}
}

func FuzzSyntaxProjection(f *testing.F) {
	p := syntaxProgram(f)
	f.Cleanup(func() { p.Close() })
	for _, s := range []string{`xAS%20YAS...`, `a+b+c`, `test\uD840\uDF82`, `plain%`, `pASs...`, `YWJjZA%3D%3D`, `YQ`} {
		f.Add([]byte(s), byte(1), byte(0))
	}
	// Both encodings select the local percent observer. The second
	// cuts the input in the first triplet.
	f.Add([]byte("na%6De%20AS%20xyz%G0"), byte(36), byte(0))
	f.Add([]byte("note%20AS%20x"), byte(32|16), byte(6))
	o := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, CollectMorphology: true, EnableSketch12: true, SkipLegacyMaterialize: true}
	type pair struct {
		p   *Program
		ref *Scratch
		reg *RegionScanner
	}
	var pairs []pair
	for _, engine := range []*Program{p, p.PureGoView()} {
		ref, err := engine.NewScratch()
		if err != nil {
			f.Fatal(err)
		}
		reg, err := engine.NewRegionScanner()
		if err != nil {
			f.Fatal(err)
		}
		pairs = append(pairs, pair{engine, ref, reg})
		f.Cleanup(func() { reg.Close(); ref.Close() })
	}
	f.Fuzz(func(t *testing.T, b []byte, enc, limit byte) {
		if len(b) > 4096 {
			return
		}
		cfg := SyntaxOptions{Languages: SyntaxAll, Field: 1 + FieldEncoding(enc)%FieldHTMLReferences}
		if enc&8 != 0 {
			cfg.Languages = SyntaxTokens
		}
		if enc&16 != 0 {
			cfg.MaxBytes = int(limit)
		} else {
			cfg.MaxTokens = int(limit)
		}
		plan := func(int) (SyntaxOptions, TokenReducer) { return cfg, testReduce }
		for _, x := range pairs {
			if err := x.ref.SetSyntaxReducer(cfg, testReduce); err != nil {
				t.Fatal(err)
			}
			if _, err := x.p.ScanStream(b, 0, o, x.ref); err != nil {
				t.Fatal(err)
			}
			setPlan := x.reg.SetFieldTokenPlan
			if enc&32 != 0 {
				setPlan = x.reg.SetLocalFieldTokenPlan
			}
			if err := setPlan(plan); err != nil {
				t.Fatal(err)
			}
			if err := x.reg.Begin(0, o, RegionLimits{}, func(_ int, _ []byte, s *Scratch) {
				checkProjectedLane(t, x.ref, s, cfg, true)
			}); err != nil {
				t.Fatal(err)
			}
			if ok, err := x.reg.Push(0, b); !ok || err != nil {
				t.Fatal(err)
			}
			if _, err := x.reg.Finish(); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// A local plan may use the Go lexer on a committed span. Compare it to
// the synchronous lexer with the same reducer across cutoffs, callbacks
// inside ordinary words and percent sequences, and reused lanes.
func TestLocalFieldTokenPlan(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	opts := contentOptions()
	opts.ContentMinBytes = 0
	inputs := [][]byte{
		[]byte("item%20AS%20title%3D%34%32"),
		[]byte("%20%2AS%0Aas%2"),
		[]byte("book%20AS%G1part"),
		[]byte("AS+%2B%25%30%00%FF"),
		[]byte("AS%20x%41%42%43"),
		[]byte("unit%20AS%09amount"),
		[]byte("title\\u0020AS\\u0020item"),
		[]byte("AS 2e4"),
		[]byte("uABEf%41xCaFE%20XbfZG%2A"),
		[]byte("onabcdefghI%4A%6Bonabcdefghij"),
		[]byte("username%20AND%20account%2"),
		[]byte("qword%41alpha09%G0suffix"),
		[]byte(`xCafE\u0041AbcDEFgHiJ\uD83D\uDE03uAbZZ`),
	}
	for _, n := range []int{maxLocalFieldBytes - 1, maxLocalFieldBytes, maxLocalFieldBytes + 1} {
		inputs = append(inputs, bytes.Repeat([]byte("a%20AS%2B"), (n+8)/9)[:n])
	}
	plan := func(i int) (SyntaxOptions, TokenReducer) {
		o := SyntaxOptions{Languages: SyntaxAll, Field: FieldPercent}
		switch i {
		case 3:
			o.MaxTokens = 3
		case 4:
			o.MaxBytes = 8 // cut in the second escape
		case 5:
			o.FieldProfile = true
		case 6, 12:
			o.Field = FieldJSONString
		case 7:
			o.Field = FieldIdentity
		}
		return o, testReduce
	}
	for _, engine := range []*Program{p, p.PureGoView()} {
		reg, err := engine.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer reg.Close()
		ref, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer ref.Close()
		for _, local := range []bool{true, false, true} {
			set := reg.SetFieldTokenPlan
			if local {
				set = reg.SetLocalFieldTokenPlan
			}
			if err := set(plan); err != nil {
				t.Fatal(err)
			}
			seen := 0
			visit := func(i int, b []byte, sc *Scratch) {
				o, reduce := plan(i)
				if i != seen || sc.rawTrack.localTokens != (local && len(b) <= maxLocalFieldBytes && !o.FieldProfile) {
					t.Fatalf("field %d, local plan %t", i, local)
				}
				seen++
				if err := ref.SetSyntaxReducer(o, reduce); err != nil {
					t.Fatal(err)
				}
				if _, err := engine.ScanStream(b, 0, opts, ref); err != nil {
					t.Fatal(err)
				}
				checkProjectedLane(t, ref, sc, o, true)
				for j := 0; j < sc.Stats.NormLen; j++ {
					a, z := ref.NormRawRange(j, j+1)
					lo, hi := sc.NormRawRange(j, j+1)
					if a != lo || z != hi {
						t.Fatalf("field %d normalized position %d", i, j)
					}
				}
			}
			if err = reg.Begin(0, opts, RegionLimits{}, visit); err != nil {
				t.Fatal(err)
			}
			if reg.SetLocalFieldTokenPlan(nil) == nil {
				t.Fatal("changed a running plan")
			}
			for i, b := range inputs {
				if ok, err := reg.Push(i, b); err != nil || !ok {
					t.Fatal(i, err)
				}
			}
			if _, err = reg.Finish(); err != nil || seen != len(inputs) {
				t.Fatal(seen, err)
			}
		}
		if err = reg.SetLocalFieldTokenPlan(nil); err != nil {
			t.Fatal(err)
		}
	}
}

// Compare the state on each side of the split, before EOF can turn
// unfinished words, failed escapes or different offsets into the same token.
func TestLocalPercentSpanBoundaries(t *testing.T) {
	makeTrack := func() *trackRuntime {
		s, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, Field: FieldPercent}, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.fieldOnly = true
		return &trackRuntime{grammar: s}
	}
	fast, ref := makeTrack(), makeTrack()
	for _, str := range []string{
		"title%20uCAfe%41xFaZe%20XabcD",
		"ab%43defghijKLM%4Eop%20onabcdefghIJK",
		"0mes%31%20a23letter%20mixed_ABC%2",
		"prefix%G1%41suffix", "a中bc%20%F0%80tag%20UAAaa",
	} {
		raw := []byte(str)
		for cut := 0; cut <= len(raw); cut++ {
			fast.beginSyntax()
			ref.beginSyntax()
			start := 0
			for _, end := range []int{cut, len(raw)} {
				fast.consumeFieldSpan(raw[start:end], uint32(start))
				for i := start; i < end; i++ {
					ref.fieldLex.push(raw[i], uint32(i), &ref.lexer, ref.grammar)
					if ref.fieldLex.state == fieldPrefix {
						ref.lexer.push(raw[i], uint32(i), ref.grammar)
					}
				}
				a, b := &fast.grammar.field.view, &ref.grammar.field.view
				if fast.lexer != ref.lexer || fast.fieldLex != ref.fieldLex || fast.grammar.out != ref.grammar.out ||
					a.Changes != b.Changes || a.count != b.count || !slices.Equal(a.edits[:a.count], b.edits[:b.count]) {
					t.Fatalf("input %q split %d, lexer or edit state differs at %d", str, cut, end)
				}
				start = end
			}
		}
	}
}
