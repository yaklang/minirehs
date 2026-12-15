package ragel

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestSyntaxRegionSelection(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	inputs := [][]byte{
		{}, []byte("select title from catalog"),
		[]byte("percent%20quote%22%20and%20spaces"),
		[]byte(`a+b\"row\"\/end`),
		bytes.Repeat([]byte("part1%20AS%20part2,"), DefaultMaxDecodeBytes/18+1),
		bytes.Repeat([]byte("name"), 50),
		[]byte(base64.StdEncoding.EncodeToString([]byte("select key, count(*) from catalog"))),
		[]byte("end"),
	}
	for _, engine := range []*Program{p, p.PureGoView()} {
		reg, err := engine.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		cfg := SyntaxOptions{Languages: SyntaxAll, IncludeBase64: true}
		opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, MaxDecodeBytes: 2 * DefaultMaxDecodeBytes, SkipLegacyMaterialize: true}
		st, _ := NewSyntaxState(cfg, nil)
		seenBase64 := false
		for mode := 0; mode < 4; mode++ {
			active := func(i int) bool { return mode == 0 || mode == 1 && i%3 == 1 || mode == 2 && i%3 != 1 }
			chosen, visited := 0, 0
			if mode == 3 {
				err = reg.SetSyntax(SyntaxOptions{}, nil)
			} else {
				err = reg.SetSyntax(cfg, func(id int) bool {
					if id != chosen+43 {
						t.Fatalf("selection order: %d after %d", id, chosen)
					}
					chosen++
					return active(id)
				})
			}
			if err != nil {
				t.Fatal(err)
			}
			err = reg.Begin(0, opts, RegionLimits{MaxRegions: 23}, func(i int, data []byte, sc *Scratch) {
				if i != visited+43 {
					t.Fatal("reordered field", i)
				}
				visited++
				for _, k := range []TrackKind{TrackRaw, TrackDecoded, TrackBase64} {
					x := data
					enabled := active(i)
					if k == TrackDecoded {
						x = sc.NormBytes()
						enabled = enabled && sc.Stats.HasDecoded
					}
					if k == TrackBase64 {
						x = sc.B64Bytes()
						enabled = enabled && len(x) > 0
						seenBase64 = seenBase64 || enabled
					}
					got := sc.TrackSyntax(k)
					if !enabled {
						if got != nil {
							t.Fatalf("stale track %d for %d", k, i)
						}
						continue
					}
					st.Reset()
					st.Push(x)
					if got == nil || *got != *st.Finish() {
						t.Fatalf("field %d mode %d track %d: wrong summary", i, mode, k)
					}
				}
			})
			if err != nil || reg.SetSyntax(cfg, nil) == nil {
				t.Fatal("configuration changed within message", err)
			}
			for j := 0; j < 24; j++ {
				x := inputs[(j+j/8)%len(inputs)]
				var ok bool
				switch j % 3 {
				case 0:
					ok, err = reg.Push(43+j, x)
				case 1:
					ok, err = reg.PushLiteralPlus(43+j, x)
				case 2:
					ok, err = reg.PushJSONString(43+j, x)
				}
				if err != nil || ok != (j < 23) {
					t.Fatal("admission", err, j)
				}
			}
			sts, err := reg.Finish()
			if err != nil || sts.Scanned != 23 || visited != 23 || mode != 3 && chosen != 23 {
				t.Fatal(sts, err, chosen, visited)
			}
		}
		if !seenBase64 {
			t.Fatal("no base64 track observed")
		}
		if err = reg.Close(); err != nil || reg.syntax.active() {
			t.Fatal("close", err)
		}
	}
}

func TestSyntaxTruncatedTrack(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	input := []byte("select%20item%20from%20catalog")
	for _, prog := range []*Program{p, p.PureGoView()} {
		sc, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		if err = sc.SetSyntax(SyntaxOptions{Languages: SyntaxSQL}); err != nil {
			t.Fatal(err)
		}
		for _, cap := range []int{13, 0, 14, 0} {
			if _, err = prog.ScanStream(input, 0, StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: cap}, sc); err != nil {
				t.Fatal(err)
			}
			v := sc.TrackSyntax(TrackDecoded)
			if v == nil || (v.Status&SyntaxTruncated != 0) != (cap > 0) || sc.TrackSyntax(TrackRaw).Status.Incomplete() {
				t.Fatal("truncation", cap, v)
			}
			if cap == 0 {
				if v.SQL.Clauses != 2 {
					t.Fatal("stale prefix")
				}
				from, to := sc.NormRawRange(7, 11)
				if string(input[from:to]) != "item" {
					t.Fatal(from, to)
				}
			} else if v.SQL.Statements != 0 {
				t.Fatal("fabricated a full statement at the track limit")
			}
		}
	}
}

func TestSyntaxAllocation(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	cfg := SyntaxOptions{Languages: SyntaxAll}
	if err = sc.SetSyntax(cfg); err != nil {
		t.Fatal(err)
	}
	input := bytes.Repeat([]byte("SELECT sum(total) FROM sales WHERE ok%3D1; "), 10)
	st, _ := NewSyntaxState(cfg, nil)
	if n := testing.AllocsPerRun(100, func() {
		st.Reset()
		st.Push(input)
		st.Finish()
		if _, err = p.ScanStream(input, 0, StreamOptions{EnableInlineDecode: true}, sc); err != nil {
			panic(err)
		}
	}); n != 0 {
		t.Fatalf("unexpected allocations: %g", n)
	}
}

func TestSyntaxPlan(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	data := [][]byte{[]byte("SELECT+sum%28k%29+AS+n"), []byte("plain"), []byte(`\u003cx\u003ehi\u003c/x\u003e`), []byte("%51VMgVG90YWw%3D"), bytes.Repeat([]byte("%20"), 4000)}
	for _, engine := range []*Program{p, p.PureGoView()} {
		reg, err := engine.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		plan := func(i int) SyntaxOptions {
			switch i % len(data) {
			case 0:
				return SyntaxOptions{Languages: SyntaxSQL, Field: FieldForm}
			case 1:
				return SyntaxOptions{}
			case 2:
				return SyntaxOptions{Languages: SyntaxXML, Field: FieldJSONString}
			case 3:
				return SyntaxOptions{Languages: SyntaxAll, Field: FieldPercentBase64}
			default:
				return SyntaxOptions{Languages: SyntaxSQL, Field: FieldPercent, MaxBytes: 12000}
			}
		}
		if err := reg.SetSyntaxPlan(plan); err != nil {
			t.Fatal(err)
		}
		opts := StreamOptions{SkipLegacyMaterialize: true, EnableInlineDecode: true, MaxDecodeBytes: 16384}
		visit := func(i int, b []byte, sc *Scratch) {
			o := plan(i)
			g := sc.FieldSyntax()
			if o.Languages == 0 {
				if g != nil || sc.TrackSyntax(TrackRaw) != nil {
					t.Fatal("stale summary")
				}
				return
			}
			ref, _ := NewSyntaxState(o, nil)
			ref.Push(b)
			if v := ref.Finish(); g == nil || *sc.TrackSyntax(TrackRaw) != *v || *g.Summary != *ref.FieldSyntax().Summary || g.ErrorAt != -1 {
				t.Fatal("wrong field", i)
			}
			if o.Field == FieldPercentBase64 {
				if a, b, ok := g.RawRange(0, 2); !ok || a != 0 || b != 5 {
					t.Fatal("sextet coordinates", a, b, ok)
				}
			}
		}
		for pass := 0; pass < 2; pass++ {
			if err := reg.Begin(0, opts, RegionLimits{}, visit); err != nil {
				t.Fatal(err)
			}
			if reg.SetSyntaxPlan(nil) == nil {
				t.Fatal("mutable plan")
			}
			for i := 0; i < 24; i++ {
				if ok, e := reg.Push(i, data[i%len(data)]); !ok || e != nil {
					t.Fatal(e)
				}
			}
			if st, e := reg.Finish(); e != nil || st.Scanned != 24 {
				t.Fatal(e, st)
			}
		}
		if err := reg.SetSyntaxPlan(func(int) SyntaxOptions { return SyntaxOptions{Languages: SyntaxAll, Field: 200} }); err != nil {
			t.Fatal(err)
		}
		if err := reg.Begin(0, opts, RegionLimits{}, func(int, []byte, *Scratch) { t.Fatal("invalid callback") }); err != nil {
			t.Fatal(err)
		}
		if _, e := reg.Push(0, data[0]); e != nil {
			t.Fatal(e)
		}
		if _, e := reg.Finish(); e == nil {
			t.Fatal("bad plan")
		}
		if err := reg.SetSyntaxPlan(nil); err != nil {
			t.Fatal(err)
		}
		reg.Close()
	}
}
func TestSyntaxXMLLeafRanges(t *testing.T) {
	const input = "<root><a> x &amp; y </a><b><c/></b><nested><d>fine</d></nested><e>3</e><f>4</f><g>5</g></root>"
	v := checkSyntaxChunks(t, SyntaxOptions{Languages: SyntaxXML}, input)
	if v.Markup.LeafCount != 5 {
		t.Fatal(v.Markup)
	}
	for i, s := range []string{" x &amp; y ", "fine", "3", "4"} {
		span := v.Markup.LeafBody[i]
		if input[span[0]:span[1]] != s {
			t.Fatal(i, span)
		}
	}
}
