package ragel

import (
	"slices"
	"strings"
	"testing"
)

func TestActivationSymbolsSharePrefix(t *testing.T) {
	words, err := CompileLexemeProjection(labelPlan(t), 3)
	if err != nil {
		t.Fatal(err)
	}
	p, err := words.CompileActivation(teaActivation())
	if err != nil {
		t.Fatal(err)
	}
	m, err := CompileSymbolMap(SymbolValue{Class: ActivationNatural}, SymbolValue{Class: ActivationInvalid}, []SymbolRange{
		{First: 0x200b, Last: 0x200d, Class: ActivationElide},
	})
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	if err := b.ObserveActivation(p, 3); err != nil {
		t.Fatal(err)
	}
	mask, err := CompileLiteralMask([]LiteralBit{{Text: "tea"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = b.ObserveJSONMasks(4096, mask); err != nil {
		t.Fatal(err)
	}
	if err = b.ObservePercentMasks(CompilePercentPlan(PercentOptions{PlusAsSpace: true}), 4096, mask); err != nil {
		t.Fatal(err)
	}
	var views [4]*SymbolPlan
	for i := range views {
		views[i], err = CompileSymbolPlan(m, SymbolOptions{Names: []SymbolName{{Text: "&colon;", Value: ':'}}, PlusAsSpace: i&1 != 0, PercentUTF8: i&1 != 0, JSONEscapes: i&2 != 0})
		if err != nil {
			t.Fatal(err)
		}
		roles := uint64(1)
		if i == 0 {
			roles = 3
		}
		for repeat := 0; repeat < 2; repeat++ {
			if err = b.ObserveActivationSymbols(p, views[i], roles); err != nil {
				t.Fatal(err)
			}
		}
	}
	extra, _ := CompileSymbolPlan(m, SymbolOptions{})
	if b.ObserveActivationSymbols(p, extra, 1) == nil || b.ObserveActivationSymbols(p, extra, 4) == nil {
		t.Fatal("bad binding accepted")
	}
	flag := b.Flag("field")
	b.OnMatch(b.Lit("note"), func(c *ActionCtx) { c.SetFlag(flag) })
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	rs, err := prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	samples := []string{"Tea=Book 12 Tea", "Tea=Book::((12)) Book", "Tea&colon;:Book", "Tea %3A%3a Book", "T%65a%3DTea\\nBook", "Tea\\u003a:Book%3A", "Tea%a+%3dBook\\uD834\\uDD1E", "%E2%80%8BTea=%0\\", "Tea\\u00\\nTea=\\uD800", "Tea\\uDC00=T\\u0065a", "Tea:é\u200d::茶", "Tea+" + strings.Repeat("Book ", 159) + "Tea=", strings.Repeat("T", 33) + "ea Book", "Tea " + strings.Repeat("Tea ", 189) + "%3ATea", "Tea\\", "Tea%", "Tea&colo", "Tea"}
	for k, src := range samples {
		for role := 0; role < 3; role++ {
			data := []byte(src)
			var expired RegionFacts
			done := false
			err = rs.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, RegionLimits{MaxRegions: 1, MaxBytes: len(src)}, func(o RegionOutput) {
				done = true
				expired = o.Facts()
				if role == 0 && k == 0 && o.lane.scopes.raw.activation.branches.active != 0 {
					t.Fatal("identical logical prefix started another lexer")
				}
				clear(data)
				for i, d := range views {
					var got, want []ActivationHit
					mask, field, ok := p.SymbolActivation(expired, d, true, nil, &got)
					if expected := role == 0 || role == 1 && i == 0; ok != expected {
						t.Fatalf("view %d role %d availability=%v", i, role, ok)
					}
					if !ok {
						continue
					}
					var buf LexemeBuffer
					ref := words.Begin([]byte(src), 0, RunIndex{}, &buf, nil)
					expect, _ := ref.Activate(p, d, &want)
					if mask != expect || !slices.Equal(got, want) {
						t.Fatalf("sample %d role %d view %d hits differ, mask=%d want=%d", k, role, i, mask, expect)
					}
					if !slices.Equal(field.buf.spans[:field.n], buf.spans[:ref.n]) {
						t.Fatalf("sample %d role %d view %d physical spans=%d want=%d", k, role, i, field.n, ref.n)
					}
					if _, again := field.Activate(p, d, nil); again {
						t.Fatal("delivered view was reactivated")
					}
				}
				copy(data, src)
			})
			if err != nil {
				t.Fatal(err)
			}
			rs.SetNextFieldRole(FieldRole(role))
			if _, err = rs.Push(0, data); err != nil {
				t.Fatal(err)
			}
			if _, err = rs.Finish(); err != nil || !done {
				t.Fatalf("delivery=%v err=%v", done, err)
			}
			if _, _, ok := p.SymbolActivation(expired, views[0], false, nil, nil); ok {
				t.Fatal("stale symbols")
			}
		}
	}
}

func TestActivationDemandDoesNotReopenClosedTracks(t *testing.T) {
	words, err := CompileLexemeProjection(labelPlan(t), 3)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := words.CompileActivation(teaActivation())
	if err != nil {
		t.Fatal(err)
	}
	table, _ := CompileSymbolMap(SymbolValue{Class: ActivationNatural}, SymbolValue{Class: ActivationInvalid}, nil)
	symbols, _ := CompileSymbolPlan(table, SymbolOptions{PercentUTF8: true, PlusAsSpace: true})
	b := NewBuilder()
	demand := ActivationDemand{RawUntilPercent: true}
	demand.RawUntil[0] = 1 << '!'
	demand.NormalizedUntil[0] = 1 << '!'
	if b.RestrictActivation(plan, 1, demand) == nil {
		t.Fatal("undeclared role bound")
	}
	if err = b.ObserveActivation(plan, 3); err != nil {
		t.Fatal(err)
	}
	if err = b.ObserveActivationSymbols(plan, symbols, 3); err != nil {
		t.Fatal(err)
	}
	if err = b.RestrictActivation(plan, 1, demand); err != nil {
		t.Fatal(err)
	}
	if b.RestrictActivation(plan, 1, ActivationDemand{WithoutNormalized: true}) == nil {
		t.Fatal("conflicting demand")
	}
	if err = b.RestrictActivation(plan, 2, ActivationDemand{WithoutNormalized: true}); err != nil {
		t.Fatal(err)
	}
	flag := b.Flag("field")
	b.OnMatch(b.Lit("note"), func(c *ActionCtx) { c.SetFlag(flag) })
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	rs, err := prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	for k, test := range []struct {
		src              string
		role             FieldRole
		physical, normal bool
	}{
		{"Tea%3DBook!", 0, false, false},
		{"!Tea%3DBook", 0, false, false},
		{"Tea%3DBook", 0, false, true},
		{"Tea%3DBook", 1, true, false},
		{"Tea!", 0, false, false},
		{"Tea", 0, true, false},
	} {
		delivered := false
		err = rs.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, RegionLimits{}, func(out RegionOutput) {
			delivered = true
			f := out.Facts()
			_, _, raw := plan.Activation(f, TrackRaw, true, nil)
			_, _, norm := plan.Activation(f, TrackDecoded, true, nil)
			got, _, ok := plan.SymbolActivation(f, symbols, true, nil, nil)
			ref := words.Begin([]byte(test.src), 0, RunIndex{}, nil, nil)
			want, _ := ref.Activate(plan, symbols, nil)
			if !ok || got != want || raw != test.physical || norm != test.normal {
				t.Fatalf("case %d physical=%v normal=%v symbols=%v/%d want=%d", k, raw, norm, ok, got, want)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		rs.SetNextFieldRole(test.role)
		if _, err = rs.Push(0, []byte(test.src)); err != nil {
			t.Fatal(err)
		}
		if _, err = rs.Finish(); err != nil || !delivered {
			t.Fatalf("delivery=%v err=%v", delivered, err)
		}
	}
}
