package ragel

import (
	"reflect"
	"testing"
)

func TestColumnSubscription(t *testing.T) {
	program, _ := positionProgram(t)
	l, err := CompileLanguages(LanguageSpec{
		Terms: languageWords(t), MaxStates: 64, Forms: []string{"[a-z]+[+]b"},
		Views: []LanguageView{{Percent: CompilePercentPlan(PercentOptions{AllowMalformed: true})}},
	})
	if err != nil {
		t.Fatal(err)
	}
	opts := StreamOptions{CollectChainPositions: true, EnableInlineDecode: true, CollectMorphology: true, SkipLegacyMaterialize: true}
	for _, p := range []*Program{program, program.PureGoView()} {
		sc, ref := positionScratch(t, p), positionScratch(t, p)
		c := new(ColumnSubscription)
		for _, x := range []string{"ab", "a%62", "%%a+b", "%61b", "abcd", "a", "b", "x", "a%", "", "abc%64"} {
			data := []byte(x)
			expect, err := p.ScanStream(data, 0, opts, ref)
			if err != nil {
				t.Fatal(err)
			}
			ctx, a, err := c.Scan(p, l, data, 0, opts, sc)
			if err != nil || ctx != expect || a.Status() != 0 || sc.decodedLanguages != nil {
				t.Fatalf("state %q got %v %v: %v", x, a.Status(), ctx, err)
			}
			if !reflect.DeepEqual(ref.Stats, a.Statistics()) {
				t.Fatalf("statistics changed on %q", x)
			}
			for _, tr := range []TrackKind{TrackRaw, TrackDecoded} {
				pos, ok := ref.TrackChainPositions(tr)
				af := a.Results()
				if g, on := af.ChainPositions(tr); on != ok || g != pos {
					t.Fatalf("positions changed on %q track %d", x, tr)
				}
			}
			clear(data)
			raw, bound := a.Language(TrackRaw, 0)
			pct, pctOK := a.Language(TrackRaw, 1)
			dec, decOK := a.Language(TrackDecoded, 0)
			if !bound || !pctOK || raw.SourceBytes != len(x) || raw.Bytes != len(x) || pct.SourceBytes != len(x) || decOK != sc.Stats.HasDecoded {
				t.Fatalf("coverage %q %t %t %d %d %d %t", x, bound, pctOK, raw.SourceBytes, raw.Bytes, pct.SourceBytes, decOK)
			}
			if x == "a%62" || x == "%61b" {
				if raw.Terms[0]&1 != 0 || pct.Terms[0]&1 == 0 || !decOK || dec.Terms[0]&1 == 0 || dec.SourceBytes != 2 {
					t.Fatalf("view isolation %q %#x %#x %t %#x", x, raw.Terms[0], pct.Terms[0], decOK, dec.Terms[0])
				}
			}
			if (x == "b" || x == "") && raw.Terms[0]|pct.Terms[0] != 0 {
				t.Fatal("crossed field boundary")
			}
		}
		if _, a, err := c.Scan(p, nil, nil, 0, opts, sc); err == nil || a.Status() == 0 {
			t.Fatal("accepted undeclared subscription")
		}
		data := []byte("j%61bcdk")
		if n := testing.AllocsPerRun(100, func() {
			if _, _, err := c.Scan(p, l, data, 0, opts, sc); err != nil {
				panic(err)
			}
		}); n != 0 {
			t.Errorf("warm allocations: %.2f", n)
		}
	}
}

func TestColumnOrderedKeys(t *testing.T) {
	prog, _ := positionProgram(t)
	l, err := CompileLanguages(LanguageSpec{Terms: languageWords(t)})
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []GramStrideSpec{
		{Min: 3, Max: 5, BucketBits: 14, PrefixBytes: 64, PrefixStep: 2, TailStarts: 64, Salts: [2]uint64{7, 227}, FoldASCII: true, Space: []byte{'\n'}},
		{Min: 1, Max: 7, BucketBits: 14, PrefixStep: 1, TailStarts: 8},
		{Min: 2, Max: 2, BucketBits: 9, PrefixBytes: 4, PrefixStep: 2, TailStarts: 3},
	} {
		p, err := CompileGramStride(spec)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := CompileActionColumn(l, p)
		if err != nil {
			t.Fatal(err)
		}
		for _, prog := range []*Program{prog, prog.PureGoView()} {
			sc := positionScratch(t, prog)
			var c ColumnSubscription
			raw := make([]byte, 4097)
			for i := range raw {
				raw[i] = byte(37*i + 29)
			}
			opts := StreamOptions{EnableInlineDecode: true, CollectMorphology: true, SkipLegacyMaterialize: true}
			keys, expect := make([]uint16, p.Capacity()), make([]uint16, p.Capacity())
			for _, n := range []int{0, 1, 2, 3, 4, 5, 8, 16, 64, 65, 67, 98, 99, 100, 193, 256, 1024, 4097, 3, 0} {
				want, s := p.Project(raw[:n], expect)
				if s != 0 {
					t.Fatal(s)
				}
				_, a, got, e := plan.Scan(&c, prog, raw[:n], 0, opts, sc, keys)
				if e != nil || got != want || a.Status() != 0 || !reflect.DeepEqual(keys[:got], expect[:want]) {
					t.Fatalf("%d bytes: got %d want %d err=%v", n, got, want, e)
				}
				if c.sampler.Visits() > n || c.reader.stride != nil || c.sampler.keys != nil {
					t.Fatal("invalid visits or escaped subscription")
				}
			}
			if _, _, n, e := plan.Scan(&c, prog, raw, 0, opts, sc, keys[:1]); e == nil || n != 0 {
				t.Fatal("short output committed")
			}
			if _, _, e := c.Scan(prog, l, raw, 0, opts, sc); e != nil || c.reader.stride != nil {
				t.Fatal("leaked ordered keys", e)
			}
			if v := testing.AllocsPerRun(32, func() {
				if _, _, _, e := plan.Scan(&c, prog, raw[:67], 0, opts, sc, keys); e != nil {
					panic(e)
				}
			}); v != 0 {
				t.Errorf("warm keys: %v allocations", v)
			}
		}
	}
}
