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
