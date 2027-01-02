package ragel

import (
	"strings"
	"testing"
)

func TestMappedSpelling(t *testing.T) {
	reject := SymbolValue{Class: 1}
	table, err := CompileSymbolMap(reject, reject, []SymbolRange{
		{First: '雪', Last: '雪', Bytes: "Q"}, {First: '🌲', Last: '🌲', Bytes: "T"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rules, err := CompileASCIIClassifier([]string{"Q T", "Q.*", "QT", "a{1,200}T"}, 512)
	if err != nil {
		t.Fatal(err)
	}
	m, err := CompileMappedClassifier(rules, table, 192)
	if err != nil {
		t.Fatal(err)
	}
	form := CompilePercentPlan(PercentOptions{PlusAsSpace: true, RequireUTF8: true})
	b := NewBuilder()
	word, err := CompileLiteralMask([]LiteralBit{{Text: "test", Bit: 0}})
	if err != nil {
		t.Fatal(err)
	}
	if err = b.ObservePercentMasks(form, 576, word); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err = b.ObserveMappedClassifier(m, form); err != nil {
			t.Fatal(err)
		}
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	r, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// One source cursor owns both the decoder and the subscribed DFA.
	// Reusing the same lane outside the declared budget retires the observer.
	sc, err := p.newScratch(true)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	opts := StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 1024}
	for _, n := range []int{576, 577, 11} {
		var lv scanLoopVars
		p.prepareScanStream(make([]byte, n), 0, &opts, sc, &lv, true, regionAuto)
		if (sc.mapped != nil) != (n <= 576) || sc.mapped != nil && lv.useC99 {
			t.Fatalf("width %d active %v native decoder %v", n, sc.mapped != nil, lv.useC99)
		}
	}
	cases := []struct {
		data      string
		raw, form int
	}{
		{"雪 🌲", 3, 3}, {"雪+🌲", 2, 3}, {"雪%20🌲", 2, 3},
		{"%E9%9B%AA+%F0%9F%8C%B2", 0, 3}, {"\xe9%9B\xaa🌲", -1, 6},
		{"雪%2B🌲", 2, 2}, {"雪%zz", 2, -1}, {"雪%FF", 2, -1}, {"雪%", 2, -1},
		{"雨", -1, -1}, {"\xe9\x9b", -1, -1}, {"雪🌲", 6, 6}, {"Q T", 3, 3},
		{strings.Repeat("a", 188) + "🌲", 8, 8},
		{strings.Repeat("a", 189) + "🌲", -1, -1},
		{strings.Repeat("%61", 188) + "%F0%9F%8C%B2", -1, 8},
		{strings.Repeat("%61", 189) + "%F0%9F%8C%B2", -1, -1},
		{"%E9%9B", 0, -1}, {"x", 0, 0}, {"Q", 2, 2},
	}
	var retained RegionFacts
	for _, decode := range []bool{false, true} {
		n := 0
		inputs := make([][]byte, len(cases))
		if err = r.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: decode, MaxDecodeBytes: 576}, RegionLimits{}, func(o RegionOutput) {
			i := o.Index()
			n++
			for j := range inputs[i] {
				inputs[i][j] = 0
			}
			f := o.Facts()
			retained = f
			for _, q := range []struct {
				view *PercentPlan
				want int
			}{{nil, cases[i].raw}, {form, cases[i].form}} {
				mask, ok := m.Read(f, q.view)
				if ok != (q.want >= 0) || ok && int(mask) != q.want {
					t.Fatalf("case %d decoder %t derived %t got %d ready %t want %d", i, decode, q.view != nil, mask, ok, q.want)
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		for i, c := range cases {
			inputs[i] = []byte(c.data)
			if _, err = r.Push(i, inputs[i]); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = r.Finish(); err != nil || n != len(cases) {
			t.Fatal(n, err)
		}
		if _, ok := m.Read(retained, nil); ok {
			t.Fatal("retained field")
		}
	}
}
