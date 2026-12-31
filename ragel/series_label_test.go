package ragel

import (
	"hash/fnv"
	"strings"
	"testing"
)

type seriesLabelSink struct {
	facts SeriesFacts
	label SeriesLabel
	count int
}

func (t *seriesLabelSink) CommitField(o FlowOutput) {
	t.label = o.Label()
	o.CopySeries(&t.facts)
	t.count++
}

func TestSeriesLabelAndTermDelivery(t *testing.T) {
	literals, err := CompileLiteralMask([]LiteralBit{{1, "aB"}, {2, "abc"}, {122, "bc"}, {62, "hello"}})
	if err != nil {
		t.Fatal(err)
	}
	sr, err := CompileSeries(SeriesRule{ID: 1, Kind: SeriesTerms, Terms: literals, Label: CompileSeriesLabel("K:", true, true)})
	if err != nil {
		t.Fatal(err)
	}
	src := FlowSource{Kind: 1, Plan: MustCompileMachine(MachineSpec{Start: "v", States: States{"v": {Otherwise("", Take(1)), AtEnd(Emit(1))}}}), Bindings: []FlowPort{{Role: 1, Part: 1, Series: sr}}}
	p, err := CompileFlow(FlowSchema{Bindings: []FlowBinding{{Part: 1, Role: 1}}, Sources: []FlowSource{src}})
	if err != nil {
		t.Fatal(err)
	}
	var c FlowCursor
	for _, v := range []struct {
		raw   string
		terms [2]uint64
	}{
		{"AbcDEFG-HéLLO", [2]uint64{6, 1 << 58}},
		{"HELLOABc", [2]uint64{1<<62 | 6, 1 << 58}},
		{strings.Repeat("A", 64), [2]uint64{}},
		{strings.Repeat("A", 65), [2]uint64{}},
		{"\xffxy\xe2\x82", [2]uint64{}},
		{"x\xe2ΩßHÄü日本", [2]uint64{}},
		{"z", [2]uint64{}},
	} {
		text := strings.ToLower(v.raw)
		h := fnv.New64a()
		h.Write([]byte("K:" + text))
		for cut := 0; cut <= len(v.raw); cut++ {
			var out seriesLabelSink
			if err = c.Reset(p, 1, 10, &out); err != nil {
				t.Fatal(err)
			}
			data := []byte(v.raw)
			if _, err = c.Feed(data[:cut], false); err != nil {
				t.Fatal(err)
			}
			clear(data[:cut])
			if _, err = c.Feed(data[cut:], true); err != nil {
				t.Fatal(err)
			}
			a := out.label
			if out.count != 1 || !a.Present || a.Hash != h.Sum64() || a.Shown != (len(text) <= 64) || a.Shown && string(a.Display[:a.Size]) != text || !a.Shown && a.Size != 0 || out.facts.Terms != v.terms || out.facts.Width != len(data) {
				t.Fatalf("width %d cut %d label %v size %d marks %x", len(data), cut, a.Shown, a.Size, out.facts.Terms)
			}
		}
	}
}
