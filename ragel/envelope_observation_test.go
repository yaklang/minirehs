package ragel

import (
	"strings"
	"testing"
)

// Exercise the real program and output boundary, including scanner
// reuse. The sink must work with neither the original nor derived slices.
type containerReader struct {
	health RegionHealth
	s      *RegionScanner
	p      *WireFormatPlan
	sink   func(RegionOutput)
	result ContainerFacts
	ok     bool
	view   ViewSpec
}

func newContainerReader(t *testing.T, p *WireFormatPlan) *containerReader {
	t.Helper()
	b := NewBuilder()
	if err := b.ObserveContainers(p, true); err != nil {
		t.Fatal(err)
	}
	if err := b.ObserveContainers(p, true); err != nil {
		t.Fatal(err)
	}
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { prog.Close() })
	s, err := prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	h := &containerReader{s: s, p: p, view: ViewSpec{Kind: ViewRaw}}
	h.sink = h.consume
	return h
}
func (h *containerReader) consume(o RegionOutput) {
	h.health = o.Meta().Health
	if o.lane == nil || o.delivery == nil {
		return
	}
	raw, norm, esc := o.delivery.activeData, o.lane.normBuf, o.lane.escaped.data
	o.delivery.activeData, o.lane.normBuf, o.lane.escaped.data = nil, nil, nil
	h.result, h.ok = h.p.Containers(o, h.view)
	o.delivery.activeData, o.lane.normBuf, o.lane.escaped.data = raw, norm, esc
}
func (h *containerReader) read(buf []byte) (WireFormatFacts, bool) {
	h.ok = false
	if err := h.s.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 16384}, RegionLimits{}, h.sink); err != nil {
		panic(err)
	}
	if _, err := h.s.Push(0, buf); err != nil {
		panic(err)
	}
	if _, err := h.s.Finish(); err != nil {
		panic(err)
	}
	return h.result.Facts, h.ok
}

func TestEnvelopeCommittedViews(t *testing.T) {
	word, err := CompileLiteralMask([]LiteralBit{{Text: "he", Bit: 65}, {Text: "SHE", Bit: 2}, {Text: "end ", Bit: 3}, {Text: " a", Bit: 4}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileWireFormatPlan(WireFormatSpec{MaxBytes: 128, Masks: [WireFormatMaxMasks]*LiteralMask{word}, MaskFormatGate: [WireFormatMaxMasks]WireFormatBits{WireFmtSlot1},
		Containers: WireContainerSpec{TextRules: []WireTextRule{{Kind: WireTextMarkerSet, Format: WireFmtSlot1, Markers: []string{"!!ok"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	reader := newContainerReader(t, p)
	for k := 0; k < 3; k++ {
		for _, c := range []struct {
			kind  ViewKind
			in    string
			bits  [2]uint64
			avail bool
		}{
			{ViewRaw, "  a She!!ok end  ", [2]uint64{4, 2}, true},
			{ViewRaw, "  a She!!OK end  ", [2]uint64{}, true},
			{ViewRaw, "  a She!!ok end . ", [2]uint64{12, 2}, true},
			{ViewRaw, "!!ok a She", [2]uint64{20, 2}, true},
			{ViewRaw, "  !!ok end  ", [2]uint64{}, true},
			{ViewJSON, "!!ok s\\u0068E", [2]uint64{4, 2}, true},
			{ViewRaw, "!!ok s\\u0068E", [2]uint64{}, true},
			{ViewJSON, "!!o\\u006b SHe", [2]uint64{4, 2}, true},
			{ViewJSON, "!!o\\u0", [2]uint64{}, false},
			{ViewRaw, "!!ok" + strings.Repeat("a", 125), [2]uint64{}, false},
			{ViewRaw, "!!ok" + strings.Repeat("a", 124), [2]uint64{}, true},
			{ViewRaw, "!!!", [2]uint64{}, false},
		} {
			reader.view.Kind = c.kind
			f, ok := reader.read([]byte(c.in))
			if ok != c.avail || ok && f.MaskHits[0] != c.bits {
				t.Fatalf("iteration %d, kind %d, input %q: %v, bits %v", k, c.kind, c.in, ok, f.MaskHits[0])
			}
		}
	}
}

func TestEnvelopeTransferBudgets(t *testing.T) {
	p, err := CompileWireFormatPlan(WireFormatSpec{Containers: WireContainerSpec{EncodedPrefixes: []string{"YWJj"}}})
	if err != nil {
		t.Fatal(err)
	}
	h := newContainerReader(t, p)
	for _, n := range []int{maxEmbeddedResults - 1, maxEmbeddedResults, maxEmbeddedResults + 1, 1} {
		data := []byte(strings.Repeat("YWJjMTIzNDU2;", n))
		_, ok := h.read(data)
		if !ok || (h.result.Status&Overflow != 0) != (n > maxEmbeddedResults) || h.result.Status != h.health.ContainerStatus {
			t.Fatalf("count=%d ok=%t status=%d health=%d", n, ok, h.result.Status, h.health.ContainerStatus)
		}
	}
}
func TestEnvelopeLengthRequiresCommittedTail(t *testing.T) {
	p, err := CompileWireFormatPlan(WireFormatSpec{Containers: WireContainerSpec{
		TextRules: []WireTextRule{
			{Kind: WireTextColonLenQuoted, Format: WireFmtSlot0, LeadSet: BuildByteSetMask("T"), CheckUnpacked: true},
			{Kind: WireTextEmbeddedColonLenQuoted, Format: WireFmtSlot1, LeadSet: BuildByteSetMask("Y"), PreBoundarySet: BuildByteSetMask(";")},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	h := newContainerReader(t, p)
	for _, c := range []struct {
		in   string
		want WireFormatBits
	}{
		{"T:1:\"z  ", 0}, {"T:1:\"z\"    ", 0}, {"T:1:\"z\".    ", WireFmtSlot0}, {";Y:1:\"z  ", 0}, {";Y:1:\"z\".   ", WireFmtSlot1},
	} {
		f, ok := h.read([]byte(c.in))
		if !ok || f.Formats != c.want {
			t.Errorf("input=%q ok=%t formats=%x", c.in, ok, f.Formats)
		}
	}
}
