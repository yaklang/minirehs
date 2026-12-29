package ragel

import (
	"strings"
	"testing"
)

// Reuse both the delivery and lane, including for equal-width fields.
func bindViewTracks(d *regionDelivery, sc *Scratch, raw, decoded string) RegionOutput {
	d.clearActive()
	d.activeData, d.activeLane = []byte(raw), sc
	sc.normBuf = []byte(decoded)
	sc.Stats = StreamStats{
		BytesTotal: len(raw), RawByteMask: BuildByteSetMask(raw),
		HasDecoded: decoded != "", NormLen: len(decoded), NormByteMask: BuildByteSetMask(decoded),
	}
	return RegionOutput{delivery: d, lane: sc, width: len(raw)}
}

func TestReferenceViewMemoScope(t *testing.T) {
	ref := testReferences(t)
	wire, err := CompileWireFormatPlan(WireFormatSpec{Reference: ref})
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "/blue"}})
	if err != nil {
		t.Fatal(err)
	}
	d, sc := new(regionDelivery), new(Scratch)
	raw, decoded := "//a.example:80/blue", "//b.example:80/gold"
	o := bindViewTracks(d, sc, raw, decoded)
	opts := ReferenceViewOptions{PathPrefixMask: prefix}
	v := ViewSpec{Kind: ViewRaw}
	if _, ok := o.RescanViews().EvalWireFormat(TrackRaw, wire, true); !ok || d.references[0].plan != ref || d.references[0].complete {
		t.Fatal("expected only the grammar result after wire evaluation")
	}
	first, ok := o.RescanViews().EvalReferenceView(v, ref, opts)
	if !ok || first.PathPrefixHits[0] != 1 || first.Facts != ref.Read([]byte(raw)) {
		t.Fatal("incomplete raw projection")
	}
	if _, ok := o.RescanViews().EvalReferenceView(ViewSpec{Kind: ViewRaw, MaxBytes: len(raw) - 1}, ref, opts); ok {
		t.Fatal("cached projection bypassed the size limit")
	}
	if got, ok := o.RescanViews().EvalReferenceView(v, ref, ReferenceViewOptions{}); !ok || got.PathPrefixHits[0] != 0 {
		t.Fatal("cached projection leaked between options")
	}
	norm, ok := o.RescanViews().EvalReferenceView(ViewSpec{Kind: ViewDecoded}, ref, opts)
	if !ok || norm.PathPrefixHits[0] != 0 || norm.HostHash == first.HostHash {
		t.Fatal("decoded and raw tracks shared a projection")
	}
	if _, ok := o.RescanViews().EvalAuthorityDiff(TrackDecoded, wire); !ok || !d.references[1].complete {
		t.Fatal("authority evaluation discarded the complete projection")
	}
	if got := testing.AllocsPerRun(100, func() {
		if f, ok := o.RescanViews().EvalReferenceView(v, ref, opts); !ok || f != first {
			t.Fatal("inconsistent repeated projection")
		}
	}); got != 0 {
		t.Fatalf("allocations per cached projection = %g", got)
	}
	o = bindViewTracks(d, sc, decoded, raw)
	if f, ok := o.RescanViews().EvalReferenceView(v, ref, opts); !ok || f != norm {
		t.Fatal("projection survived delivery reset")
	}
	other := testReferences(t)
	if _, ok := o.RescanViews().EvalReferenceView(v, other, opts); !ok || d.references[0].plan != other {
		t.Fatal("plan identity was ignored")
	}
	o = bindViewTracks(d, sc, " "+raw, "")
	if _, ok := o.RescanViews().EvalAuthorityDiff(TrackRaw, wire); !ok || d.references[0].plan != nil {
		t.Fatal("trimmed reference populated the whole-track memo")
	}
}

func TestResolveJSONViewIdentity(t *testing.T) {
	d, sc := new(regionDelivery), new(Scratch)
	for _, raw := range []string{"AaZ 1", "AéZ", "A\xff", "A\\nZ", "\\u0041", "\\uD800"} {
		o := bindViewTracks(d, sc, raw, "")
		for _, strict := range []bool{true, false} {
			data, mask, tags, changed, ok := o.resolveView(ViewSpec{Kind: ViewJSON, JSONStrict: strict})
			want, wantTags, wantOK := decodeJSONStringBody([]byte(raw), make([]byte, 0, 64), strict)
			if ok != wantOK || tags != wantTags || string(data) != string(want) ||
				changed != (wantOK && string(want) != raw) || ok && mask != computeFoldedViewMask(want) {
				t.Fatalf("JSON view mismatch for %q, strict=%v", raw, strict)
			}
		}
	}
}

func TestRegionViewsTextProjection(t *testing.T) {
	words := []Word{
		{ID: 1, Text: "Ab", Match: WordPrefix, Class: 1},
		{ID: 2, Text: "ab", Match: WordContains, FoldASCII: true, Class: 2},
		{ID: 3, Text: "ABC", Match: WordPrefix, FoldASCII: true, Class: 4},
		{ID: 4, Text: "bc", Match: WordContains, Class: 8},
		{ID: 63, Text: strings.Repeat("z", 64), Match: WordPrefix, Class: 16},
		{ID: 64, Text: strings.Repeat("q", 64), Match: WordContains, FoldASCII: true, Class: 32},
	}
	compile := func(w []Word) *TextPlan {
		p, err := CompileTextPlan(TextSpec{Words: w, Brackets: "()"})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p, other := compile(words), compile(words[1:])
	d, sc := &regionDelivery{views: new(regionViewCache)}, new(Scratch)
	check := func(o RegionOutput, kind ViewKind, text string, plan *TextPlan) {
		t.Helper()
		r := plan.Start(nil)
		status := r.Feed([]byte(text), true, nil)
		want := TextViewFacts{Bytes: r.Bytes, Words: r.Words, Forms: r.Forms, Classes: r.Classes, Mask: r.Mask, Status: status}
		if got, ok := plan.EvalOn(o, ViewSpec{Kind: kind}, nil, nil, nil); !ok || got != want {
			t.Fatalf("view %d %q got %+v, want %+v", kind, text, got, want)
		}
	}
	for _, text := range []string{"Abc", "xAb", "aBC", "Abc()Ab\xff", strings.Repeat("z", 64) + strings.Repeat("Q", 65)} {
		o := bindViewTracks(d, sc, text, "ABC")
		check(o, ViewRaw, text, p)
		check(o, ViewDecoded, "ABC", p)
		check(o, ViewRaw, text, p)
		if d.views.text[ViewRaw].plan != p || d.views.text[ViewDecoded].plan != p {
			t.Fatal("missing per-track memo")
		}
		if _, ok := p.EvalOn(o, ViewSpec{Kind: ViewRaw, MaxBytes: len(text) - 1}, nil, nil, nil); ok {
			t.Fatal("cached view exceeded limit")
		}
		check(o, ViewRaw, text, other)
		check(o, ViewRaw, text, p)
	}
	o := bindViewTracks(d, sc, `\u0041bc`, "")
	check(o, ViewRaw, `\u0041bc`, p)
	check(o, ViewJSON, "Abc", p)
	check(o, ViewRaw, `\u0041bc`, p)
	if n := testing.AllocsPerRun(100, func() {
		if _, ok := p.EvalOn(o, ViewSpec{Kind: ViewRaw}, nil, nil, nil); !ok {
			t.Fatal("unavailable text view")
		}
	}); n != 0 {
		t.Fatalf("cached view allocated %g", n)
	}
}

func TestWireFormatEmbeddedRecordAndDualPrefixDecode(t *testing.T) {
	m0, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "alpha"}})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := CompileWireFormatPlan(WireFormatSpec{
		Masks:          [WireFormatMaxMasks]*LiteralMask{0: m0},
		MaskFormatGate: [WireFormatMaxMasks]WireFormatBits{0: WireFmtSlot1},
		Containers: WireContainerSpec{
			BinaryRules: []WireBinaryRule{
				{Format: WireFmtSlot1, MinLen: 8, Prefix: []byte{0xff, 0x01}},
			},
			TextRules: []WireTextRule{
				{
					Kind:           WireTextEmbeddedColonLenQuoted,
					Format:         WireFmtSlot2,
					AllowPlus:      true,
					NeedByte:       '{',
					LeadSet:        BuildByteSetMask("OoCc"),
					PreBoundarySet: BuildByteSetMask(`{;"' =`),
				},
			},
			EncodedPrefixes: []string{"/wEP", "/wEY"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	d, sc := new(regionDelivery), new(Scratch)
	o := bindViewTracks(d, sc, `{O:1:"a":`, "")
	wf, ok := o.RescanViews().EvalWireFormat(TrackRaw, wire, false)
	if !ok || wf.Formats&WireFmtSlot2 == 0 {
		t.Fatalf("expected embedded length-prefixed record without closing brace, got ok=%v formats=%#x", ok, wf.Formats)
	}
	// First token decodes cleanly without matching m0; second token decodes to "alpha".
	o = bindViewTracks(d, sc, "/wEPAAAAAAAA /wEYYWxwaGE=", "")
	wf, ok = o.RescanViews().EvalWireFormat(TrackRaw, wire, false)
	if !ok || wf.Formats&WireFmtSlot1 == 0 || wf.MaskHits[0][0]&1 == 0 {
		t.Fatalf("expected dual prefix-decoded binary hits, got ok=%v formats=%#x hits=%#x", ok, wf.Formats, wf.MaskHits[0])
	}
}
