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
	class, err := CompileASCIIClassifier([]string{"blue"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	fold, err := CompileFoldPlan(FoldSpec{Limit: 128, Symbols: sampleFoldSpec(t).Symbols})
	if err != nil {
		t.Fatal(err)
	}
	escape, err := CompileEscapePlan(EscapeOptions{Hex8: "x", ByteOnly: true, KeepUnknown: true})
	if err != nil {
		t.Fatal(err)
	}
	spec := ReferenceLayoutSpec{
		Reference: ref, Prefix: class, Keys: class, Host: class, Segment: class, Dispatch: class,
		PathPrefix: class, DirectPrefix: class, Terms: prefix, Framing: prefix, ValueTerms: prefix,
		Percent: CompilePercentPlan(PercentOptions{RequireUTF8: true}), Fold: fold, Escape: escape,
		MaxBytes: 6144, MaxNested: 1024, MaxRewrite: 1024, MaxEscape: 128,
	}
	layout, err := CompileReferenceLayout(spec)
	if err != nil {
		t.Fatal(err)
	}
	d, sc := new(regionDelivery), new(Scratch)
	sc.references = new(trackReferences)
	// Commit the two spelling lanes independently. The wire evaluator
	// must not overwrite either lane or synthesize an unsubscribed one.
	bind := func(raw, decoded string) RegionOutput {
		o := bindViewTracks(d, sc, raw, decoded)
		for i, l := range []*referenceLane{&sc.references.raw, &sc.references.decoded} {
			input := raw
			if i == 1 {
				input = decoded
			}
			if l.detail == nil {
				l.detail = &referenceLayoutState{plan: layout}
			}
			l.reset(ref)
			for j := 0; j < len(input); j++ {
				l.push(input[j])
			}
			l.finish()
		}
		return o
	}
	raw, decoded := "//a.example:80/blue", "//b.example:80/gold"
	o := bindViewTracks(d, sc, raw, decoded)
	v := ViewSpec{Kind: ViewRaw}
	if _, ok := wire.Containers(o, v); ok {
		t.Fatal("unsubscribed format plan was synthesized")
	}
	if got, ok := newContainerReader(t, wire).read([]byte(raw)); !ok || got.Authority != (AuthorityDiffFacts{}) {
		t.Fatal("standalone format read did not retain its independent authority result")
	}
	if _, ok := layout.Sections(o, v); ok {
		t.Fatal("unsubscribed observation became available")
	}
	o = bind(raw, decoded)
	first, ok := layout.Sections(o, v)
	if !ok || first.Terms[0] != 1 || first.Facts != ref.Read([]byte(raw)) {
		t.Fatal("incomplete raw projection")
	}
	if _, ok := layout.Sections(o, ViewSpec{Kind: ViewRaw, MaxBytes: len(raw) - 1}); ok {
		t.Fatal("projection bypassed the size limit")
	}
	other := spec
	other.Terms, err = CompileLiteralMask([]LiteralBit{{Text: "/green"}})
	if err != nil {
		t.Fatal(err)
	}
	unbound, err := CompileReferenceLayout(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := unbound.Sections(o, v); ok {
		t.Fatal("projection leaked between options")
	}
	norm, ok := layout.Sections(o, ViewSpec{Kind: ViewDecoded})
	if !ok || norm.Terms[0] != 0 || norm.HostHash == first.HostHash {
		t.Fatal("decoded and raw tracks shared a projection")
	}
	if _, ok := wire.Authority(o, TrackDecoded); !ok {
		t.Fatal("authority unavailable")
	}
	if f, ok := layout.Sections(o, ViewSpec{Kind: ViewDecoded}); !ok || f != norm {
		t.Fatal("authority evaluation discarded the complete projection")
	}
	d.activeData = nil
	sc.normBuf = nil
	if got := testing.AllocsPerRun(100, func() {
		if f, ok := layout.Sections(o, v); !ok || f != first {
			t.Fatal("inconsistent repeated projection")
		}
	}); got != 0 {
		t.Fatalf("allocations per committed projection = %g", got)
	}
	d.clearActive()
	if _, ok := layout.Sections(o, v); ok {
		t.Fatal("expired projection was available")
	}
	o = bind(decoded, raw)
	if f, ok := layout.Sections(o, v); !ok || f != norm {
		t.Fatal("projection survived delivery reset")
	}
	other.Reference = testReferences(t)
	unbound, err = CompileReferenceLayout(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := unbound.Sections(o, v); ok {
		t.Fatal("plan identity was ignored")
	}
	o = bind(" "+raw, "")
	if _, ok := wire.Authority(o, TrackRaw); !ok || sc.references.raw.raw.reader.plan != ref {
		t.Fatal("trimmed reference discarded the whole-track subscription")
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
	// Both dictionaries bind before the first field. Fetching p, other,
	// p again must leave each view independent, even after erasing the
	// backing bytes while the committed facts are still borrowed.
	b := NewBuilder()
	for _, q := range []*TextPlan{p, other, p} {
		if e := b.ObserveTextViews(q); e != nil {
			t.Fatal(e)
		}
	}
	if b.viewTerms.scopes.text.count != 2 {
		t.Fatal("duplicate subscription")
	}
	marker, err := CompileLiteralMask([]LiteralBit{{Text: "Ab"}})
	if err != nil || b.ObserveJSONMasks(512, marker) != nil {
		t.Fatal("JSON subscription")
	}
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	missing := compile(words)
	check := func(f RegionFacts, kind ViewKind, text string, plan *TextPlan) {
		t.Helper()
		r := plan.Start(nil)
		status := r.Feed([]byte(text), true, nil)
		want := TextViewFacts{Bytes: r.Bytes, Words: r.Words, Forms: r.Forms, Classes: r.Classes, Mask: r.Mask, Status: status}
		if got, ok := plan.Capture(f, ViewSpec{Kind: kind}); !ok || got != want {
			t.Fatalf("view %d %q got %+v (%v), want %+v", kind, text, got, ok, want)
		}
	}
	for _, pr := range []*Program{prog, prog.PureGoView()} {
		rs, e := pr.NewRegionScanner()
		if e != nil {
			t.Fatal(e)
		}
		defer rs.Close()
		var text string
		seen := 0
		consume := func(o RegionOutput) {
			seen++
			f := o.Facts()
			raw, dec, esc := o.delivery.activeData, o.lane.normBuf, o.lane.escaped.data
			norm := string(o.lane.NormBytes())
			o.delivery.activeData, o.lane.normBuf, o.lane.escaped.data = nil, nil, nil
			check(f, ViewRaw, text, p)
			if len(norm) > 0 {
				check(f, ViewDecoded, norm, p)
			}
			if text == "\\u0041bc" {
				check(f, ViewJSON, "Abc", p)
			}
			if text == "A\\u0062c" {
				check(f, ViewJSON, "Abc", other)
			}
			if _, ok := p.Capture(f, ViewSpec{Kind: ViewRaw, MaxBytes: len(text) - 1}); ok {
				t.Fatal("view exceeded limit")
			}
			if _, ok := missing.Capture(f, ViewSpec{Kind: ViewRaw}); ok {
				t.Fatal("missing subscription")
			}
			check(f, ViewRaw, text, other)
			check(f, ViewRaw, text, p)
			if n := testing.AllocsPerRun(100, func() {
				if _, ok := p.Capture(f, ViewSpec{Kind: ViewRaw}); !ok {
					t.Fatal("unavailable text view")
				}
			}); n != 0 {
				t.Fatalf("view allocated %g", n)
			}
			o.delivery.activeData, o.lane.normBuf, o.lane.escaped.data = raw, dec, esc
		}
		cases := []string{"Abc", "xAb", "aBC", "Abc()Ab\xff", strings.Repeat("z", 64) + strings.Repeat("Q", 65), "%41BC", "\\u0041bc", "A\\u0062c", "Abc", "ABc", "abc", "abc%61bc"}
		for i, tc := range cases {
			text = tc
			if e := rs.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, RegionLimits{}, consume); e != nil {
				t.Fatal(e)
			}
			if _, e := rs.Push(i, []byte(tc)); e != nil {
				t.Fatal(e)
			}
			if _, e := rs.Finish(); e != nil {
				t.Fatal(e)
			}
		}
		if seen != len(cases) {
			t.Fatal("missing fields")
		}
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
	read := newContainerReader(t, wire).read
	wf, ok := read([]byte(`{O:1:"a":`))
	if !ok || wf.Formats&WireFmtSlot2 == 0 {
		t.Fatalf("expected embedded length-prefixed record without closing brace, got ok=%v formats=%#x", ok, wf.Formats)
	}
	// First token decodes cleanly without matching m0; second token decodes to "alpha".
	wf, ok = read([]byte("/wEPAAAAAAAA /wEYYWxwaGE="))
	if !ok || wf.Formats&WireFmtSlot1 == 0 || wf.MaskHits[0][0]&1 == 0 {
		t.Fatalf("expected dual prefix-decoded binary hits, got ok=%v formats=%#x hits=%#x", ok, wf.Formats, wf.MaskHits[0])
	}
}
