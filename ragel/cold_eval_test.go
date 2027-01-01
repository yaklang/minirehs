package ragel

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"testing"
)

func testByteMask(b []byte) (m [4]uint64) {
	for _, c := range b {
		m[c>>6] |= 1 << (c & 63)
	}
	return m
}

func TestColdEvalDeclarationParityAndZeroAlloc(t *testing.T) {
	words := func(expr ...string) *ASCIIClassifier {
		v, err := CompileASCIIClassifier(expr, 256)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	keys := words("(?i:card)", "(?i:title)", "(?i:k-[a-z0-9-]{1,20})")
	mask, err := CompileLiteralMask([]LiteralBit{{Text: "lake"}, {Text: "snowflake"}})
	if err != nil {
		t.Fatal(err)
	}
	planLine, err := CompileDeclarations(DeclarationSpec{
		FirstLine: true, StrongKeys: 4, ConflictKeys: 1,
		Block: DeclBlockSpec{
			KeyClassifier: keys, LinePrefixClass: words("(?i:note)"), MaxBytes: 512,
			ValMasks:  [4]*LiteralMask{mask},
			PairRules: []DeclPairRule{{KeyBits: 2, ValMaskIdx: 0, RequireStrongSep: true, OutBit: 1}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	planSemi, err := CompileDeclarations(DeclarationSpec{
		Block: DeclBlockSpec{
			KeyClassifier: keys, MaxBytes: 384, Delim: ':', SplitSemicolon: true,
			ValMasks:  [4]*LiteralMask{mask, mask},
			PairRules: []DeclPairRule{{KeyBits: 1, ValMaskIdx: 1, OutBit: 3}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	if err := b.ObserveDeclarations(planLine); err != nil {
		t.Fatal(err)
	}
	if err := b.ObserveDeclarations(planSemi); err != nil {
		t.Fatal(err)
	}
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

	inputs := []string{
		"note\r\ncard: alpha\r\ncard: beta\r\ntitle: snowflake\r\nk-1: v",
		"card: alpha\ncard: alpha\ntitle: lake",
		"card: lake; title: plain",
		"x: 1",
		"ab",
	}
	var reader DeclarationReader
	for _, s := range inputs {
		raw := []byte(s)
		var wantLine, wantSemi DeclarationFacts
		var okLine, okSemi bool
		if err := rs.BeginOptionsOutputs(0, StreamOptions{}, RegionLimits{}, func(o RegionOutput) {
			f := o.Facts()
			wantLine, okLine = planLine.Capture(f, ViewSpec{})
			wantSemi, okSemi = planSemi.Capture(f, ViewSpec{})
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Push(0, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Finish(); err != nil {
			t.Fatal(err)
		}
		gotLine, gokLine := reader.Eval(planLine, raw)
		if gokLine != okLine || gotLine != wantLine {
			t.Fatalf("planLine mismatch on %q: got (%+v, %v), want (%+v, %v)", s, gotLine, gokLine, wantLine, okLine)
		}
		gotSemi, gokSemi := reader.Eval(planSemi, raw)
		if gokSemi != okSemi || gotSemi != wantSemi {
			t.Fatalf("planSemi mismatch on %q: got (%+v, %v), want (%+v, %v)", s, gotSemi, gokSemi, wantSemi, okSemi)
		}
	}
	sample := []byte(inputs[0])
	sampleSemi := []byte(inputs[2])
	reader.Eval(planLine, sample)
	reader.Eval(planSemi, sampleSemi)
	if allocs := testing.AllocsPerRun(50, func() {
		_, _ = reader.Eval(planLine, sample)
		_, _ = reader.Eval(planSemi, sampleSemi)
	}); allocs != 0 {
		t.Fatalf("DeclarationReader.Eval steady-state alternating allocs = %.1f, want 0", allocs)
	}
}

func TestColdEvalElementParityAndZeroAlloc(t *testing.T) {
	mask, err := CompileLiteralMask([]LiteralBit{{Text: "green"}, {Text: "evergreen"}})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := CompileASCIIClassifier([]string{"(?i:mode)", "(?i:level)"}, 128)
	if err != nil {
		t.Fatal(err)
	}
	vals, err := CompileASCIIClassifier([]string{"(?i:fixed)", "(?i:zero)"}, 128)
	if err != nil {
		t.Fatal(err)
	}
	attrs, err := CompileASCIIClassifier([]string{"(?i:opts)"}, 128)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := CompileElements(ElementSpec{
		Limit: 512, MaxDepth: 4, Instruction: "dialect",
		Attributes:   attrs,
		InAttributes: mask, Markers: []string{"<Box", "</Box>", "<node"},
		AttributePairs: &DeclBlockSpec{
			KeyClassifier: keys, ValClassifier: vals, Delim: ':', SplitSemicolon: true, MaxBytes: 256,
			PairRules: []DeclPairRule{
				{KeyBits: 1, ValBits: 1, OutBit: 0},
				{KeyBits: 2, ValBits: 2, OutBit: 1},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	if err := b.ObserveElements(plan); err != nil {
		t.Fatal(err)
	}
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

	inputs := []string{
		" \t<Box name='evergreen' opts='mode:fixed;level:zero'><node n='1>0'/>word</Box> ",
		"<Box opts='mode:fixed'>plain</Box>",
		"plain text without elements",
	}
	var reader ElementReader
	for _, s := range inputs {
		raw := []byte(s)
		var want ElementFacts
		var wantOK bool
		if err := rs.BeginOptionsOutputs(0, StreamOptions{}, RegionLimits{}, func(o RegionOutput) {
			want, wantOK = plan.Capture(o.Facts(), ViewSpec{})
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Push(0, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Finish(); err != nil {
			t.Fatal(err)
		}
		got, gotOK := reader.Eval(plan, raw)
		if gotOK != wantOK || got != want {
			t.Fatalf("ElementReader mismatch on %q: got (%+v, %v), want (%+v, %v)", s, got, gotOK, want, wantOK)
		}
	}
	sample := []byte(inputs[0])
	reader.Eval(plan, sample)
	if allocs := testing.AllocsPerRun(50, func() {
		_, _ = reader.Eval(plan, sample)
	}); allocs != 0 {
		t.Fatalf("ElementReader.Eval steady-state allocs = %.1f, want 0", allocs)
	}
}

func TestColdEvalBinaryLayoutParityAndZeroAlloc(t *testing.T) {
	terms, err := CompileLiteralMask([]LiteralBit{{Text: "xyz"}, {Text: "abc"}})
	if err != nil {
		t.Fatal(err)
	}
	spec := BinaryLayoutSpec{
		Limit: 4096, Minimum: 1, Samples: [2]BinaryProbe{{At: 1, Bytes: "!"}, {At: 3, Bytes: "?", Invert: true}},
		At: 55, Exact: "Box",
		Rows: [3]BinaryRecord{
			{Tag: [4]byte{'T', 'T', 'T', 'T'}, Width: 9, Span: 4, Padding: 6},
			{Tag: [4]byte{'T', '2', '3', '5'}, Width: 16, Count: 10, Offset: 12},
		},
		RangeMarker: terms, Labels: [3]*LiteralMask{terms},
	}
	plan, err := CompileBinaryLayout(spec)
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	if err := b.ObserveBinaryLayout(plan); err != nil {
		t.Fatal(err)
	}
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

	raw := bytes.Repeat([]byte("_"), 128)
	raw[1], raw[3] = '!', 'x'
	copy(raw[55:], "Box")
	copy(raw[10:], "TTTT")
	binary.LittleEndian.PutUint16(raw[14:], 8)
	copy(raw[19:], "xyZ")
	copy(raw[70:], "T235")
	binary.LittleEndian.PutUint16(raw[80:], 3)
	binary.LittleEndian.PutUint32(raw[82:], 10)
	copy(raw[100:], "abc")

	var want BinaryLayoutFacts
	var wantOK bool
	if err := rs.BeginOptionsOutputs(0, StreamOptions{}, RegionLimits{}, func(o RegionOutput) {
		want, wantOK = plan.Capture(o.Facts(), ViewSpec{})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Push(0, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Finish(); err != nil {
		t.Fatal(err)
	}
	var reader BinaryLayoutReader
	got, gotOK := reader.Eval(plan, raw)
	if gotOK != wantOK || got != want {
		t.Fatalf("BinaryLayoutReader mismatch: got (%+v, %v), want (%+v, %v)", got, gotOK, want, wantOK)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		_, _ = reader.Eval(plan, raw)
	}); allocs != 0 {
		t.Fatalf("BinaryLayoutReader.Eval steady-state allocs = %.1f, want 0", allocs)
	}
}

func TestColdEvalWireFormatParityAndZeroAlloc(t *testing.T) {
	m0, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "marker-payload"}})
	if err != nil {
		t.Fatal(err)
	}
	jwsKid, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "k1"}})
	if err != nil {
		t.Fatal(err)
	}
	base, err := CompileWireFormatPlan(WireFormatSpec{
		Masks:          [WireFormatMaxMasks]*LiteralMask{0: m0},
		MaskFormatGate: [WireFormatMaxMasks]WireFormatBits{0: WireFmtSlot0 | WireFmtSlot1 | WireFmtSlot2 | WireFmtSlot6},
		JWSKeyIDMask:   jwsKid,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawBin := []byte{0xca, 0xfe, 0x00, 0x01, 'm', 'a', 'r', 'k', 'e', 'r', '-', 'p', 'a', 'y', 'l', 'o', 'a', 'd'}
	plan := base.WithContainers(WireContainerSpec{
		BinaryRules: []WireBinaryRule{
			{Format: WireFmtSlot0, MinLen: 4, Prefix: []byte{0xca, 0xfe, 0x00, 0x01}},
		},
		HexRules: []WireHexRule{
			{Format: WireFmtSlot0, MinLen: 8, LeadSet: BuildByteSetMask(`cC\`), DecodedPrefix: []byte{0xca, 0xfe, 0x00, 0x01}},
		},
		TextRules: []WireTextRule{
			{Kind: WireTextColonLenQuoted, Format: WireFmtSlot2, CheckUnpacked: true, AllowPlus: true, LeadSet: BuildByteSetMask("Tt")},
			{Kind: WireTextMarkerSet, Format: WireFmtSlot6, NeedByte: '!', Markers: []string{"!!tag"}},
		},
		EncodedPrefixes:       []string{base64.StdEncoding.EncodeToString(rawBin[:4])[:4], "H4sI"},
		SkipPureBase64Formats: WireFmtSlot6 | WireFmtCompactJWS,
		EnableCompactJWS:      true,
	})

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(rawBin)
	_ = gw.Close()
	b64Gz := []byte(base64.StdEncoding.EncodeToString(gzBuf.Bytes()))
	jwsHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`))
	jwsBody := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u1"}`))
	jws := []byte(jwsHdr + "." + jwsBody + ".")

	cases := [][]byte{
		rawBin,
		[]byte("ca fe 00 01 6d 61 72 6b 65 72 2d 70 61 79 6c 6f 61 64"),
		[]byte(`T:14:"marker-payload":0:{}`),
		[]byte("!!tag marker-payload"),
		[]byte(base64.StdEncoding.EncodeToString(rawBin)),
		b64Gz,
		jws,
		[]byte("plain harmless text"),
	}
	ref := newContainerReader(t, plan)
	var reader WireFormatReader
	for i, tc := range cases {
		want, wantOK := ref.read(tc)
		got, gotOK := reader.Eval(plan, tc)
		if gotOK != wantOK || got != want {
			t.Fatalf("case %d WireFormatReader mismatch: got (%+v, %v), want (%+v, %v)", i, got, gotOK, want, wantOK)
		}
	}
	reader.Eval(plan, rawBin)
	if allocs := testing.AllocsPerRun(50, func() {
		_, _ = reader.Eval(plan, rawBin)
	}); allocs != 0 {
		t.Fatalf("WireFormatReader.Eval steady-state allocs = %.1f, want 0", allocs)
	}
}

func TestColdEvalSliceHelpersParityAndZeroAlloc(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("f"), b.Lit("zzz"))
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

	words, err := CompileASCIIClassifier([]string{"(?i:alpha|beta)"}, 128)
	if err != nil {
		t.Fatal(err)
	}
	boolWords, err := CompileASCIIClassifier([]string{"(?i:or|and)"}, 128)
	if err != nil {
		t.Fatal(err)
	}
	outerMask, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "bridge("}})
	if err != nil {
		t.Fatal(err)
	}
	safeOps, err := CompileASCIIClassifier([]string{`(?i:\$gt)`}, 128)
	if err != nil {
		t.Fatal(err)
	}
	flagOps, err := CompileASCIIClassifier([]string{`(?i:\$eval)`}, 128)
	if err != nil {
		t.Fatal(err)
	}
	filterSpec := &FilterExprSpec{SafeOpWords: safeOps, FlaggedOpWords: flagOps}
	tailMask, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "{{"}})
	if err != nil {
		t.Fatal(err)
	}
	splitSpec := &SplitTailSpec{
		MaxBytes: 2048, MinPrefixLen: 16, WordClassifier: words, TailMask: tailMask,
	}
	jsonSpec := &JSONStructureSpec{MaxBytes: 2048}
	pathSpec := &PathNameSpec{ExtClassifier: words, MaxBytes: 512}

	run := func(raw []byte, fn func(o RegionOutput)) {
		if err := rs.BeginOptionsOutputs(0, StreamOptions{CollectMorphology: true}, RegionLimits{}, fn); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Push(0, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Finish(); err != nil {
			t.Fatal(err)
		}
	}

	// BracketExpr
	brRaw := []byte(`obj["al"/*x*/+"pha"](1)`)
	run(brRaw, func(o RegionOutput) {
		w, wok := EvalBracketExprOn(o, ViewSpec{}, words)
		g, gok := EvalBracketExprBytes(brRaw, words)
		if gok != wok || g != w {
			t.Fatalf("BracketExpr mismatch: got (%+v,%v) want (%+v,%v)", g, gok, w, wok)
		}
	})
	if allocs := testing.AllocsPerRun(50, func() { _, _ = EvalBracketExprBytes(brRaw, words) }); allocs != 0 {
		t.Fatalf("EvalBracketExprBytes allocs = %.1f", allocs)
	}

	// NumericRelation
	numRaw := []byte("1/*c*/or/*c*/1=1")
	run(numRaw, func(o RegionOutput) {
		w, wok := EvalNumericRelationOn(o, ViewSpec{}, boolWords, nil)
		g, gok := EvalNumericRelationBytes(numRaw, boolWords, nil)
		if gok != wok || g != w {
			t.Fatalf("NumericRelation mismatch: got (%+v,%v) want (%+v,%v)", g, gok, w, wok)
		}
	})
	if allocs := testing.AllocsPerRun(50, func() { _, _ = EvalNumericRelationBytes(numRaw, boolWords, nil) }); allocs != 0 {
		t.Fatalf("EvalNumericRelationBytes allocs = %.1f", allocs)
	}

	// ArrowBinding
	arrRaw := []byte("bridge((x) => invoke(x))")
	run(arrRaw, func(o RegionOutput) {
		w, wok := EvalArrowBindingOn(o, ViewSpec{}, outerMask, nil, []byte("invoke("))
		g, gok := EvalArrowBindingBytes(arrRaw, outerMask, nil, []byte("invoke("))
		if gok != wok || g != w {
			t.Fatalf("ArrowBinding mismatch: got (%+v,%v) want (%+v,%v)", g, gok, w, wok)
		}
	})
	if allocs := testing.AllocsPerRun(50, func() { _, _ = EvalArrowBindingBytes(arrRaw, outerMask, nil, []byte("invoke(")) }); allocs != 0 {
		t.Fatalf("EvalArrowBindingBytes allocs = %.1f", allocs)
	}

	// FilterExpr
	fltRaw := []byte(`{"a":{"$eval":"1"}}`)
	fltMask := testByteMask(fltRaw)
	run(fltRaw, func(o RegionOutput) {
		w, wok := filterSpec.EvalOn(o, ViewSpec{}, nil, false)
		g, gok := filterSpec.EvalBytes(fltRaw, fltMask, nil, false)
		if gok != wok || g != w {
			t.Fatalf("FilterExpr mismatch: got (%+v,%v) want (%+v,%v)", g, gok, w, wok)
		}
	})
	if allocs := testing.AllocsPerRun(50, func() { _, _ = filterSpec.EvalBytes(fltRaw, fltMask, nil, false) }); allocs != 0 {
		t.Fatalf("FilterExprSpec.EvalBytes allocs = %.1f", allocs)
	}

	// SplitTail
	stRaw := append(bytes.Repeat([]byte("a"), 32), []byte(";alpha")...)
	run(stRaw, func(o RegionOutput) {
		w, wok := splitSpec.EvalOn(o, ViewSpec{})
		g, gok := splitSpec.EvalBytes(stRaw)
		if gok != wok || g != w {
			t.Fatalf("SplitTail mismatch: got (%+v,%v) want (%+v,%v)", g, gok, w, wok)
		}
	})
	if allocs := testing.AllocsPerRun(50, func() { _, _ = splitSpec.EvalBytes(stRaw) }); allocs != 0 {
		t.Fatalf("SplitTailSpec.EvalBytes allocs = %.1f", allocs)
	}

	// JSONStructure
	jsRaw := []byte(`{"k":1,"k":2}`)
	run(jsRaw, func(o RegionOutput) {
		w, wok := o.EvalJSONStructure(ViewSpec{}, jsonSpec)
		g, gok := EvalJSONStructureBytes(jsRaw, jsonSpec)
		if gok != wok || g != w {
			t.Fatalf("JSONStructure mismatch: got (%+v,%v) want (%+v,%v)", g, gok, w, wok)
		}
	})
	if allocs := testing.AllocsPerRun(50, func() { _, _ = EvalJSONStructureBytes(jsRaw, jsonSpec) }); allocs != 0 {
		t.Fatalf("EvalJSONStructureBytes allocs = %.1f", allocs)
	}

	// PathName
	ptRaw := []byte("sample.alpha.beta")
	ptMask := testByteMask(ptRaw)
	run(ptRaw, func(o RegionOutput) {
		w, wok := pathSpec.EvalOn(o, ViewSpec{})
		g, gok := pathSpec.EvalBytes(ptRaw, ptMask)
		if gok != wok || g != w {
			t.Fatalf("PathName mismatch: got (%+v,%v) want (%+v,%v)", g, gok, w, wok)
		}
	})
	if allocs := testing.AllocsPerRun(50, func() { _, _ = pathSpec.EvalBytes(ptRaw, ptMask) }); allocs != 0 {
		t.Fatalf("PathNameSpec.EvalBytes allocs = %.1f", allocs)
	}
}

func TestColdEvalVariantAndRequestRecordParityAndZeroAlloc(t *testing.T) {
	prog, vplan := variantTestPlan(t)
	defer prog.Close()
	rs, err := prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()

	b64Inner := base64.StdEncoding.EncodeToString([]byte("blue frost"))
	b64Outer := base64.StdEncoding.EncodeToString([]byte(b64Inner))
	inputs := []string{
		"blue+ice",
		"blue%20ice",
		"blue%2520ice",
		"blue%252520ice",
		"a%00B%20blue+ice",
		"\\x62lue\\u0020ice",
		"%20[[42]]",
		b64Inner,
		"/" + b64Inner,
		b64Outer,
		`{"k":"` + b64Inner + `"}`,
		"aaaaabbbb" + "%20frost",
		"red",
	}
	var vr VariantReader
	for _, s := range inputs {
		raw := []byte(s)
		var wantLit, wantForm VariantFacts
		var okLit, okForm bool
		if err := rs.BeginOptionsOutputs(0, StreamOptions{}, RegionLimits{}, func(o RegionOutput) {
			wantLit, okLit = vplan.Projection(o, TrackRaw, false)
			wantForm, okForm = vplan.Projection(o, TrackRaw, true)
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Push(0, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Finish(); err != nil {
			t.Fatal(err)
		}
		gotLit, gokLit := vr.Eval(vplan, raw, false)
		gotForm, gokForm := vr.Eval(vplan, raw, true)
		bothLit, bothForm, gokBoth := vr.EvalBoth(vplan, raw)
		if gokLit != okLit || gotLit != wantLit {
			t.Fatalf("VariantReader.Eval(lit) mismatch on %q:\n got  (%+v,%v)\n want (%+v,%v)", s, gotLit, gokLit, wantLit, okLit)
		}
		if gokForm != okForm || gotForm != wantForm {
			t.Fatalf("VariantReader.Eval(form) mismatch on %q:\n got  (%+v,%v)\n want (%+v,%v)", s, gotForm, gokForm, wantForm, okForm)
		}
		if !gokBoth || bothLit != wantLit || bothForm != wantForm {
			t.Fatalf("VariantReader.EvalBoth mismatch on %q:\n lit  got=%+v want=%+v\n form got=%+v want=%+v", s, bothLit, wantLit, bothForm, wantForm)
		}
	}
	sample := []byte("blue%2520ice+red")
	_, _ = vr.Eval(vplan, sample, false)
	_, _, _ = vr.EvalBoth(vplan, sample)
	if allocs := testing.AllocsPerRun(50, func() {
		_, _ = vr.Eval(vplan, sample, false)
		_, _, _ = vr.EvalBoth(vplan, sample)
	}); allocs != 0 {
		t.Fatalf("VariantReader steady-state allocs = %.1f, want 0", allocs)
	}

	// RequestRecordEvalSpec.EvalBytes parity and 0-alloc check
	reqPlan := testRequestPlan(t)
	methods, err := CompileASCIIClassifier([]string{"GET|POST"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	rrSpec := RequestRecordEvalSpec{
		Plan:        reqPlan,
		MethodWords: methods,
	}
	reqSample := []byte("POST /items HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
	reqMask := testByteMask(reqSample)
	b2 := NewBuilder()
	b2.RuleFlag(b2.Flag("ok"), b2.Lit("post"))
	p2, err := b2.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	rs2, err := p2.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs2.Close()
	var wantRR RequestRecordViewFacts
	var wantRROK bool
	if err := rs2.BeginOptionsOutputs(0, StreamOptions{CollectMorphology: true}, RegionLimits{}, func(o RegionOutput) {
		wantRR, wantRROK = rrSpec.EvalOn(o, ViewSpec{}, RequestLine)
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = rs2.Push(0, reqSample)
	_, _ = rs2.Finish()
	gotRR, gotRROK := rrSpec.EvalBytes(reqSample, reqMask, false, RequestLine)
	if gotRROK != wantRROK || gotRR != wantRR {
		t.Fatalf("RequestRecordEvalSpec.EvalBytes mismatch:\n got  (%+v,%v)\n want (%+v,%v)", gotRR, gotRROK, wantRR, wantRROK)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		_, _ = rrSpec.EvalBytes(reqSample, reqMask, false, RequestLine)
	}); allocs != 0 {
		t.Fatalf("RequestRecordEvalSpec.EvalBytes allocs = %.1f, want 0", allocs)
	}
}
