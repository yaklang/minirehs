package ragel

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func buildWaveA3ByteMask(b []byte) [4]uint64 {
	var m [4]uint64
	for _, c := range b {
		m[c>>6] |= uint64(1) << (c & 63)
	}
	return m
}

// linearEvalSubClauses is an independent reference evaluator matching the
// exhaustive clause semantics of filterGuardedSubs.
func linearEvalSubClauses(
	clauses []compiledSubEOFClause,
	bm [4]uint64,
	buf []byte,
	trackLen int,
	trackKind TrackKind,
	firstNonWS int32,
	firstByte byte,
	lastByte byte,
) bool {
	trackBit := uint8(1) << uint(trackKind)
	tl := int32(trackLen)
	hasBuf := len(buf) == trackLen
	for ci := range clauses {
		cl := &clauses[ci]
		if cl.tracks != 0 && cl.tracks&trackBit == 0 {
			continue
		}
		if cl.allowAllWS {
			if firstNonWS < 0 {
				return true
			}
			continue
		}
		if (cl.minLen != 0 && tl < cl.minLen) || (cl.maxLen != 0 && tl > cl.maxLen) {
			continue
		}
		if (bm[0]&cl.reqAll[0]) != cl.reqAll[0] || (bm[1]&cl.reqAll[1]) != cl.reqAll[1] {
			continue
		}
		if cl.reqNoLeadWS && firstNonWS != 0 {
			continue
		}
		if cl.reqLeadWS && firstNonWS == 0 {
			continue
		}
		if cl.hasFirst {
			if firstNonWS < 0 || (cl.firstMask[firstByte>>6]&(uint64(1)<<(firstByte&63))) == 0 {
				continue
			}
		}
		if cl.hasLast {
			if firstNonWS < 0 || lastByte >= 128 || (cl.lastMask[lastByte>>6]&(uint64(1)<<(lastByte&63))) == 0 {
				continue
			}
		}
		ok := true
		for k := uint8(0); k < cl.numReqAny; k++ {
			rm := &cl.reqAny[k]
			if ((bm[0] & rm[0]) | (bm[1] & rm[1]) | (bm[2] & rm[2]) | (bm[3] & rm[3])) == 0 {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if cl.numPos > 0 {
			if firstNonWS < 0 {
				continue
			}
			if hasBuf {
				for pi := uint8(0); pi < cl.numPos; pi++ {
					idx := firstNonWS + int32(cl.posOff[pi])
					if idx >= tl || buf[idx] != cl.posByte[pi] {
						ok = false
						break
					}
				}
				if !ok {
					continue
				}
			}
		}
		return true
	}
	return false
}

type waveA3EOFSub struct {
	flag FlagID
	hits int
}

func (s *waveA3EOFSub) EOFOnly() bool              { return true }
func (s *waveA3EOFSub) Reset()                     { s.hits = 0 }
func (s *waveA3EOFSub) Step(*ActionCtx, byte) bool { return false }
func (s *waveA3EOFSub) OnEOF(ctx *ActionCtx) {
	s.hits++
	if s.flag != 0 {
		ctx.SetFlag(s.flag)
	}
}

func TestWaveA3BitParallelGuardedSubsParity(t *testing.T) {
	b := NewBuilder()
	fTrig := b.Flag("trigger_flag")
	b.RuleFlag(fTrig, b.Lit("trigger_flag"))

	rng := rand.New(rand.NewSource(3003))
	clauseCounts := []int{2, 5, 17, 31, 64}
	subIDs := make([]SubMachineID, len(clauseCounts))

	for gi, cc := range clauseCounts {
		sid := b.RegisterTrackState("bp_sub_"+fmt.Sprint(gi), true, func() TrackState { return &waveA3EOFSub{} })
		subIDs[gi] = sid
		var g SubEOFGuard
		for ci := 0; ci < cc; ci++ {
			var cl SubEOFClause
			switch ci % 8 {
			case 0:
				c0 := byte('!' + (ci % 15))
				c1 := byte('a' + (ci % 26))
				cl.ReqAllASCII[c0>>6] |= uint64(1) << (c0 & 63)
				cl.ReqAllASCII[c1>>6] |= uint64(1) << (c1 & 63)
				cl.MinLen = int32(2 + (ci % 7))
				if ci%16 == 0 {
					cl.MaxLen = cl.MinLen + 40
				}
			case 1:
				c0 := byte('0' + (ci % 10))
				c1 := byte('A' + (ci % 26))
				cl.ReqAllASCII[c0>>6] |= uint64(1) << (c0 & 63)
				cl.ReqAllASCII[c1>>6] |= uint64(1) << (c1 & 63)
				fb := byte('{' + (ci % 4))
				cl.FirstByteMask[fb>>6] |= uint64(1) << (fb & 63)
			case 2:
				for k := 0; k < 5; k++ {
					ch := byte('a' + ((ci + k) % 26))
					cl.ReqAny[0][ch>>6] |= uint64(1) << (ch & 63)
				}
				ch2 := byte(';' + (ci % 5))
				cl.ReqAny[1][ch2>>6] |= uint64(1) << (ch2 & 63)
				lb := byte(')' + (ci % 4))
				cl.LastByteMask[lb>>6] |= uint64(1) << (lb & 63)
			case 3:
				fb := byte('<' + (ci % 3))
				cl.FirstByteMask[fb>>6] |= uint64(1) << (fb & 63)
				cl.RequireNoLeadWS = true
				cl.Tracks = 1 << uint(TrackRaw)
			case 4:
				cl.RequireLeadWS = true
				cl.NumPosChecks = 2
				cl.PosChecks[0] = SubEOFPosCheck{Offset: 0, Byte: 'k'}
				cl.PosChecks[1] = SubEOFPosCheck{Offset: 1, Byte: '='}
			case 5:
				cl.FirstByteMask[3] |= uint64(1) << uint((0xc2+ci)%64)
				cl.ReqAny[0][2] |= uint64(1) << uint((0x80+ci)%64)
				cl.Tracks = (1 << uint(TrackRaw)) | (1 << uint(TrackDecoded))
			case 6:
				if gi%2 == 1 && ci == 6 {
					cl.AllowAllWS = true
					cl.Tracks = (1 << uint(TrackRaw)) | (1 << uint(TrackDecoded))
				} else {
					ch := byte('Q' + (ci % 8))
					cl.ReqAllASCII[ch>>6] |= uint64(1) << (ch & 63)
					cl.Tracks = 1 << uint(TrackBase64)
				}
			case 7:
				cl.MinLen = 3
				cl.MaxLen = 12
				cl.LastByteMask[']'>>6] |= uint64(1) << (']' & 63)
			}
			g.Clauses = append(g.Clauses, cl)
		}
		b.SetSubMachineEOFGuard(sid, g)
	}

	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(prog.subEOFClauseBPs) != len(clauseCounts) {
		t.Fatalf("expected %d bit-parallel tables, got %d", len(clauseCounts), len(prog.subEOFClauseBPs))
	}

	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatalf("NewScratch: %v", err)
	}
	allSubs := prog.subAutoStartMask
	tracks := []TrackKind{TrackRaw, TrackDecoded, TrackBase64}

	inputs := [][]byte{
		{},
		[]byte(" "),
		[]byte("   \t\r\n "),
		[]byte("k=1"),
		[]byte("  k=1"),
		[]byte("  k=123]"),
		[]byte("abc]"),
		[]byte("<x>"),
		[]byte(" <x>"),
		[]byte("{0A}"),
		[]byte("a;b)"),
		[]byte("QUJDREVGR0hJ"),
		{0xc2, 0x80, 0x81, 0xfe},
		{'a', 'b', 0xff},
	}
	alphabet := []byte(" \t\nabcdefghijkmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
	for i := 0; i < 400; i++ {
		n := 1 + rng.Intn(48)
		buf := make([]byte, n)
		for j := 0; j < n; j++ {
			if rng.Intn(10) == 0 {
				buf[j] = byte(0x80 + rng.Intn(128))
			} else {
				buf[j] = alphabet[rng.Intn(len(alphabet))]
			}
		}
		inputs = append(inputs, buf)
	}

	for idx, buf := range inputs {
		bm := buildWaveA3ByteMask(buf)
		fnw := int32(-1)
		var fb, lb byte
		for i, c := range buf {
			if c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != '\v' && c != '\f' {
				if fnw < 0 {
					fnw = int32(i)
					fb = c
				}
				lb = c
			}
		}
		for _, tk := range tracks {
			sc.Stats = StreamStats{}
			tr := &sc.rawTrack
			switch tk {
			case TrackRaw:
				sc.Stats.RawByteMask = bm
				sc.Stats.BytesTotal = len(buf)
				sc.Stats.RawTrim.FirstNonWS = int(fnw)
				sc.Stats.RawTrim.FirstByte = fb
				sc.Stats.RawTrim.LastByte = lb
			case TrackDecoded:
				sc.Stats.NormByteMask = bm
				sc.Stats.HasDecoded = true
				sc.Stats.NormLen = len(buf)
				sc.Stats.NormTrim.FirstNonWS = int(fnw)
				sc.Stats.NormTrim.FirstByte = fb
				sc.Stats.NormTrim.LastByte = lb
			case TrackBase64:
			}
			got := prog.filterGuardedSubs(sc, tr, tk, buf, len(buf), allSubs)
			var want uint64
			for _, sid := range subIDs {
				g := &prog.subEOFGuards[prog.subEOFGuardIdx[sid]]
				clSlice := prog.subEOFClauses[g.clauseStart : g.clauseStart+g.clauseCount]
				effFNW, effFB, effLB := fnw, fb, lb
				if tk == TrackBase64 {
					effFNW, effFB, effLB = -1, 0, 0
				}
				if len(buf) == 0 {
					want |= uint64(1) << sid
				} else if linearEvalSubClauses(clSlice, bm, buf, len(buf), tk, effFNW, effFB, effLB) {
					want |= uint64(1) << sid
				}
			}
			if got != want {
				t.Fatalf("case %d track %d buf=%q: filterGuardedSubs got 0x%x, want 0x%x", idx, tk, buf, got, want)
			}
		}
	}
}

type waveA3ActionRec struct {
	rawStart   int
	rawEnd     int
	hasDecoded bool
	normLen    int
	normMask   [4]uint64
	rawDecFlg  DecodeFlags
	b64Len     int
	cmtHits    int
	entCount   int
	hexUni     int
	urlEnc     int
	narrowCnt  int
	fHit       bool
	fSub       bool
}

type waveA3ActionSink struct {
	fast bool
	fHit FlagID
	fSub FlagID
	out  []waveA3ActionRec
}

func (s *waveA3ActionSink) FastFieldMode() bool { return s.fast }
func (s *waveA3ActionSink) CommitWire(FastFieldID, Role, int, int, uint16, GrammarStatus) {
}
func (s *waveA3ActionSink) CommitEmpty(FastFieldID, Role, int, int, GrammarView, bool, GrammarStatus, bool) {
}
func (s *waveA3ActionSink) CommitConstant(FastFieldID, Role, int, int, GrammarView, bool, uint16, GrammarStatus, bool) bool {
	return false
}
func (s *waveA3ActionSink) CommitDropped(FastFieldID, int, int, *CompactZeroStats) bool { return false }
func (s *waveA3ActionSink) CommitZeroAction(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, hasItem bool, keyStart, keyEnd int, unclosed bool, imbalance int, win SyntaxWindow, stats *CompactZeroStats) bool {
	if id.Part != 2 {
		return false
	}
	rec := waveA3ActionRec{
		rawStart:  rawStart,
		rawEnd:    rawEnd,
		rawDecFlg: stats.RawDecodeFlags,
		b64Len:    stats.B64Len,
	}
	if stats.Dec != nil {
		rec.hasDecoded = true
		rec.normLen = stats.Dec.NormLen
		rec.normMask = stats.Dec.NormByteMask
		rec.cmtHits = stats.Dec.CommentHits
		rec.entCount = stats.Dec.HTMLEntCount
		rec.hexUni = stats.Dec.HexUniEsc
		rec.urlEnc = stats.Dec.URLEncBytes
	}
	s.out = append(s.out, rec)
	return true
}
func (s *waveA3ActionSink) CommitScalar(FastFieldID, Role, int, int, GrammarView, bool, bool, int, int, *ViewFacts, DeferredSketch12) bool {
	return false
}
func (s *waveA3ActionSink) CommitField(o FlowOutput) {
	if o.Identity().Part != 2 {
		return
	}
	f := o.Facts()
	rec := waveA3ActionRec{rawStart: f.RawStart, rawEnd: f.RawEnd}
	if a, ok := o.Actions(); ok {
		res := a.Results()
		st := a.Statistics()
		rec.hasDecoded = st.HasDecoded
		rec.normLen = st.NormLen
		rec.normMask = st.NormByteMask
		rec.rawDecFlg = st.RawDecodeFlags
		rec.b64Len = st.B64Len
		rec.cmtHits = st.CommentHits
		rec.entCount = st.HTMLEntCount
		rec.hexUni = st.HexUniEsc
		rec.urlEnc = st.URLEncBytes
		rec.narrowCnt = st.Narrowing.Count
		rec.fHit = res.Flag(TrackRaw, s.fHit) || (st.HasDecoded && res.Flag(TrackDecoded, s.fHit))
		rec.fSub = res.Flag(TrackRaw, s.fSub) || (st.HasDecoded && res.Flag(TrackDecoded, s.fSub))
	}
	s.out = append(s.out, rec)
}

func TestWaveA3NoDecodeAndNoB64Parity(t *testing.T) {
	pb := NewBuilder()
	fHit := pb.Flag("marker_alpha")
	fSub := pb.Flag("sub_fired")
	pb.RuleFlag(fHit, pb.Lit("marker_alpha"))
	sid := pb.RegisterTrackState("eof_guard_sub", true, func() TrackState { return &waveA3EOFSub{flag: fSub} })
	var g SubEOFGuard
	g.Clauses = []SubEOFClause{
		{
			MinLen:      4,
			ReqAllASCII: [2]uint64{uint64(1) << ';', uint64(1) << ('q' - 64)},
		},
		{
			MinLen:        3,
			FirstByteMask: [4]uint64{0, uint64(1) << ('{' - 64), 0, 0},
			LastByteMask:  [4]uint64{0, uint64(1) << ('}' - 64), 0, 0},
		},
		{
			MinLen:      6,
			ReqAllASCII: [2]uint64{uint64(1) << '&', uint64(1) << ('a' - 64)},
		},
	}
	pb.SetSubMachineEOFGuard(sid, g)
	prog, err := pb.Compile()
	if err != nil {
		t.Fatalf("prog.Compile: %v", err)
	}

	lut := makePKTestRoleLUT()
	actPlan, err := CompileFlowActions(prog, FlowActionSpec{
		Options: StreamOptions{
			CollectMorphology:  true,
			EnableInlineDecode: true,
			EnableBase64Peek:   true,
			EnableSketch12:     true,
			RoleLUT:            &lut,
			MinC99Bytes:        1,
		},
		MaxBytes:         4096,
		HistogramEntropy: true,
		DeferRawSketch:   true,
	})
	if err != nil {
		t.Fatalf("CompileFlowActions: %v", err)
	}
	surf := &SurfaceSpec{
		CheckUTF8: true,
		Syntax:    true,
		Quotes:    "\"'`",
		Pairs:     "()[]{}",
		Escape:    '\\',
	}
	valProg, err := CompileSchema(Schema{Surface: surf})
	if err != nil {
		t.Fatal(err)
	}
	buildFlow := func() *FlowPlan {
		m := makePKRecordMachine(valProg)
		fp, err := CompileFlow(FlowSchema{
			Sources: []FlowSource{{
				Kind:     1,
				Plan:     m,
				Bindings: []FlowPort{{Role: 1, Next: 2, Part: 1}, {Role: 2, Part: 2}},
			}},
			Bindings: []FlowBinding{
				{Part: 1, Role: 1},
				{Part: 2, Role: 2, Effective: true, EffectiveOnly: true, Actions: actPlan},
			},
			Kernel: &PacketKernelOptions{EnableActions: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		return fp
	}
	fpKernel := buildFlow()
	fpGo := buildFlow()
	disableNativeKernel(fpGo, 1)

	cases := []string{
		// Clean ASCII & quote edge cases
		`"Alpha";v="124"`,
		`"PlatformName"`,
		`"etag-123456"`,
		`{"key":"val","empty":""}`,
		`foo""bar`,
		`foo''bar`,
		`a""`,
		`a''`,
		strings.Repeat("x", 507) + `a""`, // 510B (< 512)
		strings.Repeat("x", 508) + `a""`, // 511B (< 512)
		strings.Repeat("x", 509) + `a""`, // 512B (>= 512)
		strings.Repeat("x", 510) + `a""`, // 513B (>= 512)
		// Slash-star vs inline block comment
		`*/*`,
		`text/plain,application/xml;q=0.9,*/*;q=0.8`,
		`a/*b*/c`,
		`/*!50000*/`,
		`/**/`,
		`/*`,
		`/*x`,
		`/*xy`,
		// Hex dot vs architecture string
		`Agent/5.0 (Sys; x86_64) rev 2.0e`,
		`0x2e0x2e`,
		`0X2E0X2E`,
		`0x2e0x2`,
		`z0x2e0x2e`,
		// Entities vs query strings
		`&lt;tag&gt;`,
		`&amp;item`,
		`&#65;`,
		`&#x41;`,
		`&#65313;`,
		`a=1&b=2;c=3`,
		`a=1&b=2#frag`,
		// Brace interpolation
		`${lower:a}`,
		`${:-x}`,
		`$ {a}`,
		`${a}`,
		`$a{b}`,
		// Split tag marker
		`a<x>b`,
		`a<y>b`,
		`a<z>b`,
		`a<X>b`,
		`a<w>b`,
		`<x>b`,
		`a<x>`,
		// Query plus & percent
		`foo+bar`,
		`foo+bar%20baz`,
		`foo bar+baz%20qux`,
		`hello%20world`,
		`a\\b`,
		// UTF-8 valid / confusable / overlong / narrowing
		"hello 世界 UTF8 text",
		"café résumé naïve",
		"Привет мир",
		"marker_alpha " + string([]byte{0xd8, 0xa7, 0xd9, 0x84, 0xd8, 0xa8, 0xd8, 0xad, 0xd8, 0xab}), // non-forking high UTF-8 narrowing with live action hit
		string([]byte{0xd8, 0xa7, 0xd9, 0x84, 0xd8, 0xa8, 0xd8, 0xad, 0xd8, 0xab}),                   // non-forking high UTF-8 narrowing zero action
		string([]byte{0xc0, 0xaf, 'a'}),
		string([]byte{0xc1, 0x81, 'a'}),
		string([]byte{0xc4, 0x8a, 'a'}),
		string([]byte{0xe0, 0x80, 0xaf}),
		string([]byte{0xe2, 0x80, 0x8b, 'a'}),
		string([]byte{0xef, 0xbc, 0xa1}),
		string([]byte{0xf0, 0x80, 0x80, 0xaf}),
		// Base64 runs + NEON block boundary checks
		`short123456`,
		`QUJDREVGR0g=`,
		`prefix ` + `QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=` + ` tail`,
		`012345678901234567890123456789`,
		`AbCdEfGhIjKlMnOpQrStUvWx`,
		`AbCdEfGhIjKlMn+p`,
		`AbCdEfGhIjKlMnOp`,
		strings.Repeat("ab cd ef gh ", 4) + `Pfx123456789`,
		strings.Repeat("word-1, word-2; ", 20),
		`marker_alpha;q=0.9`,
		`{marker_alpha}`,
	}
	for b := 0x80; b <= 0xff; b++ {
		cases = append(cases, string([]byte{'p', 'r', 'e', '_', byte(b), '_', 'p', 'o', 's', 't'}))
	}

	var lines []string
	for i, c := range cases {
		lines = append(lines, fmt.Sprintf("k%d=%s", i, c))
	}
	wire := []byte(strings.Join(lines, "\r\n") + "\r\n")

	var curK, curG FlowCursor
	sk := &waveA3ActionSink{fast: true, fHit: fHit, fSub: fSub}
	sg := &waveA3ActionSink{fast: false, fHit: fHit, fSub: fSub}
	if err := curK.Reset(fpKernel, 1, 0, sk); err != nil {
		t.Fatal(err)
	}
	if _, err := curK.Feed(wire, true); err != nil {
		t.Fatal(err)
	}
	if err := curG.Reset(fpGo, 1, 0, sg); err != nil {
		t.Fatal(err)
	}
	if _, err := curG.Feed(wire, true); err != nil {
		t.Fatal(err)
	}
	if len(sk.out) != len(sg.out) {
		t.Fatalf("count mismatch: kernel=%d go=%d", len(sk.out), len(sg.out))
	}
	for i := range sg.out {
		if sk.out[i] != sg.out[i] {
			t.Fatalf("case %d (%q) mismatch:\nkernel=%+v\n    go=%+v", i, cases[i], sk.out[i], sg.out[i])
		}
	}
}

func makeWaveA3LanguagePlan(t *testing.T) *LanguagePlan {
	t.Helper()
	terms, err := CompileLiteralMask([]LiteralBit{
		{Bit: 0, Text: "alpha"},
		{Bit: 1, Text: "beta("},
		{Bit: 2, Text: "<tag>"},
		{Bit: 3, Text: "pfx:"},
		{Bit: 4, Text: "end;"},
	})
	if err != nil {
		t.Fatalf("CompileLiteralMask: %v", err)
	}
	afterForm, err := CompileASCIIClassifier([]string{"[a-z0-9_]+"}, 64)
	if err != nil {
		t.Fatalf("CompileASCIIClassifier(after): %v", err)
	}
	spanWhole, err := CompileASCIIClassifier([]string{"[a-z]+"}, 64)
	if err != nil {
		t.Fatalf("CompileASCIIClassifier(span): %v", err)
	}
	pfxStarts, err := CompileASCIIClassifier([]string{"Z9Q", "M4K"}, 64)
	if err != nil {
		t.Fatalf("CompileASCIIClassifier(prefix): %v", err)
	}
	radixClasses, err := CompileLiteralMask([]LiteralBit{
		{Bit: 0, Text: "ok"},
	})
	if err != nil {
		t.Fatalf("CompileLiteralMask(radix): %v", err)
	}
	binTerms, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "bin"}})
	if err != nil {
		t.Fatalf("CompileLiteralMask(bin): %v", err)
	}
	binLex, err := CompileBinaryLexicon(BinarySpec{
		Terms: binTerms,
	})
	if err != nil {
		t.Fatalf("CompileBinaryLexicon: %v", err)
	}
	escPlan, err := CompileEscapePlan(EscapeOptions{
		KeepUnknown: true,
		ByteOnly:    true,
		Codes:       []EscapeCode{{Code: 'n', Value: '\n'}, {Code: 't', Value: '\t'}},
	})
	if err != nil {
		t.Fatalf("CompileEscapePlan: %v", err)
	}
	pctPlan := CompilePercentPlan(PercentOptions{AllowMalformed: true})

	var omitSpace [4]uint64
	omitSpace[' '>>6] |= uint64(1) << (' ' & 63)
	var pfxCont [4]uint64
	for b := byte('A'); b <= 'Z'; b++ {
		pfxCont[b>>6] |= uint64(1) << (b & 63)
	}
	for b := byte('a'); b <= 'z'; b++ {
		pfxCont[b>>6] |= uint64(1) << (b & 63)
	}
	for b := byte('0'); b <= '9'; b++ {
		pfxCont[b>>6] |= uint64(1) << (b & 63)
	}
	var scopeBegin, scopeEnd, spanStops [4]uint64
	scopeBegin['['>>6] |= uint64(1) << ('[' & 63)
	scopeEnd[']'>>6] |= uint64(1) << (']' & 63)
	spanStops[';'>>6] |= uint64(1) << (';' & 63)

	var head [2][256]uint64
	head[0]['#'] = 1
	head[1]['!'] = 1 << 32

	var widths [64]uint8
	widths[0] = 3
	widths[1] = 3

	spec := LanguageSpec{
		Terms:     terms,
		Forms:     []string{"(?i:gamma=[0-9]+)", "delta\\([a-z]+\\)", "anchor_[0-9]+"},
		WordStart: 1 << 0,
		AtStart:   1 << 2,
		Orders: []FormOrder{
			{First: 1 << 0, Last: 1 << 1},
		},
		After: []AfterTerm{
			{Trigger: 1 << 3, Form: afterForm, Limit: 64, Offset: 0},
		},
		Scope: &LanguageScope{Begin: scopeBegin, End: scopeEnd},
		Span:  &LanguageSpan{After: 1 << 1, Stops: spanStops, Whole: spanWhole},
		Prefix: &LanguageHead{
			Starts:   pfxStarts,
			Continue: pfxCont,
		},
		Records: &RadixRecords{
			Direct:     1,
			MaxDirect:  64,
			Views:      1 | 2 | 4 | 8 | 16,
			Widths:     widths,
			Records:    2,
			MaxEncoded: 64,
			Decode:     binLex,
		},
		Radix: &RadixSeries{
			Lead:      "Q7X",
			Min:       4,
			Max:       32,
			Separator: '.',
			Classes:   radixClasses,
		},
		Octets: &OctetSeries{
			Views:   1 | 2,
			Prefix:  "\x7f\x45",
			Search:  64,
			Limit:   64,
			Lexicon: binLex,
		},
		Head:      head,
		MaxStates: 512,
		Views: []LanguageView{
			{Parent: 0, Omit: omitSpace},                                 // view 1
			{Parent: 0, Escape: escPlan},                                 // view 2
			{Parent: 0, Percent: pctPlan},                                // view 3
			{Parent: 0, DropOpen: "/*", DropClose: "*/", InputLimit: 24}, // view 4 (clipped)
			{Parent: 1, Escape: escPlan},                                 // view 5 (nested child)
		},
	}
	lp, err := CompileLanguages(spec)
	if err != nil {
		t.Fatalf("CompileLanguages: %v", err)
	}
	return lp
}

func TestWaveA3LanguageCandPruneParity(t *testing.T) {
	lp := makeWaveA3LanguagePlan(t)
	ap := &FlowActionPlan{languages: lp}

	inputs := []string{
		"",
		"x",
		"1234567890",
		"plain-clean-value-without-triggers",
		"en-US,en;q=0.9",
		"keep-alive",
		"gzip,deflate,br",
		"gamma=42",
		"GAMMA=99 and delta(xyz)",
		"anchor_123",
		"not_anchor_123",
		"hello [alpha] world",
		"beta(hello;world",
		"pfx:val123",
		"al pha",
		"al\\npha",
		"al%70ha",
		"al/*drop*/pha",
		strings.Repeat("clean", 8), // > InputLimit(24), exercises clip leaf
		"Z9QQUJDREVGR0hJ",
		"Q7X1234.body.tail",
		"7f454c4601020304",
		"7F454C4601020304",
		"#!direct_payload",
		"  beta(abc; <tag> end; ",
	}

	// Verify canSkipRoot actually skips clean benign inputs.
	cleanSkipped := 0
	for _, s := range []string{"", "1234567890", "keep-alive", "en-US,en;q=0.9"} {
		b := []byte(s)
		m := buildWaveA3ByteMask(b)
		if lp.canSkipRoot(m, b, lp.evalHead(b)) {
			cleanSkipped++
		}
	}
	if cleanSkipped < 3 {
		t.Fatalf("expected canSkipRoot to skip >=3 clean inputs, skipped only %d", cleanSkipped)
	}

	for _, s := range inputs {
		src := []byte(s)
		mask := buildWaveA3ByteMask(src)

		var refCur languageCursor
		refCur.reset(lp)
		refCur.pushSpan(src)
		refCur.finish()

		lane := &Scratch{}
		lane.Stats.BytesTotal = len(src)
		lane.Stats.RawByteMask = mask
		rd := flowActionReader{
			plan:         ap,
			lane:         lane,
			raw:          src,
			cursor:       len(src),
			langRawState: langStateDeferred,
		}
		fa := FlowActions{state: &rd}

		gotRadix, okR := fa.Radix(TrackRaw)
		if !okR || !reflect.DeepEqual(gotRadix, refCur.cells[0].facts.Radix) {
			t.Fatalf("Radix(%q) mismatch: got %+v (ok=%v), want %+v", s, gotRadix, okR, refCur.cells[0].facts.Radix)
		}

		rdP := flowActionReader{
			plan:         ap,
			lane:         lane,
			raw:          src,
			cursor:       len(src),
			langRawState: langStateDeferred,
		}
		faP := FlowActions{state: &rdP}
		gotPfx, okP := faP.PrefixRecords(TrackRaw)
		wantPfx := refCur.cells[0].facts.Bytes >= 12 && refCur.cells[0].facts.Prefix != 0
		if !okP || gotPfx != wantPfx {
			t.Fatalf("PrefixRecords(%q) mismatch: got %v (ok=%v), want %v", s, gotPfx, okP, wantPfx)
		}

		for v := 0; v < len(lp.nodes); v++ {
			gotF, gotOK := fa.Language(TrackRaw, v)
			wantF, wantOK := refCur.facts(v, len(src))
			if gotOK != wantOK || !reflect.DeepEqual(gotF, wantF) {
				t.Fatalf("Language(%q, view=%d) mismatch:\n got (ok=%v): %+v\nwant (ok=%v): %+v", s, v, gotOK, gotF, wantOK, wantF)
			}
			if lp.octets.Views&(1<<uint(v)) != 0 {
				gotO, okO := fa.Octets(TrackRaw, v)
				var refRd flowActionReader
				refRd.plan = ap
				refRd.lang[TrackRaw] = &refCur
				refRd.langRawState = langStateFull
				wantO, wantOkO := (FlowActions{state: &refRd}).Octets(TrackRaw, v)
				if okO != wantOkO || !reflect.DeepEqual(gotO, wantO) {
					t.Fatalf("Octets(%q, view=%d) mismatch: got %+v, want %+v", s, v, gotO, wantO)
				}
			}
			if lp.records.Views&(1<<uint(v)) != 0 {
				gotD, hasD, okD := fa.DirectRecord(TrackRaw, v)
				var refRd flowActionReader
				refRd.plan = ap
				refRd.lang[TrackRaw] = &refCur
				refRd.langRawState = langStateFull
				wantD, wantHasD, wantOkD := (FlowActions{state: &refRd}).DirectRecord(TrackRaw, v)
				if okD != wantOkD || hasD != wantHasD || !reflect.DeepEqual(gotD, wantD) {
					t.Fatalf("DirectRecord(%q, view=%d) mismatch: got %+v/%v/%v, want %+v/%v/%v", s, v, gotD, hasD, okD, wantD, wantHasD, wantOkD)
				}
				gotE, gotCnt, okE := fa.RecordEvidence(TrackRaw, v, 0)
				wantE, wantCnt, wantOkE := (FlowActions{state: &refRd}).RecordEvidence(TrackRaw, v, 0)
				if okE != wantOkE || gotCnt != wantCnt || !reflect.DeepEqual(gotE, wantE) {
					t.Fatalf("RecordEvidence(%q, view=%d) mismatch: got %+v/%d/%v, want %+v/%d/%v", s, v, gotE, gotCnt, okE, wantE, wantCnt, wantOkE)
				}
			}
		}

		rdSel := flowActionReader{
			plan:         ap,
			lane:         lane,
			raw:          src,
			cursor:       len(src),
			langRawState: langStateDeferred,
		}
		faSel := FlowActions{state: &rdSel}
		faSel.SelectLanguages(TrackRaw, 1|4)
		for _, v := range []int{0, 2, 4, 5} {
			gotF, gotOK := faSel.Language(TrackRaw, v)
			wantF, wantOK := refCur.facts(v, len(src))
			if gotOK != wantOK || !reflect.DeepEqual(gotF, wantF) {
				t.Fatalf("SelectLanguages(%q, view=%d) mismatch:\n got: %+v\nwant: %+v", s, v, gotF, wantF)
			}
		}
	}
}

func TestWaveA3CompactHitSideArenaAndTerminalShort(t *testing.T) {
	b := NewBuilder()
	fHit := b.Flag("hit_any")
	fSub := b.Flag("sub_chain0")
	slotID := b.Slot("slot_cnt")
	regID := b.Reg("reg_cnt")
	c0 := b.Chain("ch0", 0, Step(b.Cat(1, b.Lit("aa1"))), Gap(8), Step(b.Cat(2, b.Lit("bb1"))))
	c1 := b.Chain("ch1", 0, Step(b.Lit("cc2")), Gap(8), Step(b.Lit("dd2")))
	c2 := b.Chain("ch2", 0, Step(b.Lit("ee3")), Gap(8), Step(b.Lit("ff3")))
	c3 := b.Chain("ch3", 0, Step(b.Lit("gg4")), Gap(8), Step(b.Lit("hh4")))
	c4 := b.Chain("ch4", 0, Step(b.Lit("ii5")), Gap(8), Step(b.Lit("jj5")))
	c5 := b.Chain("ch5", 0, Step(b.Lit("kk6")), Gap(8), Step(b.Lit("ll6")))
	b.RuleFlag(fHit, b.Lit("mark_tok"))
	b.RuleCount(slotID, 1, b.Lit("cc2"))
	b.CaptureEndOrCall(regID, b.Lit("ee3"), nil)
	subID := b.RegisterTrackState("eof_chain0", true, func() TrackState { return &waveA2EOFSub{flag: fSub, cid: c0} })
	b.SetSubMachineEOFGuard(subID, SubEOFGuard{OrActiveChain: true})
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	lut := makePKTestRoleLUT()
	actPlan, err := CompileFlowActions(prog, FlowActionSpec{
		Options: StreamOptions{
			EnableInlineDecode: true,
			CollectMorphology:  true,
			EnableSketch12:     true,
			EnableBase64Peek:   true,
			RoleLUT:            &lut,
			MinC99Bytes:        1,
		},
		MaxBytes:         4096,
		HistogramEntropy: true,
		DeferRawSketch:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	surf := &SurfaceSpec{
		CheckUTF8: true,
		Syntax:    true,
		Quotes:    "\"'`",
		Pairs:     "()[]{}",
		Escape:    '\\',
	}
	forms := makeWaveA2Forms(t)
	wp := makeWaveA2WordPlan(t)
	rp := makeWaveA2ScalarRollup(t)
	valProg, err := CompileSchema(Schema{
		Surface:  surf,
		Terminal: &TerminalSpec{Forms: forms, Word: wp, Rollup: rp},
	})
	if err != nil {
		t.Fatal(err)
	}
	buildFlow := func() *FlowPlan {
		m := makePKRecordMachine(valProg)
		fp, err := CompileFlow(FlowSchema{
			Sources: []FlowSource{{
				Kind:     1,
				Plan:     m,
				Bindings: []FlowPort{{Role: 1, Next: 2, Part: 1}, {Role: 2, Part: 2}},
			}},
			Bindings: []FlowBinding{
				{Part: 1, Role: 1},
				{Part: 2, Role: 2, Effective: true, EffectiveOnly: true, Forms: forms, WholeWord: wp, Rollup: rp, Actions: actPlan},
			},
			Kernel: &PacketKernelOptions{EnableActions: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		return fp
	}
	fpKernel := buildFlow()
	fpGo := buildFlow()
	disableNativeKernel(fpGo, 1)

	vals := []string{
		"mark_tok",                 // 0 chains
		"mark_tok aa1 bb1",         // 1 chain
		"mark_tok aa1 bb1 cc2 dd2", // 2 chains
		"mark_tok aa1 bb1 cc2 dd2 ee3 ff3 gg4 hh4",                             // 4 chains
		"mark_tok aa1 bb1 cc2 dd2 ee3 ff3 gg4 hh4 ii5 jj5",                     // 5 chains (live fallback)
		"mark_tok%20aa1%20bb1%20cc2%20dd2",                                     // decoded 2 chains
		"mark_tok%20aa1%20bb1%20cc2%20dd2%20ee3%20ff3%20gg4%20hh4",             // decoded 4 chains
		"mark_tok%20aa1%20bb1%20cc2%20dd2%20ee3%20ff3%20gg4%20hh4%20ii5%20jj5", // decoded 5 chains
	}
	// Repeat 4-chain compact hit 20 times in one packet (> 64 chains) to test side-arena growth.
	for r := 0; r < 20; r++ {
		vals = append(vals, "mark_tok aa1 bb1 cc2 dd2 ee3 ff3 gg4 hh4")
	}
	// Short (1..15B) and medium (16..20B) scalars & non-scalars with invalid byte at every position.
	for n := 1; n <= 20; n++ {
		valid := strings.Repeat("a", n)
		vals = append(vals, valid)
		for bad := 0; bad < n; bad++ {
			buf := []byte(valid)
			buf[bad] = '!'
			vals = append(vals, string(buf))
		}
	}

	var lines []string
	for i, v := range vals {
		lines = append(lines, fmt.Sprintf("k%d=%s", i, v))
	}
	raw := []byte(strings.Join(lines, "\r\n") + "\r\n")

	cids := [6]ChainID{c0, c1, c2, c3, c4, c5}
	var curK, curG FlowCursor
	for round := 0; round < 3; round++ {
		sk := &waveA2ChainSink{fast: true, cids: cids, fHit: fHit, fSub: fSub, slotID: slotID, regID: regID}
		sg := &waveA2ChainSink{fast: false, cids: cids, fHit: fHit, fSub: fSub, slotID: slotID, regID: regID}
		if err := curK.Reset(fpKernel, 1, 0, sk); err != nil {
			t.Fatal(err)
		}
		if _, err := curK.Feed(raw, true); err != nil {
			t.Fatal(err)
		}
		if err := curG.Reset(fpGo, 1, 0, sg); err != nil {
			t.Fatal(err)
		}
		if _, err := curG.Feed(raw, true); err != nil {
			t.Fatal(err)
		}
		if len(sk.records) != len(sg.records) {
			t.Fatalf("round %d len mismatch: kernel=%d go=%d", round, len(sk.records), len(sg.records))
		}
		for i := range sg.records {
			if sk.records[i] != sg.records[i] {
				t.Fatalf("round %d field %d (%q) mismatch:\nkernel=%+v\n    go=%+v",
					round, i, vals[i], sk.records[i], sg.records[i])
			}
		}
	}
}
