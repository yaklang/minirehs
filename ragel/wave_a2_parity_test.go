package ragel

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

func makeWaveA2ScalarRollup(t *testing.T) *RollupPlan {
	t.Helper()
	s := RollupSpec{MaxWidth: 64, Window: 0, FoldedSketch: true}
	for b := 0; b < 128; b++ {
		switch {
		case b >= '0' && b <= '9':
			s.Symbols[b] = RollupSymbol{Class: 1, Counts: 1 << 0, Split: 1, Tags: 1}
		case b >= 'a' && b <= 'z':
			s.Symbols[b] = RollupSymbol{Class: 2, Counts: 1 << 1, Split: 2, Tags: 2}
		case b >= 'A' && b <= 'Z':
			s.Symbols[b] = RollupSymbol{Class: 3, Counts: 1 << 2, Split: 3, Tags: 4}
		case b == '_' || b == '-' || b == '.':
			s.Symbols[b] = RollupSymbol{Class: 4, Counts: 1 << 3, Split: 0, Tags: 8}
		}
	}
	for i := 1; i <= 4; i++ {
		for j := 1; j <= 4; j++ {
			s.Edges[i][j] = RollupEdge{Counts: uint8(1 << uint((i+j)&3)), Channels: uint8(1 << uint((i*3+j)&7))}
		}
	}
	s.AlternativeLag2['.'] = true
	rp, err := CompileRollup(s)
	if err != nil {
		t.Fatalf("CompileRollup: %v", err)
	}
	return rp
}

func makeWaveA2WordPlan(t *testing.T) *WordPlan {
	t.Helper()
	const stride = 38
	ws := WordSpec{Stride: stride}
	for b := byte('a'); b <= 'z'; b++ {
		ws.Code[b] = 1 + (b - 'a')
		ws.Tags[b] = 1
	}
	for b := byte('A'); b <= 'Z'; b++ {
		ws.Code[b] = 1 + (b - 'A')
		ws.Tags[b] = 1
	}
	for b := byte('0'); b <= '9'; b++ {
		ws.Code[b] = 27 + (b - '0')
		ws.Tags[b] = 2
	}
	ws.Code['_'] = 37
	ws.Tags['_'] = 4
	for _, d := range []byte(".-") {
		ws.FollowedBy[d>>6] |= uint64(1) << (d & 63)
	}
	setTri := func(rows []uint64, s string) {
		c0, c1, c2 := int(ws.Code[s[0]]), int(ws.Code[s[1]]), int(ws.Code[s[2]])
		rows[c0*stride+c1] |= uint64(1) << uint(c2)
	}
	r0 := make([]uint64, stride*stride)
	for _, w := range []string{"abc", "xyz", "tok", "num"} {
		setTri(r0, w)
	}
	r1 := make([]uint64, stride*stride)
	for _, w := range []string{"bad", "sig"} {
		setTri(r1, w)
	}
	ws.Trigrams = [][]uint64{r0, r1}
	wp, err := CompileWordPlan(ws)
	if err != nil {
		t.Fatalf("CompileWordPlan: %v", err)
	}
	return wp
}

func makeWaveA2Forms(t *testing.T) *ASCIIClassifier {
	t.Helper()
	fc, err := CompileASCIIClassifier([]string{
		"[0-9]+",
		"[0-9a-fA-F]+",
		"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
		"[A-Za-z_][A-Za-z0-9_]*",
		"[A-Za-z]+",
		"[A-Za-z0-9_.-]*-[A-Za-z0-9_.-]*",
	}, 256)
	if err != nil {
		t.Fatalf("CompileASCIIClassifier: %v", err)
	}
	return fc
}

type waveA2ScalarSnap struct {
	part     FlowPart
	rawStart int
	rawEnd   int
	status   GrammarStatus
	mask     [4]uint64
	hasTerm  bool
	forms    uint64
	runHits  uint8
	folHits  uint8
	word     FlowWord
	complete bool
	width    int
	counts   uint64
	channels uint64
	adj      uint8
	lag3     uint8
	lag2     uint8
	tags     uint8
	split    [2]RollupSplit
	entropy  uint64
	winKnown bool
	win      SyntaxWindow
	sketch   [12]uint32
}

type waveA2ScalarSink struct {
	fast bool
	out  []waveA2ScalarSnap
}

func waveA2RollupSketchBits(sk [12]int16) [12]uint32 {
	var raw [12]float32
	for i := 0; i < 12; i++ {
		raw[i] = float32(sk[i]) * 0.25
	}
	var norm [12]float32
	normalizeSketch(&norm, raw)
	var bits [12]uint32
	for i := 0; i < 12; i++ {
		bits[i] = math.Float32bits(norm[i])
	}
	return bits
}

func (s *waveA2ScalarSink) FastFieldMode() bool { return s.fast }
func (s *waveA2ScalarSink) CommitWire(id FastFieldID, role Role, rawStart, rawEnd int, exact uint16, status GrammarStatus) {
}
func (s *waveA2ScalarSink) CommitEmpty(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, status GrammarStatus, hasItem bool) {
}
func (s *waveA2ScalarSink) CommitConstant(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, exact uint16, status GrammarStatus, hasItem bool) bool {
	return false
}
func (s *waveA2ScalarSink) CommitDropped(id FastFieldID, rawStart, rawEnd int, stats *CompactZeroStats) bool {
	return false
}
func (s *waveA2ScalarSink) CommitZeroAction(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, hasItem bool, keyStart, keyEnd int, unclosed bool, imbalance int, win SyntaxWindow, stats *CompactZeroStats) bool {
	return false
}
func (s *waveA2ScalarSink) CommitScalar(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, hasItem bool, keyStart, keyEnd int, v *ViewFacts, sketch DeferredSketch12) bool {
	t := &v.Terminal
	var skBits [12]uint32
	var skf [12]float32
	if sketch.Write(&skf, false) {
		for i := 0; i < 12; i++ {
			skBits[i] = math.Float32bits(skf[i])
		}
	} else {
		skBits = waveA2RollupSketchBits(t.Rollup.Sketch)
	}
	s.out = append(s.out, waveA2ScalarSnap{
		part: id.Part, rawStart: rawStart, rawEnd: rawEnd,
		mask: v.Mask, hasTerm: v.HasTerminal, forms: t.Forms,
		runHits: t.RunHits, folHits: t.FollowedHits, word: t.Word,
		complete: t.Rollup.Complete, width: t.Rollup.Width,
		counts: t.Rollup.Counts, channels: t.Rollup.Channels,
		adj: t.Rollup.Adjacent, lag3: t.Rollup.Lag3, lag2: t.Rollup.Lag2Only,
		tags: t.Rollup.Tags, split: t.Rollup.Split,
		entropy:  math.Float64bits(t.Rollup.Entropy),
		winKnown: v.Surface.WindowKnown, win: v.Surface.Window,
		sketch: skBits,
	})
	return true
}
func (s *waveA2ScalarSink) CommitField(o FlowOutput) {
	id := o.Identity()
	if id.Part != 2 {
		return
	}
	f := o.Facts()
	v := f.Raw
	snap := waveA2ScalarSnap{
		part: id.Part, rawStart: f.RawStart, rawEnd: f.RawEnd, status: f.Status,
		mask: v.Mask, winKnown: v.Surface.WindowKnown, win: v.Surface.Window,
	}
	if v.HasTerminal && v.Terminal.Rollup.Complete {
		t := &v.Terminal
		snap.hasTerm = true
		snap.forms = t.Forms
		snap.runHits = t.RunHits
		snap.folHits = t.FollowedHits
		snap.word = t.Word
		snap.complete = true
		snap.width = t.Rollup.Width
		snap.counts = t.Rollup.Counts
		snap.channels = t.Rollup.Channels
		snap.adj = t.Rollup.Adjacent
		snap.lag3 = t.Rollup.Lag3
		snap.lag2 = t.Rollup.Lag2Only
		snap.tags = t.Rollup.Tags
		snap.split = t.Rollup.Split
		snap.entropy = math.Float64bits(t.Rollup.Entropy)
		snap.sketch = waveA2RollupSketchBits(t.Rollup.Sketch)
	}
	s.out = append(s.out, snap)
}

// TestWaveA2TerminalFastSinglePassParity validates exact bit-level parity of the
// single-pass NEON-accelerated pk_eval_terminal_fast path across scalars,
// non-scalars, boundary lengths 1..65, UTF-8, punctuation, and workspace reuse.
func TestWaveA2TerminalFastSinglePassParity(t *testing.T) {
	b := NewBuilder()
	fMark := b.Flag("mark")
	b.RuleFlag(fMark, b.LitI("sentinel"))
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	lut := makePKTestRoleLUT()
	actPlan, err := CompileFlowActions(prog, FlowActionSpec{
		Options: StreamOptions{
			CollectMorphology: true,
			EnableSketch12:    true,
			RoleLUT:           &lut,
			MinC99Bytes:       1,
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

	var lines []string
	// Exact lengths 1..65 covering all NEON tail & boundary alignments.
	const alpha = "aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpPqQrRsStTuUvVwWxXyYzZ0123456789_"
	for n := 1; n <= 65; n++ {
		var sb strings.Builder
		for j := 0; j < n; j++ {
			sb.WriteByte(alpha[(n*7+j*3)%len(alpha)])
		}
		lines = append(lines, "k="+sb.String())
	}
	// Numbers, hex digests, UUID-shaped, dotted lag2, followed-by, punctuation/UTF-8 rejects.
	cases := []string{
		"0", "42", "98765432101234567890",
		"deadbeef0123456789abcdef01234567",
		"0123456789abcdef0123456789abcdef01234567",
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"550e8400-e29b-41d4-a716-446655440000",
		"abc.xyz_tok-num.a.a.a.b.b",
		"a.a.a.b.b.b.c.c.c.d.d.d.e.e.e.f.f",
		"bad_sig_word_test_case",
		"aaaaaaaaaaaaaaa/",                 // invalid at byte 15
		"aaaaaaaaaaaaaaaa/",                // invalid at byte 16
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:", // invalid at byte 31
		strings.Repeat("a", 63) + "!",      // invalid at byte 63
		"/leading/slash/value",
		"value with spaces and (parens)",
		"quoted 'text' inside",
		"utf8_caf\xc3\xa9_token_1234567890",
		"bad_utf8_\xff_token_1234567890",
	}
	for _, c := range cases {
		lines = append(lines, "k="+c)
	}
	raw := []byte(strings.Join(lines, "\r\n") + "\r\n")

	var curK, curG FlowCursor
	for round := 0; round < 2; round++ {
		sk := &waveA2ScalarSink{fast: true}
		sg := &waveA2ScalarSink{fast: false}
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
		if len(sk.out) != len(sg.out) {
			t.Fatalf("round %d count mismatch: kernel=%d go=%d", round, len(sk.out), len(sg.out))
		}
		for i := range sg.out {
			if sk.out[i] != sg.out[i] {
				t.Fatalf("round %d field[%d] (%q) mismatch:\n got=%+v\nwant=%+v",
					round, i, string(raw[sg.out[i].rawStart:sg.out[i].rawEnd]), sk.out[i], sg.out[i])
			}
		}
	}
}

// TestWaveA2DeferredLeanSurfaceFusionParity validates Pass 1b -> Pass 2 fusion
// for PK_AF_DEFER_IMB, PK_AF_DEFER_WIN (<=64B and >64B), PK_AF_DEFER_UTF8, and
// fused b64_run12 skipping vs real base64 runs.
func TestWaveA2DeferredLeanSurfaceFusionParity(t *testing.T) {
	for _, pairs := range []string{"()[]{}", "()[]{}<>"} {
		t.Run("pairs_"+pairs, func(t *testing.T) {
			b := NewBuilder()
			fHit := b.Flag("sig_hit")
			b.RuleFlag(fHit, b.LitI("trigger_word"))
			prog, err := b.Compile()
			if err != nil {
				t.Fatal(err)
			}
			lut := makePKTestRoleLUT()
			surf := &SurfaceSpec{
				CheckUTF8:        true,
				Syntax:           true,
				Quotes:           "\"'`",
				Pairs:            pairs,
				Escape:           '\\',
				LineOpen:         "//",
				BlockOpen:        "/*",
				BlockClose:       "*/",
				LineEnd:          '\n',
				ExceptBeforeLine: ':',
				Infix:            '\'',
				Prefixes:         "bfrBuU",
			}
			surf.Trim[' '] = true
			surf.Trim['\t'] = true
			pp, err := CompilePartitions(PartitionSpec{
				Surface:      *surf,
				Target:       1024,
				WideTarget:   2048,
				WideAfter:    2048,
				Short:        64,
				MaxParts:     32,
				ParagraphMin: 16,
				SafePrefix:   16,
				Backtrack:    16,
				MinRun:       3,
				MaxIndent:    4,
				Fence:        "`~",
				Indent:       " \t",
				Padding:      " \t",
				Whitespace:   " \t\r\n",
				Open:         "<pre",
				Close:        "</pre>",
				AfterOpen:    " >\t\r\n",
				Separator:    '\n',
				CR:           '\r',
				Statement:    ';',
			})
			if err != nil {
				t.Fatal(err)
			}
			actPlan, err := CompileFlowActions(prog, FlowActionSpec{
				Options: StreamOptions{
					EnableInlineDecode:  true,
					CollectMorphology:   true,
					EnableSketch12:      true,
					EnableBase64Peek:    true,
					EnableWindowEntropy: true,
					RoleLUT:             &lut,
					MinC99Bytes:         1,
				},
				Partitions:       pp,
				MaxBytes:         4096,
				HistogramEntropy: true,
				DeferRawSketch:   true,
			})
			if err != nil {
				t.Fatal(err)
			}
			valProg, err := CompileSchema(Schema{Surface: surf})
			if err != nil {
				t.Fatal(err)
			}
			propProg := makePKPropProg(t, []PropertyKey{
				{Name: "drop_k", Role: 3},
				{Name: "keep_k", Role: 4},
			})
			var dropReject [FlagWords]uint64
			dropReject[fHit>>6] |= 1 << (fHit & 63)

			buildFlow := func() *FlowPlan {
				m := makePKRecordMachine(valProg)
				fp, err := CompileFlow(FlowSchema{
					Sources: []FlowSource{{
						Kind:     1,
						Plan:     m,
						Bindings: []FlowPort{{Role: 1, Next: 2, Part: 1, Properties: propProg}, {Role: 2, Part: 2}},
					}},
					Bindings: []FlowBinding{
						{Part: 1, Role: 1},
						{Part: 2, Role: 2, Effective: true, EffectiveOnly: true, Actions: actPlan},
					},
					Kernel: &PacketKernelOptions{
						DropPropertyRoles: []Role{3},
						DropRejectFlags:   &dropReject,
						EnableActions:     true,
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				return fp
			}
			fpKernel := buildFlow()
			fpGo := buildFlow()
			disableNativeKernel(fpGo, 1)

			raw := []byte(strings.Join([]string{
				// Clean <=64B and >64B with zero syntax window bytes and zero quotes/brackets.
				"keep_k=plainalphanumvalue1234567890",
				"keep_k=" + strings.Repeat("AbCdEfGh01234567", 6),
				// Balanced and unbalanced brackets (no quotes/comments -> exercises PK_AF_DEFER_IMB).
				"keep_k=alpha/5.0 (group; item 10_15_7) engine/537.36 (part, like token) ver/124.0.0.0",
				"keep_k=unbalanced((([[[{{}}]))",
				"keep_k=" + strings.Repeat("seg(a[b]{c})_", 8) + "(((",
				// Brackets inside angle brackets (tests pairs="()[]{}<>" fallback).
				"keep_k=prefix<tag>(inner)[0]",
				// Quotes, escapes, unclosed quotes, comments with brackets.
				`keep_k="closed \"quote\" (ok)"`,
				`keep_k="unclosed quote (ignored`,
				"keep_k=before /* comment ((( */ after ()",
				"keep_k=before // line comment (((\x01",
				// Valid and invalid UTF-8 (<=64B and >64B -> exercises PK_AF_DEFER_UTF8).
				"keep_k=valid_utf8_\xc3\xa9_\xe2\x9c\x93_end",
				"keep_k=" + strings.Repeat("utf8_ok_\xc3\xa9_", 10),
				"keep_k=bad_utf8_\xff\xfe_tail",
				"keep_k=" + strings.Repeat("prefix_", 12) + "\xc3\x28_invalid",
				// Base64 run12 boundary tests: 11-byte runs (no b64) vs 12B/16B/24B runs crossing 16B NEON tiles.
				"keep_k=AbCdEfGhIjK:AbCdEfGhIjK:AbCdEfGhIjK:AbCdEfGhIjK",
				"keep_k=0123456789:YWJjZGVmZ2hpamtsbW5vcHFy:tail_after",
				"keep_k=01234567890123456789012345:YWJjZGVmZ2hpamts==:tail",
				// Dropped fields (>64B with brackets) + promoted dropped field hitting trigger_word.
				"drop_k=alpha/5.0 (group; item 10_15_7) engine/537.36 (part, like token) ver/124.0.0.0",
				"drop_k=trigger_word (unbalanced((",
			}, "\r\n") + "\r\n")

			flags := []FlagID{fHit}
			wantGo := collectFlowFields(t, fpGo, 1, raw, 0, 1, flags)
			var curFast FlowCursor
			for round := 0; round < 2; round++ {
				fs := &pkTestFastSink{cur: &curFast, flagCheck: flags}
				if err := curFast.Reset(fpKernel, 1, 0, fs); err != nil {
					t.Fatal(err)
				}
				if _, err := curFast.Feed(raw, true); err != nil {
					t.Fatal(err)
				}
				if len(fs.records) != len(wantGo) {
					t.Fatalf("round %d count=%d want %d", round, len(fs.records), len(wantGo))
				}
				for i := range wantGo {
					g, w := fs.records[i], wantGo[i]
					if w.propRole == 3 && w.part == 2 && w.actFlags[fHit>>6]&(1<<(fHit&63)) == 0 && w.actB64Len == 0 {
						if g.actBytes != w.actBytes || g.actMask != w.actMask || g.actFlags != w.actFlags {
							t.Fatalf("round %d dropped[%d] mismatch", round, i)
						}
						continue
					}
					if g.part == 2 && w.hasAct {
						if g.unclosed != w.unclosed || g.imbalance != w.imbalance || g.validUTF8 != w.validUTF8 ||
							g.winKnown != w.winKnown || g.win != w.win || g.status != w.status ||
							g.mask != w.mask || g.actB64Len != w.actB64Len || g.actFlags != w.actFlags ||
							g.actEnt != w.actEnt || g.actSketch != w.actSketch {
							t.Fatalf("round %d field[%d] (%q) mismatch:\n got=(uncl=%v imb=%d utf8=%v wk=%v win=%+v st=%v b64=%d)\nwant=(uncl=%v imb=%d utf8=%v wk=%v win=%+v st=%v b64=%d)",
								round, i, string(raw[w.rawStart:w.rawEnd]),
								g.unclosed, g.imbalance, g.validUTF8, g.winKnown, g.win, g.status, g.actB64Len,
								w.unclosed, w.imbalance, w.validUTF8, w.winKnown, w.win, w.status, w.actB64Len)
						}
					}
				}
			}
		})
	}
}

type waveA2ChainSnap struct {
	rawStart int
	rawEnd   int
	activeR  uint64
	activeD  uint64
	chainsR  [6]ChainProgress
	chainsD  [6]ChainProgress
	spansR   [6][2]int32
	spansD   [6][2]int32
	enclR    [6][2]uint16
	enclD    [6][2]uint16
	rawEnclD [6]uint16
	catTotR  int
	catTotD  int
	pairs    [MaxCategories][MaxCategories]uint16
	flagHit  bool
	subFlag  bool
	slotVal  int
	regVal   int
}

type waveA2ChainSink struct {
	fast    bool
	cids    [6]ChainID
	fHit    FlagID
	fSub    FlagID
	slotID  SlotID
	regID   RegID
	records []waveA2ChainSnap
}

func (s *waveA2ChainSink) FastFieldMode() bool { return s.fast }
func (s *waveA2ChainSink) CommitWire(id FastFieldID, role Role, rawStart, rawEnd int, exact uint16, status GrammarStatus) {
}
func (s *waveA2ChainSink) CommitEmpty(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, status GrammarStatus, hasItem bool) {
}
func (s *waveA2ChainSink) CommitConstant(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, exact uint16, status GrammarStatus, hasItem bool) bool {
	return false
}
func (s *waveA2ChainSink) CommitDropped(id FastFieldID, rawStart, rawEnd int, stats *CompactZeroStats) bool {
	return false
}
func (s *waveA2ChainSink) CommitScalar(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, hasItem bool, keyStart, keyEnd int, v *ViewFacts, sketch DeferredSketch12) bool {
	return false
}
func (s *waveA2ChainSink) CommitZeroAction(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, hasItem bool, keyStart, keyEnd int, unclosed bool, imbalance int, win SyntaxWindow, stats *CompactZeroStats) bool {
	s.records = append(s.records, waveA2ChainSnap{
		rawStart: rawStart, rawEnd: rawEnd,
		spansR: [6][2]int32{{-1, -1}, {-1, -1}, {-1, -1}, {-1, -1}, {-1, -1}, {-1, -1}},
		spansD: [6][2]int32{{-1, -1}, {-1, -1}, {-1, -1}, {-1, -1}, {-1, -1}, {-1, -1}},
	})
	return true
}
func (s *waveA2ChainSink) CommitField(o FlowOutput) {
	if o.Identity().Part != 2 {
		return
	}
	f := o.Facts()
	snap := waveA2ChainSnap{rawStart: f.RawStart, rawEnd: f.RawEnd}
	for i := 0; i < 6; i++ {
		snap.spansR[i] = [2]int32{-1, -1}
		snap.spansD[i] = [2]int32{-1, -1}
	}
	if a, ok := o.Actions(); ok {
		res := a.Results()
		hasDec := res.Available(TrackDecoded)
		snap.activeR = res.ActiveChains(TrackRaw)
		snap.activeD = res.ActiveChains(TrackDecoded)
		for i, cid := range s.cids {
			snap.chainsR[i] = res.Chain(TrackRaw, cid)
			sf, st := res.UnfencedSpan(TrackRaw, cid)
			snap.spansR[i] = [2]int32{sf, st}
			e1, e2 := res.ChainEnclosure(TrackRaw, cid)
			snap.enclR[i] = [2]uint16{e1, e2}
			if hasDec {
				snap.chainsD[i] = res.Chain(TrackDecoded, cid)
				df, dt := res.UnfencedSpan(TrackDecoded, cid)
				snap.spansD[i] = [2]int32{df, dt}
				de1, de2 := res.ChainEnclosure(TrackDecoded, cid)
				snap.enclD[i] = [2]uint16{de1, de2}
				snap.rawEnclD[i] = res.ChainRawEnclosure(TrackDecoded, cid)
			}
		}
		snap.catTotR = res.CategoryTotal(TrackRaw, 4)
		snap.catTotD = res.CategoryTotal(TrackDecoded, 4)
		res.CategoryPairs(&snap.pairs, hasDec)
		snap.flagHit = res.Flag(TrackRaw, s.fHit) || (hasDec && res.Flag(TrackDecoded, s.fHit))
		snap.subFlag = res.Flag(TrackRaw, s.fSub) || (hasDec && res.Flag(TrackDecoded, s.fSub))
		snap.slotVal = int(res.Slot(TrackRaw, s.slotID))
		snap.regVal = int(res.Register(TrackRaw, s.regID))
	}
	s.records = append(s.records, snap)
}

type waveA2EOFSub struct {
	flag FlagID
	cid  ChainID
}

func (s *waveA2EOFSub) Reset()                     {}
func (s *waveA2EOFSub) Step(*ActionCtx, byte) bool { return false }
func (s *waveA2EOFSub) EOFOnly() bool              { return true }
func (s *waveA2EOFSub) OnEOF(ctx *ActionCtx) {
	if ctx.tr != nil && int(s.cid) < len(ctx.tr.chainHits) && ctx.tr.chainHits[s.cid] > 0 {
		ctx.SetFlag(s.flag)
	}
}

// TestWaveA2SmallChainCompactHitParity exercises small-chain PK_OUT_ACTION_COMPACT_HIT
// (1..4 dirty chains on raw & fused decoded tracks), >4-chain fallback to PK_OUT_ACTION_LIVE,
// EOFOnly submachines reading ChainHits, enclosure bits, CategoryPairs, and workspace reuse.
func TestWaveA2SmallChainCompactHitParity(t *testing.T) {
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
	valProg, err := CompileSchema(Schema{Surface: makePKTestSurfaceSpec()})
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

	raw := []byte(strings.Join([]string{
		// 1 dirty chain (completed, with category bigram + EOFOnly submachine).
		"k=pre aa1 mid bb1 post",
		// Clean zero-action field immediately after chain hit (verifies zero stale chain leakage!).
		"k=completely_clean_field_no_hits_here",
		// 1 dirty chain (partial progress only) + enclosure delimiters.
		"k=[code] | aa1 mid bb1 | `aa1 mid bb1`",
		// 2 dirty chains (one completed, one partial) + slot.
		"k=aa1 bb1 cc2 only_step0",
		// 3 dirty chains + reg + slot.
		"k=aa1 bb1 cc2 dd2 ee3 ff3",
		// 4 dirty chains (max PK_COMPACT_MAX_CHAINS).
		"k=aa1 bb1 cc2 dd2 ee3 ff3 gg4 hh4",
		// Clean field after 4-chain compact hit.
		"k=another_clean_value_12345",
		// 5 dirty chains (> PK_COMPACT_MAX_CHAINS -> must fall back cleanly to PK_OUT_ACTION_LIVE).
		"k=aa1 bb1 cc2 dd2 ee3 ff3 gg4 hh4 ii5 jj5",
		// 6 dirty chains.
		"k=aa1 bb1 cc2 dd2 ee3 ff3 gg4 hh4 ii5 jj5 kk6 ll6",
		// Fused decoded track with raw chain + partial decoded chain (percent-encoded step 0).
		"k=aa1 bb1 %63%63%32_only_step0",
		// Fused decoded track with completed decoded chain (falls back cleanly for normRawFrom/To).
		"k=%61%61%31 mid %62%62%31",
		// Clean field at end.
		"k=final_clean_value",
	}, "\r\n") + "\r\n")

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
			t.Fatalf("round %d count=%d want %d", round, len(sk.records), len(sg.records))
		}
		for i := range sg.records {
			if sk.records[i] != sg.records[i] {
				t.Fatalf("round %d field[%d] (%q) mismatch:\n got=%+v\nwant=%+v",
					round, i, string(raw[sg.records[i].rawStart:sg.records[i].rawEnd]), sk.records[i], sg.records[i])
			}
		}
	}
}

// TestWaveA2FlagProjectionWordMask validates FlagProjection.wordMask population
// and ProjectFlags fast-skip + exact parity across dirty word combinations.
func TestWaveA2FlagProjectionWordMask(t *testing.T) {
	empty, err := CompileFlagProjection(nil)
	if err != nil {
		t.Fatal(err)
	}
	if empty.wordMask != 0 {
		t.Fatalf("empty wordMask=%x want 0", empty.wordMask)
	}
	var allOnes [FlagWords]uint64
	for i := range allOnes {
		allOnes[i] = ^uint64(0)
	}
	if got := empty.ProjectFlags(&allOnes, ^uint32(0)); got != 0 {
		t.Fatalf("empty ProjectFlags=%x want 0", got)
	}

	bindings := []FlagOutput{
		{Flag: 5, Bits: 0x01},
		{Flag: 63, Bits: 0x02},
		{Flag: 130, Bits: 0x04},          // word 2
		{Flag: MaxFlags - 1, Bits: 0x08}, // highest word
	}
	p, err := CompileFlagProjection(bindings)
	if err != nil {
		t.Fatal(err)
	}
	wantMask := uint32(1<<0) | uint32(1<<2) | uint32(1<<uint((MaxFlags-1)/64))
	if p.wordMask != wantMask {
		t.Fatalf("wordMask=0x%x want 0x%x", p.wordMask, wantMask)
	}

	// Non-intersecting dirty words must return 0 even if those words are populated.
	disjointDirty := ^wantMask & ((uint32(1) << FlagWords) - 1)
	if got := p.ProjectFlags(&allOnes, disjointDirty); got != 0 {
		t.Fatalf("disjoint dirtyWords=0x%x got=0x%x want 0", disjointDirty, got)
	}

	// Full parity against manual evaluation across diverse dirty word subsets.
	for step := 0; step < 256; step++ {
		var flags [FlagWords]uint64
		for w := 0; w < FlagWords; w++ {
			flags[w] = uint64(step*131+w*17) * 0x9e3779b97f4a7c15
		}
		dirty := uint32(step*257+1) & ((uint32(1) << FlagWords) - 1)
		var want uint64
		for _, b := range bindings {
			w := b.Flag / 64
			if dirty&(uint32(1)<<w) != 0 && flags[w]&(uint64(1)<<(b.Flag&63)) != 0 {
				want |= b.Bits
			}
		}
		if got := p.ProjectFlags(&flags, dirty); got != want {
			t.Fatalf("step=%d dirty=0x%x got=0x%x want=0x%x", step, dirty, got, want)
		}
	}

	if allocs := testing.AllocsPerRun(100, func() { _ = p.ProjectFlags(&allOnes, disjointDirty) }); allocs != 0 {
		t.Fatalf("ProjectFlags disjoint allocs=%g want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() { _ = p.ProjectFlags(&allOnes, wantMask) }); allocs != 0 {
		t.Fatalf("ProjectFlags hit allocs=%g want 0", allocs)
	}
	_ = fmt.Sprint(wantMask)
}
