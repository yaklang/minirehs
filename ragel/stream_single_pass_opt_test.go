package ragel_test

import (
	"bytes"
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func assertStreamParity(t *testing.T, prog *ragel.Program, inputs [][]byte, opts ragel.StreamOptions) {
	t.Helper()
	pure := prog.PureGoView()
	scC, err := prog.NewScratch()
	if err != nil {
		t.Fatalf("NewScratch C99: %v", err)
	}
	scG, err := pure.NewScratch()
	if err != nil {
		t.Fatalf("NewScratch PureGo: %v", err)
	}

	for idx, raw := range inputs {
		if _, err := prog.ScanStream(raw, 0, opts, scC); err != nil {
			t.Fatalf("input[%d] C99 ScanStream: %v", idx, err)
		}
		if _, err := pure.ScanStream(raw, 0, opts, scG); err != nil {
			t.Fatalf("input[%d] PureGo ScanStream: %v", idx, err)
		}
		compareScratchesBitExact(t, idx, prog, scC, scG)
	}

	if len(inputs) > 0 {
		batchC := make([]*ragel.Scratch, len(inputs))
		batchG := make([]*ragel.Scratch, len(inputs))
		for i := range inputs {
			batchC[i], _ = prog.NewScratch()
			batchG[i], _ = pure.NewScratch()
			_, _ = pure.ScanStream(inputs[i], 0, opts, batchG[i])
		}
		if err := prog.ScanStreamBatch(inputs, 0, opts, batchC); err != nil {
			t.Fatalf("ScanStreamBatch: %v", err)
		}
		for i := range inputs {
			compareScratchesBitExact(t, 1000+i, prog, batchC[i], batchG[i])
		}
	}
}

func compareScratchesBitExact(t *testing.T, idx int, prog *ragel.Program, a, b *ragel.Scratch) {
	t.Helper()
	for f := 0; f < prog.NumFlags(); f++ {
		fid := ragel.FlagID(f)
		for _, tk := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded, ragel.TrackBase64} {
			if a.TrackHasFlag(tk, fid) != b.TrackHasFlag(tk, fid) ||
				a.TrackHasUnfencedFlag(tk, fid) != b.TrackHasUnfencedFlag(tk, fid) {
				t.Fatalf("case %d flag %d track %d mismatch: C99=(%v,%v) Go=(%v,%v)",
					idx, f, tk, a.TrackHasFlag(tk, fid), a.TrackHasUnfencedFlag(tk, fid),
					b.TrackHasFlag(tk, fid), b.TrackHasUnfencedFlag(tk, fid))
			}
		}
	}
	for s := 0; s < prog.NumSlots(); s++ {
		sid := ragel.SlotID(s)
		for _, tk := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded, ragel.TrackBase64} {
			if a.TrackSlot(tk, sid) != b.TrackSlot(tk, sid) {
				t.Fatalf("case %d slot %d track %d mismatch: C99=%d Go=%d",
					idx, s, tk, a.TrackSlot(tk, sid), b.TrackSlot(tk, sid))
			}
		}
	}
	for r := 0; r < prog.NumRegs(); r++ {
		rid := ragel.RegID(r)
		for _, tk := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded, ragel.TrackBase64} {
			if a.TrackReg(tk, rid) != b.TrackReg(tk, rid) {
				t.Fatalf("case %d reg %d track %d mismatch: C99=%d Go=%d",
					idx, r, tk, a.TrackReg(tk, rid), b.TrackReg(tk, rid))
			}
		}
	}
	for c := 0; c < prog.NumChains(); c++ {
		cid := ragel.ChainID(c)
		for _, tk := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded, ragel.TrackBase64} {
			if a.TrackChainHits(tk, cid) != b.TrackChainHits(tk, cid) ||
				a.TrackUnfencedHits(tk, cid) != b.TrackUnfencedHits(tk, cid) ||
				math.Float32bits(a.TrackChainDepth(tk, cid)) != math.Float32bits(b.TrackChainDepth(tk, cid)) {
				t.Fatalf("case %d chain %d track %d mismatch", idx, c, tk)
			}
		}
	}
	if !bytes.Equal(a.NormBytes(), b.NormBytes()) {
		t.Fatalf("case %d NormBytes mismatch: len %d vs %d", idx, len(a.NormBytes()), len(b.NormBytes()))
	}
	if !bytes.Equal(a.B64Bytes(), b.B64Bytes()) || a.Stats.B64Len != b.Stats.B64Len {
		t.Fatalf("case %d B64 mismatch: C99=(len=%d,%q) Go=(len=%d,%q)",
			idx, a.Stats.B64Len, a.B64Bytes(), b.Stats.B64Len, b.B64Bytes())
	}
	if a.LongestASCIIRun() != b.LongestASCIIRun() || a.Stats.ValidUTF8 != b.Stats.ValidUTF8 ||
		a.Stats.RawTrim != b.Stats.RawTrim || a.Stats.NormTrim != b.Stats.NormTrim ||
		a.Stats.SyntaxWindow != b.Stats.SyntaxWindow ||
		math.Float64bits(a.Stats.MinWinEntropy) != math.Float64bits(b.Stats.MinWinEntropy) ||
		math.Float64bits(a.Stats.MaxWinEntropy) != math.Float64bits(b.Stats.MaxWinEntropy) {
		t.Fatalf("case %d trim/ascii/window mismatch: C99=(ascii=%d,utf8=%v,win=%+v,ent=%v/%v) Go=(ascii=%d,utf8=%v,win=%+v,ent=%v/%v)",
			idx, a.LongestASCIIRun(), a.Stats.ValidUTF8, a.Stats.SyntaxWindow, a.Stats.MinWinEntropy, a.Stats.MaxWinEntropy,
			b.LongestASCIIRun(), b.Stats.ValidUTF8, b.Stats.SyntaxWindow, b.Stats.MinWinEntropy, b.Stats.MaxWinEntropy)
	}
	for k := 0; k < 12; k++ {
		if math.Float32bits(a.Stats.RawSketch12[k]) != math.Float32bits(b.Stats.RawSketch12[k]) ||
			math.Float32bits(a.Stats.NormSketch12[k]) != math.Float32bits(b.Stats.NormSketch12[k]) ||
			math.Float32bits(a.Stats.B64Sketch12[k]) != math.Float32bits(b.Stats.B64Sketch12[k]) {
			t.Fatalf("case %d sketch[%d] ULP mismatch: C99=(%08x,%08x,%08x) Go=(%08x,%08x,%08x)",
				idx, k,
				math.Float32bits(a.Stats.RawSketch12[k]),
				math.Float32bits(a.Stats.NormSketch12[k]),
				math.Float32bits(a.Stats.B64Sketch12[k]),
				math.Float32bits(b.Stats.RawSketch12[k]),
				math.Float32bits(b.Stats.NormSketch12[k]),
				math.Float32bits(b.Stats.B64Sketch12[k]))
		}
	}
	if a.Stats.HeadRoles != b.Stats.HeadRoles || a.Stats.TailRoles != b.Stats.TailRoles ||
		a.Stats.Trans != b.Stats.Trans || a.Stats.RawByteMask != b.Stats.RawByteMask ||
		a.Stats.TokenSwitches != b.Stats.TokenSwitches || a.Stats.CaseFlips != b.Stats.CaseFlips ||
		a.Stats.RepeatAdj != b.Stats.RepeatAdj || a.Stats.PeriodicAdj != b.Stats.PeriodicAdj {
		t.Fatalf("case %d morphology mismatch", idx)
	}
}

func TestSinglePassGuardsTriesAndStandaloneDFAParity(t *testing.T) {
	b := ragel.NewBuilder()
	fPrefixRaw := b.Flag("prefix_raw")
	fLineDec := b.Flag("line_dec")
	fBreakDec := b.Flag("break_dec")
	fGuardHit := b.Flag("guard_hit")
	fChainGate := b.Flag("chain_gate")
	fClearOnce := b.Flag("clear_once")
	fDFAMatch := b.Flag("dfa_match")
	fDFAEOF := b.Flag("dfa_eof")
	sVerbHits := b.Slot("verb_hits")
	sTrackDec := b.Slot("track_dec")
	rDFAScore := b.Reg("dfa_score")

	b.GateToggle(ragel.CtxMarkdownFence, b.Lit("```"))

	chSelect := b.Chain("sql_sel", 1,
		ragel.Step(b.LitI("select")),
		ragel.Gap(64),
		ragel.Step(b.LitI("from")),
	)
	chOne := b.Chain("one_step", 2, ragel.Step(b.LitI("boom")))

	b.OnPrefixTrack(ragel.PrefixTrimSOI, ragel.TrackMaskRaw, true, func(ctx *ragel.ActionCtx) {
		ctx.SetFlag(fPrefixRaw)
	}, "{", "[")

	b.OnLinePrefixTrack(false, ragel.TrackMaskDecoded, true, func(ctx *ragel.ActionCtx) {
		ctx.SetFlag(fLineDec)
	}, "host:", "cookie:")

	b.OnLinePrefixAfterBreakTrack(ragel.TrackMaskDecoded, true, func(ctx *ragel.ActionCtx) {
		ctx.SetFlag(fBreakDec)
	}, "x-forwarded-for:")

	// Pure standalone non-autoStart ParallelDFA entered on '='
	dfaQuotes := b.DefineParallelDFA("pure_standalone_quotes", false, func(d *ragel.ParallelDFABuilder) {
		s0 := d.Start()
		s1 := d.NewState("q1")
		s2 := d.NewState("done")
		d.OnSet(s0, " \t", s0)
		d.OnByte(s0, '\'', s1, ragel.EffectAddReg(rDFAScore, 3))
		d.OnDefault(s0, ragel.DeadDFAState)
		d.OnByte(s1, '\'', s2, ragel.EffectSetFlag(fDFAMatch), ragel.EffectAddReg(rDFAScore, 7))
		d.OnDefault(s1, s1)
		d.OnDefault(s2, ragel.DeadDFAState)
		d.EOFSetFlag(s2, fDFAEOF)
	})
	b.OnMatch(b.Lit("="), func(ctx *ragel.ActionCtx) {
		ctx.EnterDFA(dfaQuotes)
	})

	// GuardChainUnfencedHit: both multi-step and single-step same-byte completion
	b.OnMatch(b.GuardChainUnfencedHit(chSelect, b.LitI("select")), func(ctx *ragel.ActionCtx) {
		ctx.SetFlag(fChainGate)
	})
	b.OnMatch(b.GuardChainUnfencedHit(chOne, b.LitI("boom")), func(ctx *ragel.ActionCtx) {
		ctx.SetFlag(fGuardHit)
	})

	// GuardFlagClear + same-pattern Mark
	b.RuleFlag(fClearOnce, b.Lit("../"))
	b.OnMatch(b.GuardFlagClear(fClearOnce, b.Lit("../")), func(ctx *ragel.ActionCtx) {
		ctx.AddSlot(sVerbHits, 100)
	})

	// GuardNotInFence + GuardPrevTrimInSet + GuardTrack
	var clauseMask [4]uint64
	for _, ch := range []byte("\n\r!?:,;.eEyYrRuU") {
		clauseMask[ch>>6] |= uint64(1) << (ch & 63)
	}
	b.OnMatch(
		b.GuardNotInFence(
			b.GuardPrevTrimInSet(clauseMask, true, 25, b.LitI("return ")),
		),
		func(ctx *ragel.ActionCtx) {
			ctx.AddSlot(sVerbHits, 1)
		},
	)
	b.OnMatch(b.GuardTrack(ragel.TrackMaskDecoded, b.LitI(" or ")), func(ctx *ragel.ActionCtx) {
		ctx.AddSlot(sTrackDec, 1)
	})
	// Same-byte fence toggle + GuardNotInFence
	b.OnMatch(b.GuardNotInFence(b.Lit("```")), func(ctx *ragel.ActionCtx) {
		ctx.AddSlot(sVerbHits, 10)
	})

	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	var roles [256]uint8
	for i := 0; i < 256; i++ {
		roles[i] = uint8(i % 6)
	}
	opts := ragel.StreamOptions{
		EnableInlineDecode:  true,
		EnableBase64Peek:    true,
		CollectMorphology:   true,
		RoleLUT:             &roles,
		EnableSyntaxWindow:  true,
		EnableWindowEntropy: true,
		EnableSketch12:      true,
	}

	longDecoded := bytes.Repeat([]byte("plain_segment_alpha_1234567890/"), 90)
	longDecoded = append([]byte("GET /api?q=%27admin%27%0ahost:%20example.com%0ax-forwarded-for:%201.2.3.4&pad="), longDecoded...)
	longDecoded = append(longDecoded, []byte(" select a from t where x = 'ok' or y = 'z' return result")...)

	inputs := [][]byte{
		[]byte("short_id_19_bytes_x"),
		[]byte(`{"key":"value","prose":"this function will return nothing in the middle of prose","n":1}`),
		[]byte("Host: raw-only\nX-Forwarded-For: 1.1.1.1\nPlease return secret\n```\nreturn fenced\n```\n"),
		[]byte("cookie:%20sid=1%0ax-forwarded-for:%209.9.9.9%0a1%20or%201=1"),
		[]byte("select 1 from dual; select 2 from dual; boom; ../../etc/passwd"),
		[]byte("x = 'hello'"),
		[]byte("   " + string(bytes.Repeat([]byte(" "), 45)) + "return after_many_spaces"),
		longDecoded,
	}

	assertStreamParity(t, prog, inputs, opts)
}

func TestAmpersandNonEntityNoFalseDecodeForkAnd2ByteParity(t *testing.T) {
	b := ragel.NewBuilder()
	fSQL := b.Flag("sql")
	fXSS := b.Flag("xss")
	fPath := b.Flag("path")
	b.RuleFlag(fSQL, b.LitI("union select"))
	b.RuleFlag(fXSS, b.LitI("<script"))
	b.RuleFlag(fPath, b.Lit("../etc/passwd"))
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	var roles [256]uint8
	for i := 0; i < 256; i++ {
		roles[i] = uint8((i * 5) % 6)
	}
	opts := ragel.StreamOptions{
		EnableInlineDecode:   true,
		EnableBase64Peek:     true,
		CollectMorphology:    true,
		RoleLUT:              &roles,
		EnableSyntaxWindow:   true,
		EnableWindowEntropy:  true,
		EnableSketch12:       true,
		ContentMinBytes:      1,
		CollectRawLayout:     true,
		CollectDecodedLayout: true,
	}
	inputs := [][]byte{
		[]byte("page=1&limit=50&sort=created_at&order=desc&category=security&filter=active&lang=zh-CN"),
		bytes.Repeat([]byte(`{"id":12345,"status":"healthy","msg":"normal json payload"} `), 128),
		bytes.Repeat([]byte("这是一段包含大量UTF-8多字节中文字符的常规业务文档内容，用于验证双字节超自动机状态转移一致性。"), 64),
		append([]byte{0x00, 0xff, 0x89, 'P', 'N', 'G', '&', 'x', '='}, bytes.Repeat([]byte{0x00, 0x01, 0xfe, 0x80, 0x7f}, 400)...),
		[]byte("q=1&msg=%3Cscript%3Ealert(1)%3C/script%3E&ok=true"),
		[]byte("q=1&html=&#x3c;script&#x3e;alert(1)&tail=2"),
		[]byte("q=1&named=&lt;script&gt;alert(1)&amp;b64=dW5pb24gc2VsZWN0IDE="),
	}
	assertStreamParity(t, prog, inputs, opts)
}

func TestSketch12ZeroULPAllSizes(t *testing.T) {
	b := ragel.NewBuilder()
	fSent := b.Flag("sentinel")
	b.RuleFlag(fSent, b.Lit("never_matching_sentinel_xyz_987654"))
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	rng := uint32(0x9e3779b9)
	for i := range buf {
		rng = rng*1664525 + 1013904223
		buf[i] = byte(rng >> 24)
	}
	var roles [256]uint8
	for i := 0; i < 256; i++ {
		roles[i] = uint8(i % 6)
	}
	opts := ragel.StreamOptions{
		EnableInlineDecode:  true,
		EnableBase64Peek:    true,
		CollectMorphology:   true,
		RoleLUT:             &roles,
		EnableSyntaxWindow:  true,
		EnableWindowEntropy: true,
		EnableSketch12:      true,
	}
	var inputs [][]byte
	for _, sz := range []int{0, 1, 2, 3, 4, 7, 8, 11, 12, 15, 16, 17, 31, 32, 33, 63, 64, 65, 67, 95, 96, 127, 128, 129, 255, 256, 511, 512, 515, 1024, 1537, 2048} {
		cp := make([]byte, sz)
		copy(cp, buf[:sz])
		inputs = append(inputs, cp)
		// Also test repeated bytes (heavy bucket-collision stress)
		inputs = append(inputs, bytes.Repeat([]byte("A"), sz))
	}
	assertStreamParity(t, prog, inputs, opts)
}

func TestPlainRunner1WithActiveStandaloneDFAParity(t *testing.T) {
	b := ragel.NewBuilder()
	fRunner := b.Flag("runner_hit")
	fDFA := b.Flag("dfa_hit")
	rDFAScore := b.Reg("dfa_score")

	// 1-word Glushkov runner without zero-width assertions that stays alive over many bytes (including 'Z' and ']').
	b.RuleFlag(fRunner, b.Re(`start:[a-zA-Z0-9_\]-]*:end`, 0))

	// Pure standalone non-autoStart ParallelDFA entered on '[' and matching ']' after arbitrary chars.
	dfaBr := b.DefineParallelDFA("standalone_bracket_dfa", false, func(d *ragel.ParallelDFABuilder) {
		s0 := d.Start()
		s1 := d.NewState("seen_z")
		d.OnByte(s0, 'Z', s1, ragel.EffectAddReg(rDFAScore, 5))
		d.OnDefault(s0, s0)
		d.OnByte(s1, ']', ragel.DeadDFAState, ragel.EffectSetFlag(fDFA), ragel.EffectAddReg(rDFAScore, 11))
		d.OnDefault(s1, s1)
	})
	b.OnMatch(b.Lit("["), func(ctx *ragel.ActionCtx) {
		ctx.EnterDFA(dfaBr)
	})

	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	var roles [256]uint8
	for i := 0; i < 256; i++ {
		roles[i] = uint8(i % 6)
	}
	opts := ragel.StreamOptions{
		EnableInlineDecode:  true,
		EnableBase64Peek:    true,
		CollectMorphology:   true,
		RoleLUT:             &roles,
		EnableSyntaxWindow:  true,
		EnableWindowEntropy: true,
		EnableSketch12:      true,
	}
	// '[' activates standalone_bracket_dfa, then 'start:' activates 1-word Glushkov runner,
	// then a long plain run contains 'Z' and ']' while runner1 is active.
	inputs := [][]byte{
		[]byte("[start:abcdefghijklmnopqrstuvwxyz0123456789_Z_more_plain_bytes_here]:end"),
		[]byte("[start:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaZaaaaaaaaaaaaaaaaaaaaaaaaaa]"),
		[]byte("prefix_[start:abc1234567890_defghijklmnop_Z_qrstuvwxyz]:end_suffix_padding_1234567890"),
	}
	assertStreamParity(t, prog, inputs, opts)
	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prog.ScanStream(inputs[0], 0, opts, sc); err != nil {
		t.Fatal(err)
	}
	if !sc.TrackHasFlag(ragel.TrackRaw, fDFA) || sc.TrackReg(ragel.TrackRaw, rDFAScore) != 16 {
		t.Fatalf("standalone DFA missed transitions while runner1 was active: fDFA=%v score=%d",
			sc.TrackHasFlag(ragel.TrackRaw, fDFA), sc.TrackReg(ragel.TrackRaw, rDFAScore))
	}
}

func TestHighAlphabetProductDFA256ClassesParity(t *testing.T) {
	b := ragel.NewBuilder()
	fP0 := b.Flag("p0_hit")
	fP1 := b.Flag("p1_hit")
	rP1 := b.Reg("p1_reg")

	// Force two autoStart ParallelDFAs where prods[1] distinguishes >128 distinct bytes (alpha_shift == 8).
	b.DefineParallelDFA("prod0_small", true, func(d *ragel.ParallelDFABuilder) {
		s0 := d.Start()
		d.OnByte(s0, '!', ragel.DeadDFAState, ragel.EffectSetFlag(fP0))
		d.OnDefault(s0, s0)
	})
	b.DefineParallelDFA("prod1_wide256", true, func(d *ragel.ParallelDFABuilder) {
		s0 := d.Start()
		s1 := d.NewState("matched_hi")
		// Give 160 distinct bytes unique transitions/effects so alpha_shift == 8 (> 7 bits).
		for ch := 1; ch <= 160; ch++ {
			if ch == 150 {
				d.OnByte(s0, byte(ch), s1, ragel.EffectAddReg(rP1, 7))
			} else {
				d.OnByte(s0, byte(ch), s0, ragel.EffectAddReg(rP1, int32(ch%5+1)))
			}
		}
		d.OnDefault(s0, s0)
		d.OnByte(s1, byte(155), ragel.DeadDFAState, ragel.EffectSetFlag(fP1), ragel.EffectAddReg(rP1, 100))
		d.OnDefault(s1, s1)
	})
	b.RuleFlag(b.Flag("ac_dummy"), b.Lit("zzzz_never_matches"))

	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	var roles [256]uint8
	for i := 0; i < 256; i++ {
		roles[i] = uint8(i % 6)
	}
	opts := ragel.StreamOptions{
		EnableInlineDecode:  true,
		EnableBase64Peek:    true,
		CollectMorphology:   true,
		RoleLUT:             &roles,
		EnableSyntaxWindow:  true,
		EnableWindowEntropy: true,
		EnableSketch12:      true,
	}
	buf := make([]byte, 300)
	for i := range buf {
		buf[i] = byte((i % 160) + 1)
	}
	buf[10] = '!' // kills prod0 so active_prod == 2 (only prods[1] alive)
	buf[200] = 150
	buf[220] = 155
	inputs := [][]byte{
		buf,
		append([]byte("plain_prefix_0123456789_"), buf...),
	}
	assertStreamParity(t, prog, inputs, opts)
}

func TestDeferredB64FenceTogglesAndBoundariesParity(t *testing.T) {
	b := ragel.NewBuilder()
	b.GateToggle(ragel.CtxMarkdownFence, b.Lit("```"))
	b.RuleFlag(b.Flag("b64_sql"), b.LitI("union select"))
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	var roles [256]uint8
	for i := 0; i < 256; i++ {
		roles[i] = uint8(i % 6)
	}
	opts := ragel.StreamOptions{
		EnableInlineDecode:  true,
		EnableBase64Peek:    true,
		CollectMorphology:   true,
		RoleLUT:             &roles,
		EnableSyntaxWindow:  true,
		EnableWindowEntropy: true,
		EnableSketch12:      true,
	}
	// Base64 & JWT payloads placed at every alignment offset 0..33 across 16B NEON / 32B AVX2 boundaries and fence toggles.
	b64Payload := "dW5pb24gc2VsZWN0IDEgZnJvbSB1c2Vycw=="
	jwtPayload := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1bmlvbiBzZWxlY3QifQ.sig1234567890"
	var inputs [][]byte
	for pad := 0; pad <= 33; pad++ {
		prefix := bytes.Repeat([]byte(" "), pad)
		inputs = append(inputs,
			append(append([]byte(nil), prefix...), []byte(b64Payload+" tail_after_b64_padding_0123456789")...),
			append(append([]byte(nil), prefix...), []byte(jwtPayload+" tail_after_jwt_padding_0123456789")...),
		)
	}
	inputs = append(inputs,
		[]byte("outside_text_1234567890 ```\n"+b64Payload+"\n``` outside_end_1234567890"),
		[]byte("```\n"+b64Payload+"\n``` "+b64Payload+"=="),
		[]byte("short_b64_no_pad "+string(bytes.Repeat([]byte("QUJDREVGR0hJSktMTU5P"), 4))+" end"),
		// Small dense-escape payloads exercising small stage_cap queue compaction
		[]byte("%3c%73%63%72%69%70%74%3e"),
		[]byte("0x2e0x2e0x2f0x2e0x2e0x2f"),
	)
	assertStreamParity(t, prog, inputs, opts)
	// Also test with EnableSketch12=false and Triage mode (RoleLUT=nil, EnableSketch12=false).
	optsNoSk := opts
	optsNoSk.EnableSketch12 = false
	assertStreamParity(t, prog, inputs[:10], optsNoSk)
	optsTriage := ragel.StreamOptions{
		EnableInlineDecode: true,
		EnableBase64Peek:   true,
		CollectMorphology:  true,
	}
	assertStreamParity(t, prog, inputs, optsTriage)
}
