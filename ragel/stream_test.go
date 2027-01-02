package ragel_test

import (
	"bytes"
	"math"
	"testing"
	"unicode/utf8"

	"github.com/yaklang/minirehs"
	"github.com/yaklang/minirehs/ragel"
)

func TestStreamSimultaneousMultiMatchFlagsAndSlots(t *testing.T) {
	b := ragel.NewBuilder()
	fOn := b.Flag("on")
	fOnload := b.Flag("onload")
	fOnloadEq := b.Flag("onload_eq")
	fRegex := b.Flag("on_evt_re")
	fExactCap := b.Flag("exact_Script")
	sWeight := b.Slot("weight")

	b.RuleFlag(fOn, b.Mark(fOn, b.Count(sWeight, 1, b.LitI("on"))))
	b.RuleFlag(fOnload, b.Count(sWeight, 2, b.LitI("onload")))
	b.RuleFlag(fOnloadEq, b.Count(sWeight, 5, b.LitI("onload=")))
	b.RuleFlag(fRegex, b.Count(sWeight, 3, b.Re(`on[a-z]{3,8}=`, minirehs.FlagCaseless)))
	b.RuleFlag(fExactCap, b.Lit("Script"))

	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer prog.Close()

	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatalf("NewScratch: %v", err)
	}
	defer sc.Close()

	if _, err := prog.ScanStream([]byte("<img OnLoad=alert(1)>"), 0, ragel.StreamOptions{}, sc); err != nil {
		t.Fatalf("ScanStream: %v", err)
	}
	if !sc.HasFlag(fOn) || !sc.HasFlag(fOnload) || !sc.HasFlag(fOnloadEq) || !sc.HasFlag(fRegex) {
		t.Fatalf("missing simultaneous flags: on=%v onload=%v eq=%v re=%v",
			sc.HasFlag(fOn), sc.HasFlag(fOnload), sc.HasFlag(fOnloadEq), sc.HasFlag(fRegex))
	}
	if sc.HasFlag(fExactCap) {
		t.Fatalf("expected case-sensitive Lit(\"Script\") not to fire")
	}
	if got := sc.Slot(sWeight); got != 11 {
		t.Fatalf("slot weight=%d, want 11 (1+2+5+3)", got)
	}

	if _, err := prog.ScanStream([]byte("Script"), 0, ragel.StreamOptions{}, sc); err != nil {
		t.Fatal(err)
	}
	if !sc.HasFlag(fExactCap) {
		t.Fatalf("expected case-sensitive Lit(\"Script\") to fire on exact match")
	}
}

func TestStreamActionLookaroundAndSiblingVeto(t *testing.T) {
	b := ragel.NewBuilder()
	fSQLSleep := b.Flag("sql_sleep")
	fGuardSleep := b.Flag("guard_sleep")
	fSemiCmd := b.Flag("semi_cmd")
	sAllSleepCalls := b.Slot("sleep_calls")
	sLookaheadLen := b.Slot("lookahead_digits")

	// Rule 1: Mark + Action callback with lookbehind veto + lookahead inspection
	b.RuleFlag(fSQLSleep, b.Action(func(ctx *ragel.ActionCtx) {
		if bytes.HasSuffix(ctx.Lookbehind(5), []byte("time.")) {
			ctx.Veto()
			return
		}
		la := ctx.Lookahead(4)
		for _, c := range la {
			if c >= '0' && c <= '9' {
				ctx.AddSlot(sLookaheadLen, 1)
			} else {
				break
			}
		}
	}, b.LitI("sleep(")))

	// Rule 2: Independent sibling rule on the exact same literal "sleep(" must NOT be suppressed by Rule 1's Veto()
	b.RuleCount(sAllSleepCalls, 1, b.LitI("sleep("))

	// Built-in GuardPrevNot + GuardNotEntitySemicolon + GuardLineStart checks
	b.RuleFlag(fGuardSleep, b.GuardPrevNot('.', b.LitI("sleep(")))
	b.RuleFlag(fSemiCmd, b.GuardNotEntitySemicolon(b.LitI(";cat")))

	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer prog.Close()

	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	// Case 1: Benign time.sleep(1) -> Rule 1 vetoed, GuardPrevNot suppressed, sibling Rule 2 still counts!
	if _, err := prog.ScanStream([]byte("time.sleep(1); &quot;cat"), 0, ragel.StreamOptions{}, sc); err != nil {
		t.Fatal(err)
	}
	if sc.HasFlag(fSQLSleep) || sc.HasFlag(fGuardSleep) || sc.HasFlag(fSemiCmd) {
		t.Fatalf("expected vetoes/guards on benign input: sql=%v guard=%v semi=%v",
			sc.HasFlag(fSQLSleep), sc.HasFlag(fGuardSleep), sc.HasFlag(fSemiCmd))
	}
	if sc.Slot(sAllSleepCalls) != 1 {
		t.Fatalf("expected sibling RuleCount == 1 despite Rule 1 Veto(), got %d", sc.Slot(sAllSleepCalls))
	}

	// Case 2: SQLi sleep(15) + command injection ;cat
	if _, err := prog.ScanStream([]byte("1' OR sleep(15);cat"), 0, ragel.StreamOptions{}, sc); err != nil {
		t.Fatal(err)
	}
	if !sc.HasFlag(fSQLSleep) || !sc.HasFlag(fGuardSleep) || !sc.HasFlag(fSemiCmd) {
		t.Fatalf("expected malicious flags to fire: sql=%v guard=%v semi=%v",
			sc.HasFlag(fSQLSleep), sc.HasFlag(fGuardSleep), sc.HasFlag(fSemiCmd))
	}
	if sc.Slot(sLookaheadLen) != 2 {
		t.Fatalf("expected 2 lookahead digit bytes, got %d", sc.Slot(sLookaheadLen))
	}
}

func TestStreamNestedSubMachinesFCallFRetFGotoFHold(t *testing.T) {
	b := ragel.NewBuilder()
	mStr := b.DefineMachine("string_lit")
	mInterp := b.DefineMachine("interp")
	mComment := b.DefineMachine("comment")

	fInterpClosed := b.Flag("interp_closed")
	fStrClosed := b.Flag("str_closed")
	fOuterSemi := b.Flag("outer_semi")
	fEOF := b.Flag("eof_called")
	sMainBytes := b.Slot("main_bytes")
	sMaxDepth := b.Slot("max_call_depth")

	recordDepth := func(ctx *ragel.ActionCtx) {
		ctx.SetSlotMax(sMaxDepth, int32(ctx.CallDepth()))
	}

	b.InMachine(ragel.MachineMain, func(mb *ragel.MachineBuilder) {
		mb.OnAnyByte(func(ctx *ragel.ActionCtx) {
			ctx.AddSlot(sMainBytes, 1)
		})
		mb.OnMatch(b.Lit(`"`), func(ctx *ragel.ActionCtx) {
			ctx.FCall(mStr)
		})
		mb.RuleFlag(fOuterSemi, b.Lit(";"))
		mb.OnEOF(func(ctx *ragel.ActionCtx) {
			ctx.SetFlag(fEOF)
		})
	})

	b.InMachine(mStr, func(mb *ragel.MachineBuilder) {
		mb.OnAnyByte(recordDepth)
		mb.OnMatch(b.Lit("${"), func(ctx *ragel.ActionCtx) {
			ctx.FCall(mInterp)
		})
		mb.OnMatch(b.Lit(`"`), func(ctx *ragel.ActionCtx) {
			ctx.SetFlag(fStrClosed)
			ctx.FRet()
		})
		// Trigger FRet + FHold on ';' so MachineMain re-consumes ';' immediately
		mb.OnMatch(b.Lit(";"), func(ctx *ragel.ActionCtx) {
			ctx.FRet()
			ctx.FHold()
		})
	})

	b.InMachine(mInterp, func(mb *ragel.MachineBuilder) {
		mb.OnAnyByte(recordDepth)
		mb.OnMatch(b.Lit("/*"), func(ctx *ragel.ActionCtx) {
			ctx.FCall(mComment)
		})
		mb.OnMatch(b.Lit("}"), func(ctx *ragel.ActionCtx) {
			ctx.SetFlag(fInterpClosed)
			ctx.FRet()
		})
	})

	b.InMachine(mComment, func(mb *ragel.MachineBuilder) {
		mb.OnAnyByte(recordDepth)
		mb.OnMatch(b.Lit("*/"), func(ctx *ragel.ActionCtx) {
			ctx.FRet()
		})
	})

	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer prog.Close()

	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	// 3-level nesting (main -> mStr -> mInterp -> mComment -> mInterp -> mStr -> main)
	// plus FHold re-consuming ';' in main after unclosed quote triggers FRet
	input := []byte(`abc"hi ${x /* nested */ + 1}"end;next"unclosed;done`)
	if _, err := prog.ScanStream(input, 0, ragel.StreamOptions{}, sc); err != nil {
		t.Fatalf("ScanStream: %v", err)
	}
	if !sc.HasFlag(fInterpClosed) || !sc.HasFlag(fStrClosed) || !sc.HasFlag(fOuterSemi) || !sc.HasFlag(fEOF) {
		t.Fatalf("missing sub-machine flags: interp=%v str=%v semi=%v eof=%v",
			sc.HasFlag(fInterpClosed), sc.HasFlag(fStrClosed), sc.HasFlag(fOuterSemi), sc.HasFlag(fEOF))
	}
	if sc.Slot(sMaxDepth) != 3 {
		t.Fatalf("expected 3-level nested CallDepth=3, got %d", sc.Slot(sMaxDepth))
	}
	if sc.Slot(sMainBytes) >= int32(len(input)) || sc.Slot(sMainBytes) < 10 {
		t.Fatalf("unexpected mainBytes=%d out of %d", sc.Slot(sMainBytes), len(input))
	}
}

func TestStreamMultiLayerInlineDecodeLookaheadAndBase64(t *testing.T) {
	prevPfx, _ := ragel.Base64PriorityPrefix()
	ragel.SetBase64PriorityPrefix([3]byte{'e', 'y', 'J'})
	defer ragel.SetBase64PriorityPrefix(prevPfx)

	b := ragel.NewBuilder()
	fXSS := b.Flag("xss_decoded")
	fTraversal := b.Flag("traversal")
	fSQLi := b.Flag("sqli_plus")
	fB64Eval := b.Flag("b64_eval")
	fJWTNone := b.Flag("jwt_none")
	fLookaheadAlert := b.Flag("la_alert")

	b.RuleFlag(fXSS, b.LitI("<svg"))
	b.RuleFlag(fTraversal, b.Lit("../etc/passwd"))
	b.RuleFlag(fSQLi, b.LitI("union select"))
	b.RuleFlag(fB64Eval, b.LitI("eval(_get"))
	b.RuleFlag(fJWTNone, b.LitI(`"alg":"none"`))
	b.OnMatch(b.Re(`on[a-z]{3,12}=`, minirehs.FlagCaseless), func(ctx *ragel.ActionCtx) {
		if ctx.Track() == ragel.TrackDecoded && bytes.HasPrefix(ctx.Lookahead(16), []byte("alert(1)")) {
			ctx.SetFlag(fLookaheadAlert)
		}
	})

	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer prog.Close()

	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	opts := ragel.StreamOptions{
		EnableInlineDecode: true,
		EnableBase64Peek:   true,
	}

	// 1. Multi-layer URL + HTML entity XSS with lookahead inside TrackDecoded
	xss := []byte("%253csvg%2520onload%253d&#97;lert(1)%253e")
	if _, err := prog.ScanStream(xss, 0, opts, sc); err != nil {
		t.Fatal(err)
	}
	if !sc.Stats.HasDecoded || sc.Stats.NestedLayers < 2 {
		t.Fatalf("expected multi-layer decode, got HasDecoded=%v layers=%d", sc.Stats.HasDecoded, sc.Stats.NestedLayers)
	}
	if string(sc.NormBytes()) != "<svg onload=alert(1)>" {
		t.Fatalf("decoded = %q, want %q", sc.NormBytes(), "<svg onload=alert(1)>")
	}
	if !sc.TrackHasFlag(ragel.TrackDecoded, fXSS) || !sc.TrackHasFlag(ragel.TrackDecoded, fLookaheadAlert) {
		t.Fatalf("TrackDecoded flags missing: xss=%v la=%v",
			sc.TrackHasFlag(ragel.TrackDecoded, fXSS), sc.TrackHasFlag(ragel.TrackDecoded, fLookaheadAlert))
	}
	rf, rt := sc.NormRawRange(0, 4) // "<svg" -> "%253csvg"
	if rf != 0 || rt < 4 {
		t.Fatalf("NormRawRange(0,4) = (%d,%d), want (0,>=4)", rf, rt)
	}

	// 2. Hex-literal traversal 0x2e0x2e0x2fetc/passwd
	if _, err := prog.ScanStream([]byte("file=0x2e0x2e0x2fetc/passwd"), 0, opts, sc); err != nil {
		t.Fatal(err)
	}
	if string(sc.NormBytes()) != "file=../etc/passwd" || !sc.TrackHasFlag(ragel.TrackDecoded, fTraversal) {
		t.Fatalf("0x2e traversal decode failed: %q flag=%v", sc.NormBytes(), sc.TrackHasFlag(ragel.TrackDecoded, fTraversal))
	}

	// 3. Query '+' converted before %XX trigger
	if _, err := prog.ScanStream([]byte("q=1+union+select+%27a%27"), 0, opts, sc); err != nil {
		t.Fatal(err)
	}
	if string(sc.NormBytes()) != "q=1 union select 'a'" || !sc.TrackHasFlag(ragel.TrackDecoded, fSQLi) {
		t.Fatalf("query-plus decode failed: %q flag=%v", sc.NormBytes(), sc.TrackHasFlag(ragel.TrackDecoded, fSQLi))
	}

	// 4. Base64 + JWT extraction into TrackBase64 (ZXZhbChfR0VUWzBdKQ== == "eval(_GET[0])", eyJhbGciOiJub25lIn0 == `{"alg":"none"}`)
	if _, err := prog.ScanStream([]byte(`auth=eyJhbGciOiJub25lIn0.e30.sig&cmd=ZXZhbChfR0VUWzBdKQ==`), 0, opts, sc); err != nil {
		t.Fatal(err)
	}
	if !sc.TrackHasFlag(ragel.TrackBase64, fJWTNone) || !sc.TrackHasFlag(ragel.TrackBase64, fB64Eval) {
		t.Fatalf("Base64/JWT decode missed flags: b64=%q jwt=%v eval=%v",
			sc.B64Bytes(), sc.TrackHasFlag(ragel.TrackBase64, fJWTNone), sc.TrackHasFlag(ragel.TrackBase64, fB64Eval))
	}
}

func refNgramSketch12(buf []byte) [12]float32 {
	var dst [12]float32
	n := len(buf)
	if n == 0 {
		return dst
	}
	lower := func(b byte) byte {
		if b >= 'A' && b <= 'Z' {
			return b + ('a' - 'A')
		}
		return b
	}
	if n < 3 {
		h := uint64(0x9e3779b97f4a7c15)
		for i := 0; i < n; i++ {
			h = (h ^ uint64(lower(buf[i]))) * 0xbf58476d1ce4e5b9
		}
		b := int(h % 12)
		if (h>>4)&1 == 0 {
			dst[b] = 1.0
		} else {
			dst[b] = -1.0
		}
		return dst
	}
	for i := 0; i+2 < n; i++ {
		g3 := (uint64(lower(buf[i])) << 16) | (uint64(lower(buf[i+1])) << 8) | uint64(lower(buf[i+2]))
		h := (g3 ^ 0x517cc1b727220a95) * 0xbf58476d1ce4e5b9
		h ^= h >> 27
		h *= 0x94d049bb133111eb
		h ^= h >> 31
		b := int(h % 12)
		if (h>>5)&1 == 0 {
			dst[b] += 1.0
		} else {
			dst[b] -= 1.0
		}
		if i+3 < n {
			g4 := (g3 << 8) | uint64(lower(buf[i+3]))
			h4 := (g4 ^ 0x9e3779b97f4a7c15) * 0x94d049bb133111eb
			h4 ^= h4 >> 29
			b4 := int(h4 % 12)
			if (h4>>6)&1 == 0 {
				dst[b4] += 0.75
			} else {
				dst[b4] -= 0.75
			}
		}
	}
	var sq float64
	for _, x := range dst {
		sq += float64(x * x)
	}
	if sq > 1e-12 {
		inv := float32(1.0 / math.Sqrt(sq))
		for i := range dst {
			dst[i] *= inv
		}
	}
	return dst
}

func TestStreamUTF8DFAAndSketch12AndWindowEntropy(t *testing.T) {
	b := ragel.NewBuilder()
	b.RuleFlag(b.Flag("nop"), b.Lit("nomatchtoken"))
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	var roleLUT [256]uint8
	for i := range roleLUT {
		c := byte(i)
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80:
			roleLUT[i] = 1
		case c >= '0' && c <= '9':
			roleLUT[i] = 2
		case c == ' ':
			roleLUT[i] = 3
		default:
			roleLUT[i] = 4
		}
	}
	opts := ragel.StreamOptions{
		CollectMorphology:   true,
		RoleLUT:             &roleLUT,
		EnableWindowEntropy: true,
		EnableSketch12:      true,
	}

	samples := [][]byte{
		[]byte(""),
		[]byte("a"),
		[]byte("AB"),
		[]byte("abc"),
		[]byte("Hello, 世界 🌍! SELECT 1234567890 aaaaaaaaaaaaaaaaaaaaaaaa xyz123!@#"),
		{0xc0, 0xaf, 'e', 't', 'c'}, // invalid overlong UTF-8
		{0xed, 0xa0, 0x80},          // invalid UTF-16 surrogate
		{0xe4, 0xb8},                // truncated 3-byte UTF-8
	}
	for si, smp := range samples {
		if _, err := prog.ScanStream(smp, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		wantUTF8 := utf8.Valid(smp)
		if sc.Stats.ValidUTF8 != wantUTF8 {
			t.Fatalf("sample %d ValidUTF8=%v, want %v", si, sc.Stats.ValidUTF8, wantUTF8)
		}
		wantSk := refNgramSketch12(smp)
		for d := 0; d < 12; d++ {
			if math.Abs(float64(sc.Stats.RawSketch12[d]-wantSk[d])) > 1e-6 {
				t.Fatalf("sample %d sketch[%d]=%f, want %f", si, d, sc.Stats.RawSketch12[d], wantSk[d])
			}
		}
	}

	// Verify window entropy detects sharp entropy jump inside a >=48B input
	jumpBuf := append(bytes.Repeat([]byte("a"), 32), []byte("X9!zQ#2wL7$mK8@pR5^vT3&nJ6*")...)
	if _, err := prog.ScanStream(jumpBuf, 0, opts, sc); err != nil {
		t.Fatal(err)
	}
	if !sc.Stats.HasWinEntropy || sc.Stats.MaxWinEntropy-sc.Stats.MinWinEntropy < 2.0 {
		t.Fatalf("expected sharp entropy jump, got has=%v min=%.2f max=%.2f",
			sc.Stats.HasWinEntropy, sc.Stats.MinWinEntropy, sc.Stats.MaxWinEntropy)
	}
}

func TestStreamScanZeroAllocations(t *testing.T) {
	b := ragel.NewBuilder()
	fEvt := b.Flag("evt")
	b.GateToggle(ragel.CtxMarkdownFence, b.AnyLit("```", "~~~"))
	b.Chain("xss", 1, ragel.Step(b.LitI("<svg")), ragel.Gap(24), ragel.Step(b.Mark(fEvt, b.Re(`on[a-z]{3,12}=`, minirehs.FlagCaseless))))
	b.Chain("sqli", 2, ragel.Step(b.LitI("union")), ragel.Gap(16), ragel.Step(b.LitI("select")))

	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	var roleLUT [256]uint8
	opts := ragel.StreamOptions{
		EnableInlineDecode:  true,
		EnableBase64Peek:    true,
		CollectMorphology:   true,
		RoleLUT:             &roleLUT,
		EnableWindowEntropy: true,
		EnableSketch12:      true,
	}

	cleanInput := []byte(`{"user":"alice","action":"update_profile","tags":["go","security","fast"],"notes":"Normal application JSON body without exploits"}`)
	obfInput := []byte(`q=%253csvg%2520onload%253dalert(1)%253e&tok=eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ==`)

	for name, inp := range map[string][]byte{"clean": cleanInput, "obf_b64": obfInput} {
		allocs := testing.AllocsPerRun(200, func() {
			if _, err := prog.ScanStream(inp, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("%s ScanStream allocated %.2f allocs/op, want strictly 0", name, allocs)
		}
	}
}

func TestStreamBinaryMagicLiteral(t *testing.T) {
	b := ragel.NewBuilder()
	fJava := b.Flag("java_ser_magic")
	b.RuleFlag(fJava, b.Lit("\xac\xed\x00\x05"))

	prog, err := b.Compile(minirehs.WithMinLiteralLen(3))
	if err != nil {
		t.Fatalf("Compile failed for binary literal: %v", err)
	}
	defer prog.Close()
	if info := prog.Info(); info.NumAlwaysOn != 0 {
		t.Fatalf("NumAlwaysOn = %d, want 0", info.NumAlwaysOn)
	}

	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	// 1. Raw binary magic bytes
	rawInput := []byte("prefix\xac\xed\x00\x05\x73\x72\x00\x04Test")
	if _, err := prog.ScanStream(rawInput, 0, ragel.StreamOptions{}, sc); err != nil {
		t.Fatal(err)
	}
	if !sc.TrackHasFlag(ragel.TrackRaw, fJava) || !sc.HasFlag(fJava) {
		t.Fatalf("expected java_ser_magic flag on raw binary input")
	}

	// 2. Base64-encoded Java serialized object ("rO0ABXNy..." -> AC ED 00 05 73 72...)
	b64Input := []byte("data=rO0ABXNyABR0ZXN0LlNlcmkAAAAAAAACAAB4cA==")
	if _, err := prog.ScanStream(b64Input, 0, ragel.StreamOptions{EnableBase64Peek: true}, sc); err != nil {
		t.Fatal(err)
	}
	if !sc.TrackHasFlag(ragel.TrackBase64, fJava) || !sc.HasFlag(fJava) {
		t.Fatalf("expected java_ser_magic flag on TrackBase64 input")
	}
}

func TestStreamMultiStageShortStripFlags(t *testing.T) {
	b := ragel.NewBuilder()
	fPasswd := b.Flag("etc_passwd")
	b.RuleFlag(fPasswd, b.Lit("/etc/passwd"))

	prog, err := b.Compile(minirehs.WithMinLiteralLen(3))
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	defer prog.Close()

	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	opts := ragel.StreamOptions{EnableInlineDecode: true}
	input := []byte("%3B%20c%5C%5Ca%5C%5Ct%20%5C%5C%2F%5C%5Ce%5C%5Ct%5C%5Cc%2F%5C%5Cp%5C%5Ca%5C%5Cs%5C%5Csw%5C%5Cd")
	if _, err := prog.ScanStream(input, 0, opts, sc); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(sc.NormBytes(), []byte("; cat /etc/passwd")) {
		t.Fatalf("NormBytes() = %q, want substring \"; cat /etc/passwd\"", sc.NormBytes())
	}
	if !sc.TrackHasFlag(ragel.TrackDecoded, fPasswd) {
		t.Fatalf("expected TrackDecoded to have flag etc_passwd")
	}

	allocs := testing.AllocsPerRun(50, func() {
		if _, err := prog.ScanStream(input, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("ScanStream allocated %.2f allocs/op, want 0", allocs)
	}
}

type countColonTrackState struct {
	colons int32
	eofSaw bool
	rCol   ragel.RegID
	fMulti ragel.FlagID
}

func (s *countColonTrackState) Reset() {
	s.colons = 0
	s.eofSaw = false
}

func (s *countColonTrackState) Step(ctx *ragel.ActionCtx, b byte) bool {
	if ctx.CurrentByte() != b {
		return false
	}
	if b == ':' {
		s.colons++
		ctx.SetReg(s.rCol, s.colons)
		if s.colons >= 2 {
			ctx.SetFlag(s.fMulti)
		}
	}
	return true
}

func (s *countColonTrackState) OnEOF(ctx *ragel.ActionCtx) {
	s.eofSaw = true
	if s.colons > 0 {
		ctx.AddSlot(0, s.colons)
	}
}

func TestStreamDeclarativeMergedTrieProductDFAAndTrackState(t *testing.T) {
	var (
		fRawPrefix, fTrimPrefix, fExactNull, fExactFalse        ragel.FlagID
		fLineStrict, fLineIndent, fTrimSemi, fTrimSemiID        ragel.FlagID
		fPrevInSet, fNextInSet, fPrevBound, fNextBound, fNextNx ragel.FlagID
		fPureDigits, fBearerTok, fSubMultiColons, fOnPrefHit    ragel.FlagID
		fOnLineHit, fDFAEOFAction                               ragel.FlagID
		sMainScore                                              ragel.SlotID
		rColCount, rDigitsLen                                   ragel.RegID
		dfaDigits, dfaBearer                                    ragel.DFAID
		subColons                                               ragel.SubMachineID
	)

	modPrefix := ragel.ModuleFunc{
		ModuleName: "prefixes",
		Build: func(b *ragel.Builder) {
			sMainScore = b.Slot("score")
			fRawPrefix = b.Flag("raw_pref")
			fTrimPrefix = b.Flag("trim_pref")
			fExactNull = b.Flag("exact_null")
			fExactFalse = b.Flag("exact_false")
			fLineStrict = b.Flag("line_strict")
			fLineIndent = b.Flag("line_indent")
			fTrimSemi = b.Flag("trim_semi")
			fTrimSemiID = b.Flag("trim_semi_id")
			fOnPrefHit = b.Flag("on_pref")
			fOnLineHit = b.Flag("on_line")

			b.PrefixFlag(ragel.PrefixSOI, false, fRawPrefix, "GET ")
			b.PrefixFlag(ragel.PrefixTrimSOI, true, fTrimPrefix, "http://", "https://", "null")
			b.ExactTrimFlag(true, fExactNull, "null")
			b.ExactTrimFlag(true, fExactFalse, "false")
			b.OnPrefix(ragel.PrefixTrimSOI, true, func(ctx *ragel.ActionCtx) {
				ctx.SetFlag(fOnPrefHit)
			}, "https://")
			b.LinePrefixFlag(false, false, fLineStrict, "ERR:")
			b.LinePrefixFlag(true, true, fLineIndent, "select ")
			b.OnLinePrefix(true, false, func(ctx *ragel.ActionCtx) {
				ctx.SetFlag(fOnLineHit)
			}, "WARN:")
			b.TrimSuffixFlag(false, fTrimSemi, ";")
			b.TrimSuffixFlag(true, fTrimSemiID, "; id")
		},
	}

	modGuards := ragel.ModuleFunc{
		ModuleName: "guards",
		Build: func(b *ragel.Builder) {
			fPrevInSet = b.Flag("prev_in_set")
			fNextInSet = b.Flag("next_in_set")
			fPrevBound = b.Flag("prev_bound")
			fNextBound = b.Flag("next_bound")
			fNextNx = b.Flag("next_not_x")

			delimMask := ragel.BuildByteSetMask(" \t,;")
			b.RuleFlag(fPrevInSet, b.GuardPrevInSet(delimMask, b.Lit("tok1")))
			b.RuleFlag(fNextInSet, b.GuardNextInSet(delimMask, b.Lit("tok2")))
			b.RuleFlag(fPrevBound, b.GuardPrevBoundary(delimMask, b.Lit("tok3")))
			b.RuleFlag(fNextBound, b.GuardNextBoundary(delimMask, b.Lit("tok4")))
			b.RuleFlag(fNextNx, b.GuardNextNot('x', b.Lit("tok5")))
		},
	}

	modDFAs := ragel.ModuleFunc{
		ModuleName: "dfas_and_subs",
		Build: func(b *ragel.Builder) {
			fPureDigits = b.Flag("pure_digits")
			fBearerTok = b.Flag("bearer_tok")
			fSubMultiColons = b.Flag("sub_colons")
			fDFAEOFAction = b.Flag("dfa_eof_action")
			rColCount = b.Reg("colons")
			rDigitsLen = b.Reg("digits_len")

			// Pure autoStart ParallelDFA -> compiled into product DFA with deadState pruning
			dfaDigits = b.DefineParallelDFA("digits_only", true, func(d *ragel.ParallelDFABuilder) {
				sLeadWS := d.Start()
				sInNum := d.NewState("in_num")
				sTrailWS := d.NewState("trail_ws")
				d.OnSet(sLeadWS, " \t\r\n", sLeadWS)
				d.OnRange(sLeadWS, '0', '9', sInNum, ragel.EffectAddReg(rDigitsLen, 1))
				d.OnRange(sInNum, '0', '9', sInNum, ragel.EffectAddReg(rDigitsLen, 1))
				d.OnSet(sInNum, " \t\r\n", sTrailWS)
				d.OnSet(sTrailWS, " \t\r\n", sTrailWS)
				d.EOFSetFlag(sInNum, fPureDigits)
				d.EOFSetFlag(sTrailWS, fPureDigits)
			})

			// Dormant ParallelDFA woken by OnMatch("bearer "), self-parks on space
			dfaBearer = b.DefineParallelDFA("bearer", false, func(d *ragel.ParallelDFABuilder) {
				sTok := d.Start()
				sDone := d.NewState("done")
				d.OnRange(sTok, 'A', 'Z', sTok, ragel.EffectAddSlot(sMainScore, 1))
				d.OnRange(sTok, 'a', 'z', sTok, ragel.EffectAddSlot(sMainScore, 1))
				d.OnRange(sTok, '0', '9', sTok, ragel.EffectAddSlot(sMainScore, 1))
				d.OnByte(sTok, '.', sTok, ragel.EffectAddSlot(sMainScore, 1))
				d.OnByte(sTok, ' ', sDone, ragel.EffectSetFlag(fBearerTok), ragel.EffectPark())
				d.EOFSetFlag(sTok, fBearerTok)
				d.EOFAction(sDone, func(ctx *ragel.ActionCtx) {
					ctx.SetFlag(fDFAEOFAction)
				})
			})
			b.OnMatch(b.LitI("bearer "), func(ctx *ragel.ActionCtx) {
				ctx.EnterDFA(dfaBearer)
			})

			subColons = b.RegisterTrackState("colon_counter", true, func() ragel.TrackState {
				return &countColonTrackState{rCol: rColCount, fMulti: fSubMultiColons}
			})
		},
	}

	prog, err := ragel.CompileMerged(modPrefix, modGuards, modDFAs)
	if err != nil {
		t.Fatalf("CompileMerged failed: %v", err)
	}
	defer prog.Close()
	if mods := prog.Modules(); len(mods) != 3 || mods[0] != "prefixes" || mods[2] != "dfas_and_subs" {
		t.Fatalf("unexpected modules: %#v", mods)
	}
	if prog.NumParallelDFAs() != 2 || prog.NumSubMachines() != 1 || prog.NumRegs() != 2 {
		t.Fatalf("unexpected metadata: dfas=%d subs=%d regs=%d", prog.NumParallelDFAs(), prog.NumSubMachines(), prog.NumRegs())
	}

	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	// Case 1: Product DFA pure digits + ExactTrim("  NuLl \n")
	if _, err := prog.ScanStream([]byte("  NuLl \n"), 0, ragel.StreamOptions{}, sc); err != nil {
		t.Fatal(err)
	}
	if !sc.HasFlag(fExactNull) || sc.HasFlag(fExactFalse) || !sc.HasFlag(fTrimPrefix) || sc.HasFlag(fRawPrefix) {
		t.Fatalf("unexpected exactTrim flags: null=%v false=%v trimPref=%v rawPref=%v",
			sc.HasFlag(fExactNull), sc.HasFlag(fExactFalse), sc.HasFlag(fTrimPrefix), sc.HasFlag(fRawPrefix))
	}
	if sc.Stats.RawTrim.TrimLen != 4 || sc.Stats.RawTrim.LeadWS != 2 || sc.Stats.RawTrim.TrailWS != 2 || sc.Stats.RawTrim.FirstByte != 'N' || sc.Stats.RawTrim.LastByte != 'l' {
		t.Fatalf("unexpected RawTrim: %+v", sc.Stats.RawTrim)
	}

	if _, err := prog.ScanStream([]byte("  NuLl byte\n"), 0, ragel.StreamOptions{}, sc); err != nil {
		t.Fatal(err)
	}
	if sc.HasFlag(fExactNull) || !sc.HasFlag(fTrimPrefix) {
		t.Fatalf("ExactTrimFlag must clear when non-WS follows")
	}

	if _, err := prog.ScanStream([]byte("  \t12345  \n"), 0, ragel.StreamOptions{}, sc); err != nil {
		t.Fatal(err)
	}
	if !sc.HasFlag(fPureDigits) || sc.Reg(rDigitsLen) != 5 {
		t.Fatalf("expected pure_digits=true digits_len=5, got flag=%v reg=%d", sc.HasFlag(fPureDigits), sc.Reg(rDigitsLen))
	}
	if st := sc.TrackDFAState(ragel.TrackRaw, dfaDigits); st == ragel.DeadDFAState {
		t.Fatalf("expected non-dead final state for pure digits, got DeadDFAState")
	}

	// Case 2: Raw prefix + LinePrefix (strict/indent) + TrimSuffix (including "; ID") + dormant DFA + guards + RawTrim
	inp2 := []byte("GET /p\nERR:one\r\n   SeLeCt 1\n  WARN:w\n  ; iD  \t\n")
	if _, err := prog.ScanStream(inp2, 0, ragel.StreamOptions{}, sc); err != nil {
		t.Fatal(err)
	}
	if !sc.HasFlag(fRawPrefix) || !sc.HasFlag(fLineStrict) || !sc.HasFlag(fLineIndent) || !sc.HasFlag(fOnLineHit) || !sc.HasFlag(fTrimSemiID) || sc.HasFlag(fTrimSemi) {
		t.Fatalf("case 2 flags failed: rawP=%v strict=%v indent=%v onLine=%v semiID=%v semi=%v",
			sc.HasFlag(fRawPrefix), sc.HasFlag(fLineStrict), sc.HasFlag(fLineIndent), sc.HasFlag(fOnLineHit), sc.HasFlag(fTrimSemiID), sc.HasFlag(fTrimSemi))
	}
	if sc.HasFlag(fPureDigits) {
		t.Fatalf("unexpected fPureDigits on inp2")
	}
	if sc.TrackReg(ragel.TrackRaw, rColCount) != 2 || !sc.HasFlag(fSubMultiColons) {
		t.Fatalf("expected 2 colons in TrackState, got reg=%d flag=%v", sc.TrackReg(ragel.TrackRaw, rColCount), sc.HasFlag(fSubMultiColons))
	}

	// Verify TrimSuffix does NOT survive if followed by non-WS
	if _, err := prog.ScanStream([]byte("foo; id bar"), 0, ragel.StreamOptions{}, sc); err != nil {
		t.Fatal(err)
	}
	if sc.HasFlag(fTrimSemiID) || sc.HasFlag(fTrimSemi) {
		t.Fatalf("TrimSuffixFlag must reset when non-WS follows")
	}

	// Case 3: Inline decoding + dormant Bearer DFA + TrackState on TrackDecoded + Norm* stats + NormTrim
	enc := []byte("%20https://a:b:c%20%2F%20Bearer%20Abc123.xyz%20tail%20")
	opts := ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}
	if _, err := prog.ScanStream(enc, 0, opts, sc); err != nil {
		t.Fatal(err)
	}
	if !sc.Stats.HasDecoded {
		t.Fatalf("expected HasDecoded=true")
	}
	if !sc.TrackHasFlag(ragel.TrackDecoded, fTrimPrefix) || !sc.TrackHasFlag(ragel.TrackDecoded, fOnPrefHit) ||
		!sc.TrackHasFlag(ragel.TrackDecoded, fBearerTok) || !sc.TrackHasFlag(ragel.TrackDecoded, fDFAEOFAction) ||
		!sc.TrackHasFlag(ragel.TrackDecoded, fSubMultiColons) {
		t.Fatalf("TrackDecoded flags failed: trimP=%v onP=%v bearer=%v eofAct=%v colons=%v",
			sc.TrackHasFlag(ragel.TrackDecoded, fTrimPrefix),
			sc.TrackHasFlag(ragel.TrackDecoded, fOnPrefHit),
			sc.TrackHasFlag(ragel.TrackDecoded, fBearerTok),
			sc.TrackHasFlag(ragel.TrackDecoded, fDFAEOFAction),
			sc.TrackHasFlag(ragel.TrackDecoded, fSubMultiColons))
	}
	if sub := sc.TrackSubState(ragel.TrackDecoded, subColons); sub == nil {
		t.Fatalf("expected non-nil TrackSubState on TrackDecoded")
	}
	if sc.Stats.NormTrim.TrimLen == 0 || sc.Stats.NormTrim.FirstByte != 'h' || sc.Stats.NormTrim.LastByte != 'l' || sc.Stats.NormSlashes != 3 || !sc.Stats.NormValidUTF8 {
		t.Fatalf("unexpected NormTrim/Norm stats: trim=%+v slashes=%d utf8=%v blanks=%d",
			sc.Stats.NormTrim, sc.Stats.NormSlashes, sc.Stats.NormValidUTF8, sc.Stats.NormBlanks)
	}

	// Case 4: Set & boundary guards + NextNot guard
	if _, err := prog.ScanStream([]byte("tok3,tok1,tok2;tok4 tok5"), 0, ragel.StreamOptions{}, sc); err != nil {
		t.Fatal(err)
	}
	if !sc.HasFlag(fPrevInSet) || !sc.HasFlag(fNextInSet) || !sc.HasFlag(fPrevBound) || !sc.HasFlag(fNextBound) || !sc.HasFlag(fNextNx) {
		t.Fatalf("set/boundary guard flags missing: pIn=%v nIn=%v pBnd=%v nBnd=%v nNx=%v",
			sc.HasFlag(fPrevInSet), sc.HasFlag(fNextInSet), sc.HasFlag(fPrevBound), sc.HasFlag(fNextBound), sc.HasFlag(fNextNx))
	}
	if _, err := prog.ScanStream([]byte("tok1ztok2z tok3z tok4z tok5x"), 0, ragel.StreamOptions{}, sc); err != nil {
		t.Fatal(err)
	}
	if sc.HasFlag(fPrevInSet) || sc.HasFlag(fNextInSet) || sc.HasFlag(fNextBound) || sc.HasFlag(fNextNx) {
		t.Fatalf("expected guard negative checks to block flags: pIn=%v nIn=%v nBnd=%v nNx=%v",
			sc.HasFlag(fPrevInSet), sc.HasFlag(fNextInSet), sc.HasFlag(fNextBound), sc.HasFlag(fNextNx))
	}

	// Case 5: Strictly 0 heap allocations with all merged features active
	allocs := testing.AllocsPerRun(100, func() {
		if _, err := prog.ScanStream(enc, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("merged ScanStream allocated %.2f allocs/op, want 0", allocs)
	}
}
