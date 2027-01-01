package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

// TestH1ProductDyingSplitAndSourceMaskPrune verifies that packing separates
// non-dying flags-only DFAs from dying auto-start DFAs, computes exact
// compile-time kill/entry/effect masks, and preserves 100% parity between
// FlowActionPlan (closedNative + source.Mask pruning) and ScanStream.
func TestH1ProductDyingSplitAndSourceMaskPrune(t *testing.T) {
	b := NewBuilder()
	fBarrier := b.Flag("barrier")
	fDyingA := b.Flag("dying_a")
	fDyingB := b.Flag("dying_b")
	fAlive := b.Flag("alive_struct")
	fLit := b.Flag("lit_hit")
	rBarrier := b.Reg("r_barrier")

	// Barrier (!flagsOnly, dying): writes a register on byte 0 when uppercase.
	b.DefineParallelDFA("barrier_dfa", true, func(d *ParallelDFABuilder) {
		s0 := d.Start()
		d.OnSet(s0, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", DeadDFAState, EffectSetFlag(fBarrier), EffectSetReg(rBarrier, 1))
		d.OnDefault(s0, DeadDFAState)
	})

	// Non-dying flags-only DFA placed before dying EOF-only DFAs (mirrors real layout).
	b.DefineParallelDFA("alive_struct_dfa", true, func(d *ParallelDFABuilder) {
		s0 := d.Start()
		sOpen := d.NewState("open")
		sBody := d.NewState("body")
		d.OnByte(s0, '[', sOpen)
		d.OnByte(s0, '<', sOpen)
		d.OnDefault(s0, s0)
		d.OnSet(sOpen, "abcdefghijklmnopqrstuvwxyz", sBody)
		d.OnByte(sOpen, '[', sOpen)
		d.OnByte(sOpen, '<', sOpen)
		d.OnDefault(sOpen, s0)
		d.OnSet(sBody, "abcdefghijklmnopqrstuvwxyz", sBody)
		d.OnSet(sBody, "./", s0, EffectSetFlag(fAlive))
		d.OnByte(sBody, '[', sOpen)
		d.OnByte(sBody, '<', sOpen)
		d.OnDefault(sBody, s0)
	})

	// Dying EOF-only DFAs.
	b.DefineParallelDFA("dying_digits", true, func(d *ParallelDFABuilder) {
		s0 := d.Start()
		s1 := d.NewState("dig")
		d.OnSet(s0, "0123456789", s1)
		d.OnDefault(s0, DeadDFAState)
		d.OnSet(s1, "0123456789", s1)
		d.OnDefault(s1, DeadDFAState)
		d.OnEOFState(s1, EffectSetFlag(fDyingA))
	})
	b.DefineParallelDFA("dying_alpha", true, func(d *ParallelDFABuilder) {
		s0 := d.Start()
		s1 := d.NewState("alp")
		d.OnSet(s0, "abcdefghijklmnopqrstuvwxyz", s1)
		d.OnDefault(s0, DeadDFAState)
		d.OnSet(s1, "abcdefghijklmnopqrstuvwxyz", s1)
		d.OnDefault(s1, DeadDFAState)
		d.OnEOFState(s1, EffectSetFlag(fDyingB))
	})

	b.RuleFlag(fLit, b.LitI("select"))

	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if len(prog.prodDFAs) < 2 {
		t.Fatalf("expected dying + non-dying split products, got %d", len(prog.prodDFAs))
	}
	lastProd := prog.prodDFAs[len(prog.prodDFAs)-1]
	if !lastProd.noEffectPrunable {
		t.Fatalf("expected trailing non-dying product to be noEffectPrunable")
	}
	if prog.prodDFAs[0].deadState == uint16(DeadDFAState) {
		t.Fatalf("expected leading dying product to have a finite deadState")
	}

	var lut [256]byte
	for i := range lut {
		lut[i] = byte(i % 6)
	}
	opts := StreamOptions{
		EnableInlineDecode: true,
		CollectMorphology:  true,
		EnableSketch12:     true,
		EnableBase64Peek:   true,
		RoleLUT:            &lut,
		MinC99Bytes:        5,
	}
	actPlan, err := CompileFlowActions(prog, FlowActionSpec{
		Options:          opts,
		MaxBytes:         8192,
		HistogramEntropy: true,
		FilterEOF:        true,
	})
	if err != nil {
		t.Fatalf("CompileFlowActions: %v", err)
	}
	gramPlan, err := CompileSchema(Schema{Surface: &SurfaceSpec{}})
	if err != nil {
		t.Fatalf("CompileSchema: %v", err)
	}
	m := MustCompileMachine(MachineSpec{
		Start:    "s",
		States:   States{"s": {Otherwise("", Take(1)), AtEnd(Emit(1))}},
		Programs: []FieldProgram{{Role: 1, Plan: gramPlan}},
	})
	flow, err := CompileFlow(FlowSchema{
		Sources:  []FlowSource{{Kind: 1, Plan: m, Bindings: []FlowPort{{Role: 1, Part: FlowContent}}}},
		Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Actions: actPlan}},
	})
	if err != nil {
		t.Fatalf("CompileFlow: %v", err)
	}

	cases := []string{
		"12345678901234567890",
		"abcdefghijklmnopqrstuv",
		"HelloWorldNoBracketsOrDotsHere12345",
		"HelloWorld[abc]NoDotOrSlashHere12345",
		"HelloWorld.dot.without.brackets.12345",
		strings.Repeat("plain_padding_", 12) + "[foo.bar]" + strings.Repeat("tail_", 12),
		strings.Repeat("A", 4) + "<pkg/Type> select from t",
		"a%20b%2f%2e%2e select [x.y]",
		"SGVsbG8gV29ybGQhIFRoaXMgaXMgYmFzZTY0IHRlc3Q=",
		strings.Repeat("json_key_value_0123456789 ", 64) + `["com.foo.Bar",{}]`,
	}

	scRef, err := prog.NewScratch()
	if err != nil {
		t.Fatalf("NewScratch: %v", err)
	}
	var cur FlowCursor
	for ci, input := range cases {
		raw := []byte(input)
		if _, err := prog.ScanStream(raw, 0, opts, scRef); err != nil {
			t.Fatalf("case %d ScanStream: %v", ci, err)
		}
		for _, mode := range []int{0, 1, 2} {
			var gotFlags [FlagWords]uint64
			var gotReg int32
			var gotStats StreamStats
			var gotOk bool
			sink := flowSinkFunc(func(o FlowOutput) {
				a, ok := o.Actions()
				if !ok {
					return
				}
				res := a.Results()
				for _, fl := range []FlagID{fBarrier, fDyingA, fDyingB, fAlive, fLit} {
					if res.Flag(TrackRaw, fl) {
						gotFlags[fl>>6] |= 1 << (fl & 63)
					}
				}
				gotReg = res.Register(TrackRaw, rBarrier)
				if st, okSt := a.StatisticsPtr(); okSt {
					gotStats = *st
					gotOk = true
				}
			})
			if err := cur.Reset(flow, 1, 0, sink); err != nil {
				t.Fatalf("case %d mode %d Reset: %v", ci, mode, err)
			}
			rng := rand.New(rand.NewSource(int64(100 + ci*7 + mode)))
			for pos := 0; pos < len(raw); {
				step := len(raw)
				switch mode {
				case 1:
					step = 1
				case 2:
					step = 1 + rng.Intn(9)
				}
				end := min(pos+step, len(raw))
				if _, err := cur.Feed(raw[pos:end], end == len(raw)); err != nil {
					t.Fatalf("case %d mode %d Feed: %v", ci, mode, err)
				}
				pos = end
			}
			if !gotOk {
				t.Fatalf("case %d mode %d: missing action stats", ci, mode)
			}
			refAct := scRef.Actions()
			for _, fl := range []FlagID{fBarrier, fDyingA, fDyingB, fAlive, fLit} {
				want := refAct.Flag(TrackRaw, fl)
				got := gotFlags[fl>>6]&(1<<(fl&63)) != 0
				if got != want {
					t.Fatalf("case %d mode %d flag %d: got %v want %v", ci, mode, fl, got, want)
				}
			}
			if gotReg != scRef.TrackReg(TrackRaw, rBarrier) {
				t.Fatalf("case %d mode %d reg: got %d want %d", ci, mode, gotReg, scRef.TrackReg(TrackRaw, rBarrier))
			}
			if gotStats.BytesTotal != scRef.Stats.BytesTotal || gotStats.RawByteMask != scRef.Stats.RawByteMask ||
				gotStats.HasDecoded != scRef.Stats.HasDecoded || gotStats.B64Len != scRef.Stats.B64Len ||
				gotStats.RawSketch12 != scRef.Stats.RawSketch12 {
				t.Fatalf("case %d mode %d stats mismatch: got(n=%d dec=%v b64=%d) want(n=%d dec=%v b64=%d)",
					ci, mode, gotStats.BytesTotal, gotStats.HasDecoded, gotStats.B64Len,
					scRef.Stats.BytesTotal, scRef.Stats.HasDecoded, scRef.Stats.B64Len)
			}
		}
	}
}

// TestH1SelectLanguagesAndWiden verifies that FlowActions.SelectLanguages
// restricts forked views to the declared closed mask and safely widens if an
// unsubscribed view is later requested.
func TestH1SelectLanguagesAndWiden(t *testing.T) {
	terms, err := CompileLiteralMask([]LiteralBit{
		{Bit: 0, Text: "alpha"},
		{Bit: 1, Text: "beta"},
	})
	if err != nil {
		t.Fatal(err)
	}
	esc, err := CompileEscapePlan(EscapeOptions{Hex8: "xX", ByteOnly: true, KeepUnknown: true})
	if err != nil {
		t.Fatal(err)
	}
	pct := CompilePercentPlan(PercentOptions{AllowMalformed: true})
	lp, err := CompileLanguages(LanguageSpec{
		Terms: terms,
		Views: []LanguageView{
			{Escape: esc},  // view 1
			{Percent: pct}, // view 2
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	raw := []byte(`prefix \x61lpha middle %62eta suffix`)
	run := func(selectMask uint16, queryView int) LanguageFacts {
		st := flowActionReader{
			plan:         &FlowActionPlan{languages: lp},
			raw:          raw,
			cursor:       len(raw),
			langRawState: langStateDeferred,
		}
		fa := FlowActions{state: &st}
		if selectMask != 0 {
			fa.SelectLanguages(TrackRaw, selectMask)
		}
		f, ok := fa.Language(TrackRaw, queryView)
		if !ok {
			t.Fatalf("Language(view=%d) failed", queryView)
		}
		return f
	}

	ref0 := run(0, 0)
	ref1 := run(0, 1)
	ref2 := run(0, 2)

	// Root-only mask matches root verbatim.
	if got0 := run(1<<0, 0); got0 != ref0 {
		t.Fatalf("root-only view 0 mismatch: got %+v want %+v", got0, ref0)
	}
	// Subset mask {0,1} matches view 1 verbatim.
	if got1 := run(1<<0|1<<1, 1); got1 != ref1 {
		t.Fatalf("subset view 1 mismatch: got %+v want %+v", got1, ref1)
	}
	// Querying view 2 after selecting only {0} safely widens and matches ref2.
	st := flowActionReader{
		plan:         &FlowActionPlan{languages: lp},
		raw:          raw,
		cursor:       len(raw),
		langRawState: langStateDeferred,
	}
	fa := FlowActions{state: &st}
	fa.SelectLanguages(TrackRaw, 1<<0)
	if f0, ok := fa.Language(TrackRaw, 0); !ok || f0 != ref0 {
		t.Fatalf("initial root mismatch")
	}
	if f2, ok := fa.Language(TrackRaw, 2); !ok || f2 != ref2 {
		t.Fatalf("widened view 2 mismatch: got %+v want %+v", f2, ref2)
	}
	if f1, ok := fa.Language(TrackRaw, 1); !ok || f1 != ref1 {
		t.Fatalf("post-widen view 1 mismatch: got %+v want %+v", f1, ref1)
	}
}

type flowSinkFunc func(FlowOutput)

func (f flowSinkFunc) CommitField(o FlowOutput) { f(o) }
