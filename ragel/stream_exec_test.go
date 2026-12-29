package ragel

import (
	"bytes"
	"testing"
)

func TestEagerRolesWithLazySpectrum(t *testing.T) {
	x := newProductPrefixTest(t)
	// The reference has neither native scans nor the Go prefix shortcut.
	p, ref := x.stream, x.scalar
	got, want := x.fast, x.slow
	motif := []byte(" \taAbB42./.[é] 山\n\t{z} \"ab\" ")
	field := bytes.Repeat(motif, 100)
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	var inputs [][]byte
	for n := 0; n <= 16; n++ {
		inputs = append(inputs, field[:n])
	}
	for _, n := range []int{17, 31, 32, 33, 48, 200, 2047, 2048, 2113} {
		inputs = append(inputs, field[:n])
	}
	inputs = append(inputs, all, bytes.Repeat([]byte("aB12"), 72), bytes.Repeat([]byte("a"), 129))
	// The AS action hands off to Go. Resume both inside and across syntax
	// windows, including when the previous byte is the first byte of a field.
	for _, n := range []int{0, 1, 14, 17, 30, 47, 2031} {
		inputs = append(inputs, []byte(string(field[:n])+"AS"+string(field[:159])+"AS"+string(field[:80])))
	}
	for _, syntax := range []bool{false, true} {
		for _, mode := range []string{"general", "inline", "layout", "tokens"} {
			opts := x.modes[0]
			opts.EnableSyntaxWindow, opts.EnableBase64Peek = syntax, mode != "general"
			opts.CollectRawLayout = mode == "layout"
			var grammar SyntaxOptions
			if mode == "tokens" {
				grammar = SyntaxOptions{Languages: SyntaxTokens, MaxBytes: 512, MaxTokens: 64}
				opts.EnableWindowEntropy, opts.EnableSketch12 = false, false
			}
			got.configureSyntax(grammar, nil)
			want.configureSyntax(grammar, nil)
			opts.SkipLegacyMaterialize = true
			lazy := opts
			lazy.LazySpectrum = true
			plan, err := p.CompileRegionPlan(lazy)
			if err != nil {
				t.Fatal(err)
			}
			// Exercise the native short tails even in single-field batches.
			plan.kernel.arenaMin = 1
			ws := &arenaExecWorkspace{plan: plan}
			for _, raw := range inputs {
				n := len(raw)
				if _, err := ref.ScanStream(raw, 0, opts, want); err != nil {
					t.Fatal(err)
				}
				if err := p.scanStreamArenaWS([][]byte{raw}, 0, plan.opts, []*Scratch{got}, nil, ws); err != nil {
					t.Fatal(err)
				}
				st := &got.Stats
				if st.TokenSwitches != want.Stats.TokenSwitches || got.Slot(x.events) != want.Slot(x.events) {
					t.Fatalf("n=%d syntax=%t mode=%s switches=%d/%d actions=%d/%d", n, syntax, mode,
						st.TokenSwitches, want.Stats.TokenSwitches, got.Slot(x.events), want.Slot(x.events))
				}
				if got.statsDirtyRoles != (n > 0) || st.HeadRoles != want.Stats.HeadRoles ||
					st.TailRoles != want.Stats.TailRoles || st.Trans != want.Stats.Trans {
					t.Fatalf("n=%d syntax=%t mode=%s eager roles differ", n, syntax, mode)
				}
				p.EnsureSpectrum(got, raw)
				p.EnsureSpectrum(got, raw)
				if got.statsDirtyRoles != (n > 0) || got.spectrumPending != 0 || *st != want.Stats ||
					!bytes.Equal(got.NormBytes(), want.NormBytes()) || !bytes.Equal(got.B64Bytes(), want.B64Bytes()) {
					t.Fatalf("n=%d syntax=%t mode=%s materialized stats or tracks differ", n, syntax, mode)
				}
			}
		}
	}
}

func TestLazySpectrumLaneReuse(t *testing.T) {
	p := contentProgram(t)
	sc := newContentScratch(t, p)
	opts := contentOptions()
	opts.ContentMinBytes = 0
	opts.LazySpectrum = true
	raw := bytes.Repeat([]byte("ab\u4e00.c%20"), 9)
	scan := func(data []byte) {
		t.Helper()
		if _, err := p.ScanStream(data, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
	}
	for _, mode := range []string{"content", "zero", "eager", "lazy"} {
		opts.ContentMinBytes = 0
		if mode == "content" {
			opts.ContentMinBytes = 1
		}
		opts.EnableZeroSignalFast = mode == "zero"
		opts.LazySpectrum = mode != "eager"
		scan(raw)
		if sc.Stats.Narrowing.Count == 0 || !sc.Stats.HasDecoded {
			t.Fatalf("%s: missing narrowing or decoded fixture", mode)
		}
		if !sc.statsDirtyRoles || sc.Stats.HeadRoles == [6]int{} {
			t.Fatalf("%s: incorrect role collection mode", mode)
		}
		opts.ContentMinBytes, opts.EnableZeroSignalFast, opts.LazySpectrum = 0, false, true
		// Discard the previous result without requesting any pending spectrum.
		scan([]byte("aa"))
		if sc.rawTrack.narrowDirty || sc.Stats.Narrowing != (NarrowingFacts{}) ||
			!sc.statsDirtyRoles || sc.statsDirtySketch || sc.Stats.RawSketch12 != [12]float32{} ||
			sc.Stats.HeadRoles[opts.RoleLUT['a']] != 1 || sc.Stats.TokenSwitches != 0 ||
			sc.Stats.HasDecoded || sc.Stats.NormLen != 0 || sc.Stats.NormTrim.FirstNonWS != -1 ||
			sc.Stats.Freq['a'] != 2 || sc.rawFreq['a'] != 2 || sc.Stats.Freq['b'] != 0 || sc.rawFreq['b'] != 0 {
			t.Fatalf("%s: dirty lane after reuse", mode)
		}
	}
}

func TestSharedArenaGenerationReuse(t *testing.T) {
	p := contentProgram(t)
	s, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	opts := contentOptions()
	opts.ContentMinBytes, opts.LazySpectrum = 0, true
	var sources []RegionSource
	if err := s.BeginOptionsOutputs(0, opts, RegionLimits{}, func(o RegionOutput) {
		if o.Index() != len(sources) || o.BorrowStats() == nil {
			t.Fatalf("unexpected delivery at %d", o.Index())
		}
		sources = append(sources, o.Meta().Source)
		o.Ensure(EnsureSpectrumReq())
		if o.Width() > 1 && o.BorrowStats().HeadRoles == [6]int{} {
			t.Fatalf("missing materialized roles at %d", o.Index())
		}
	}); err != nil || !s.EnableArena() || !s.ReuseUnobservedRegions() {
		t.Fatal("shared arena setup", err)
	}
	a := s.arena
	flush := func(fields ...string) {
		t.Helper()
		for i, field := range fields {
			if ok, err := s.Push(len(sources)+i, []byte(field)); !ok || err != nil {
				t.Fatal("push", i, err)
			}
		}
		if err := s.Flush(); err != nil {
			t.Fatal(err)
		}
		for i := range a.data {
			if a.data[i] != nil || a.uData[i] != nil || a.uLanes[i] != nil || a.canonLane[i] != nil || a.ordered[i] != nil {
				t.Fatalf("retained borrowed pointers in slot %d", i)
			}
		}
	}
	// Same first, middle, and last byte: collide without comparing equal.
	flush("blue", "blue", "brue", "brue")
	a.bucketGen = ^uint32(0)
	flush("brue", "brue", "brue", "", string(bytes.Repeat([]byte("x"), regionDecodeMin+1)))
	flush("blue", "blue")
	if _, err := s.Finish(); err != nil {
		t.Fatal(err)
	}
	if len(sources) != 11 || sources[0].Slot() == 0 || sources[0] != sources[1] || sources[1] == sources[2] ||
		sources[2] != sources[3] || sources[4] == sources[2] || sources[4] != sources[5] || sources[4] != sources[6] ||
		sources[7].Slot() != 0 || sources[8].Slot() != 0 || sources[9] == sources[0] || sources[9] != sources[10] {
		t.Fatalf("bad sharing across collisions or generation wrap: %v", sources)
	}
}

func TestRetiredProductEOFMarshalParity(t *testing.T) {
	b := NewBuilder()
	fAlpha := b.Flag("pure_alpha")
	fHit := b.Flag("yield_hit")
	b.DefineParallelDFA("alpha_only", true, func(d *ParallelDFABuilder) {
		s0 := d.Start()
		sA := d.NewState("alpha")
		d.OnRange(s0, 'a', 'z', sA)
		d.OnRange(sA, 'a', 'z', sA)
		d.OnEOFState(sA, EffectSetFlag(fAlpha))
	})
	b.OnMatch(b.Lit("!"), func(c *ActionCtx) {
		c.SetFlag(fHit)
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	// Prefix "abc" enters accepting state sA in C99; "!" forces a Go callback
	// that retires the product DFA to dead_state; >=48 trailing bytes re-enter
	// C99 via marshalTrackAutomatonIn, which must copy the retired dead_state so
	// native EOF does not fire fAlpha from the stale C99 state.
	input := []byte("abc!" + string(bytes.Repeat([]byte("z"), 64)))
	scFast, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer scFast.Close()
	scGo, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer scGo.Close()
	if _, err := p.ScanStream(input, 0, StreamOptions{MinC99Bytes: 1}, scFast); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ScanStream(input, 0, StreamOptions{MinC99Bytes: 1 << 20}, scGo); err != nil {
		t.Fatal(err)
	}
	if scFast.TrackHasFlag(TrackRaw, fAlpha) || scGo.TrackHasFlag(TrackRaw, fAlpha) {
		t.Fatalf("retired product fired EOF flag: cgo=%v go=%v",
			scFast.TrackHasFlag(TrackRaw, fAlpha), scGo.TrackHasFlag(TrackRaw, fAlpha))
	}
	if !scFast.TrackHasFlag(TrackRaw, fHit) || !scGo.TrackHasFlag(TrackRaw, fHit) {
		t.Fatalf("callback flag missing: cgo=%v go=%v",
			scFast.TrackHasFlag(TrackRaw, fHit), scGo.TrackHasFlag(TrackRaw, fHit))
	}
}
