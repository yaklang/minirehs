package ragel

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func zeroTestOptions() StreamOptions {
	var role [256]uint8
	for i := range role {
		role[i] = uint8((i * 5) % 6)
	}
	return StreamOptions{EnableZeroSignalFast: true, EnableInlineDecode: true, EnableBase64Peek: true,
		CollectMorphology: true, RoleLUT: &role, EnableSketch12: true, EnableWindowEntropy: true,
		EnableSyntaxWindow: true, SkipLegacyMaterialize: true, CompactLargeOffsets: true}
}

// A verdict on either track must not restart the predicate. In particular
// materializing both accepted and rejected lanes cannot execute it again.
func TestZeroSignalSingleExecution(t *testing.T) {
	b := NewBuilder()
	var visits int
	day := b.Flag("day")
	b.RuleFlagIf(day, b.LitI("May"), func(src []byte, from, to int) bool {
		visits++
		return bytes.EqualFold(src[from:to], []byte("May"))
	})
	b.ObserveLiterals(LiteralBit{Bit: 3, Text: "calendar"})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, prog := range []*Program{p, p.PureGoView()} {
		s, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		opts := zeroTestOptions()
		for _, deny := range []bool{false, true, false} {
			mask := [FlagWords]uint64{}
			if deny {
				mask[day>>6] = 1 << (day & 63)
			}
			opts.ZeroSignalRejectFlags = &mask
			visits = 0
			err := s.Begin(0, opts, RegionLimits{}, func(i int, data []byte, sc *Scratch) {
				dec := i != 0
				if sc.Stats.ZeroSignalCertified == deny || sc.witnessReady || !sc.TrackHasFlag(TrackRaw, day) || sc.TrackHasFlag(TrackDecoded, day) != dec {
					t.Fatalf("lane %d denied=%t certified=%t", i, deny, sc.Stats.ZeroSignalCertified)
				}
				if !deny {
					if sc.Stats.Freq['a'] != 0 || sc.Stats.HasWinEntropy || sc.Stats.HeadRoles != [6]int{} ||
						sc.Stats.RawSketch12 != [12]float32{} || sc.Stats.NormSketch12 != [12]float32{} {
						t.Fatal("premature synthesis")
					}
					if _, ok := sc.CachedRawEntropy(); ok {
						t.Fatal("premature histogram reduction")
					}
					if _, ok := sc.LiteralFacts(TrackRaw); ok {
						t.Fatal("premature fact bank")
					}
				}
				w := sc.EnsureBehaviorWitness(data)
				before := visits
				for j := 0; j < 2; j++ {
					if err := s.MaterializeCurrent(data, sc); err != nil {
						t.Fatal(err)
					}
					if visits != before || sc.Stats.ZeroSignalCertified || !sc.witnessReady || sc.Stats.BehaviorWitness != w {
						t.Fatal("replayed or invalidated the lane")
					}
				}
				if sc.Stats.Freq['a'] == 0 || !sc.Stats.HasWinEntropy || sc.Stats.HeadRoles == [6]int{} ||
					sc.Stats.RawSketch12 == [12]float32{} || dec && sc.Stats.NormSketch12 == [12]float32{} {
					t.Fatal("missing deferred features")
				}
				if bank, ok := sc.LiteralFacts(TrackRaw); !ok || bank != 8 {
					t.Fatal("missing literal facts", bank, ok)
				}
				if _, ok := sc.CachedRawEntropy(); !ok {
					t.Fatal("missing entropy")
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			clear(mask[:])
			for i, raw := range []string{"May calendar " + strings.Repeat("day ", 15), "May%20calendar " + strings.Repeat("day ", 15)} {
				if _, err := s.PushZeroSignal(i, []byte(raw)); err != nil {
					t.Fatal(err)
				}
			}
			if stats, err := s.Finish(); err != nil || stats.Scanned != 2 || stats.Batches != 1 || visits != 3 {
				t.Fatal(err, stats, visits)
			}
		}
		s.Close()
	}
}

func TestZeroSignalMaterializationParity(t *testing.T) {
	b := NewBuilder()
	day, exclude := b.Flag("day"), b.Flag("exclude")
	count, reg := b.Slot("season"), b.Reg("time")
	b.RuleFlag(day, b.LitI("day"))
	b.RuleFlag(exclude, b.LitI("amber"))
	b.RuleCount(count, 1, b.LitI("summer"))
	b.OnMatch(b.LitI("clock"), func(c *ActionCtx) { c.SetReg(reg, int32(c.MatchEnd())) })
	chain := b.Chain("year", 0, b.LitI("spring"), b.LitI("winter"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var mask [FlagWords]uint64
	mask[exclude>>6] = 1 << (exclude & 63)
	p.SetZeroSignalRejectFlags(&mask)
	items := []string{"", " ", "May day", "day+1", "day+%31", "Sun%20day", "sun%20%41mber", "amber", "spring", "spring winter", "summer",
		"clock", "%63lock", "A(b) [c (d)] }{", "day/3 %2B notes", "10% complete", "blue%25", "part%", "line\nof text", "Juli à Paris", "日历", "code=AaBbCcDdEeffGGhh-LM",
		"  " + strings.Repeat("word ", 19) + "summer", strings.Repeat("day ", 20) + "clock", "day-" + strings.Repeat("day ", 21) + "\t",
		strings.Repeat("week%20day ", 110), "  " + strings.Repeat("alpha ", 201) + "%20day", strings.Repeat("a ", 1024), strings.Repeat("b ", 2048), strings.Repeat("c ", 2048) + "d"}
	for _, n := range []int{23, 24, 47, 48, 49, 255, 383, 384, 385, 511, 512, 513, 1023, 1024, 1025, 2047, 2048, 2049, 4095, 4096, 4097} {
		items = append(items, strings.Repeat("aabccde1 . b", 1+n/12)[:n])
	}
	for _, prog := range []*Program{p, p.PureGoView()} {
		s, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		ref, err := prog.newScratch(true)
		if err != nil {
			t.Fatal(err)
		}
		for cfg := 0; cfg < 11; cfg++ {
			opts := zeroTestOptions()
			mode := regionAuto
			switch cfg {
			case 1:
				mode = regionJSONString
			case 2:
				mode = regionLiteralPlus
			case 3:
				opts.CollectMorphology = false
			case 4:
				opts.EnableInlineDecode = false
			case 5:
				opts.EnableBase64Peek = false
			case 6:
				opts.MaxDecodeBytes = 28
			case 7:
				opts = StreamOptions{EnableZeroSignalFast: true}
			case 8:
				opts.EnableMorpheme = true
				mode = regionLiteralPlus | regionNoMorpheme
			case 9:
				opts.EnableMorpheme = true
				opts.SkipLegacyMaterialize = false
			case 10:
				opts.EnableMorpheme = true
				mode = regionNoMorpheme
			}
			std := opts
			std.EnableZeroSignalFast = false
			visits := 0
			err = s.Begin(0, opts, RegionLimits{}, func(i int, raw []byte, sc *Scratch) {
				if i != visits {
					t.Fatal("visit order", i, visits)
				}
				visits++
				if _, err := prog.scanStream(raw, 0, std, ref, mode); err != nil {
					t.Fatal(err)
				}
				cert := sc.Stats.ZeroSignalCertified
				if cert && (len(raw) == 0 || len(raw) > 4096 || ref.HasFlag(exclude) || ref.Slot(count) != 0 || ref.Reg(reg) != 0 ||
					ref.TrackActiveChainMask(TrackRaw) != 0 || ref.TrackActiveChainMask(TrackDecoded) != 0 || ref.Stats.B64Len > 0) {
					t.Fatalf("incorrect certificate cfg=%d index=%d", cfg, i)
				}
				if sc.EnsureBehaviorWitness(raw) != ref.EnsureBehaviorWitness(raw) {
					t.Fatalf("witness cfg=%d index=%d", cfg, i)
				}
				for n := range sc.NormBytes() {
					a, b := sc.NormRawRange(n, n+1)
					c, d := ref.NormRawRange(n, n+1)
					if a != c || b != d {
						t.Fatalf("span cfg=%d index=%d at=%d: %d..%d want %d..%d", cfg, i, n, a, b, c, d)
					}
				}
				if err := s.MaterializeCurrent(raw, sc); err != nil {
					t.Fatal(err)
				}
				if sc.Stats != ref.Stats {
					a, b := reflect.ValueOf(sc.Stats), reflect.ValueOf(ref.Stats)
					for j := 0; j < a.NumField(); j++ {
						if !a.Field(j).Equal(b.Field(j)) {
							t.Fatalf("stats cfg=%d index=%d n=%d certified=%t: %s=%v want %v", cfg, i, len(raw), cert, a.Type().Field(j).Name, a.Field(j), b.Field(j))
						}
					}
				}
				if !bytes.Equal(sc.NormBytes(), ref.NormBytes()) || !bytes.Equal(sc.B64Bytes(), ref.B64Bytes()) ||
					sc.MorphemeReady() != ref.MorphemeReady() || sc.MorphemeReady() && sc.Morpheme != ref.Morpheme {
					t.Fatal("views", cfg, i)
				}
				for tr := TrackRaw; tr <= TrackBase64; tr++ {
					if sc.TrackHasFlag(tr, day) != ref.TrackHasFlag(tr, day) || sc.TrackHasFlag(tr, exclude) != ref.TrackHasFlag(tr, exclude) ||
						sc.TrackSlot(tr, count) != ref.TrackSlot(tr, count) || sc.TrackReg(tr, reg) != ref.TrackReg(tr, reg) ||
						sc.TrackChainHits(tr, chain) != ref.TrackChainHits(tr, chain) || sc.TrackActiveChainMask(tr) != ref.TrackActiveChainMask(tr) {
						t.Fatal("track", cfg, i, tr)
					}
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			if cfg%2 == 0 && !s.EnableArena() {
				t.Fatal("arena")
			}
			for i, v := range items {
				var push = s.PushZeroSignal
				switch mode {
				case regionJSONString:
					push = s.PushJSONStringZeroSignal
				case regionLiteralPlus:
					push = s.PushLiteralPlusZeroSignal
				case regionLiteralPlus | regionNoMorpheme:
					push = s.PushLiteralPlusNoMorphemeZeroSignal
				case regionNoMorpheme:
					push = s.PushNoMorphemeZeroSignal
				}
				if _, err := push(i, []byte(v)); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.Finish(); err != nil || visits != len(items) {
				t.Fatal(err, visits)
			}
		}
		ref.Close()
		s.Close()
	}
}

// Reuse the same lane without ever materializing its previous result.
// A fresh syntax plan, an EOF-only observer or an ordinary push must see
// the complete new input. An EOF flag can veto certification on either view.
func TestZeroSignalReuseAndAdmission(t *testing.T) {
	b := NewBuilder()
	closed, ends := b.Flag("closed"), b.Slot("ends")
	b.ExactTrimFlag(true, closed, "closed")
	temporary := b.Flag("temporary")
	b.DefineParallelDFA("transient", true, func(d *ParallelDFABuilder) {
		start := d.Start()
		d.OnByte(start, 'z', start, EffectSetFlag(temporary))
		d.OnByte(start, 'e', start, EffectClearFlag(temporary))
		d.OnDefault(start, start)
		d.OnEOFState(start, EffectClearFlag(temporary))
	})
	b.Chain("calendar", 0, b.LitI("spring"), b.LitI("winter"))
	observer := b.RegisterTrackState("ends", true, func() TrackState { return &regionEndObserver{ends, 1} })
	eofs := 0
	b.SetRegionEOFFilter(func(_ *ActionCtx, entered, _ uint64) uint64 {
		eofs++
		return entered
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var mask [FlagWords]uint64
	mask[closed>>6] = 1 << (closed & 63)
	mask[temporary>>6] |= 1 << (temporary & 63)
	p.SetZeroSignalRejectFlags(&mask)
	s, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i, tc := range []struct {
		name, data string
		cert       bool
	}{
		{"defer", "June%20" + strings.Repeat("day ", 37), true},
		{"ordinary", "blue", false},
		{"no morphology", "day%2031", true},
		{"syntax", "{\"month\":1}", false},
		{"defer", "plain", true},
		{"eof", "day%2031", false},
		{"defer", "open", true},
		{"raw flag", " closed  ", false},
		{"decoded flag", " %63losed  ", false},
		{"clear", "zebra", false},
		{"decoded clear", "%7Aebra", false},
		{"EOF clear", "jazz", false},
		{"chain", "winter", false},
		{"budget", "calendar", false},
		{"disabled", "paper", false},
		{"defer", "open", true},
	} {
		o := zeroTestOptions()
		o.EnableZeroSignalFast = tc.name != "disabled"
		o.CollectMorphology = tc.name != "no morphology"
		if tc.name != "eof" {
			o.SkipSubMachines = 1 << observer
		}
		if tc.name == "budget" {
			o.MaxDecodeBytes = 3
		}
		if tc.name == "syntax" {
			if err := s.SetLocalFieldTokenPlan(func(int) (SyntaxOptions, TokenReducer) {
				return SyntaxOptions{Languages: SyntaxJSON}, func(r *TokenRegisters, _ SyntaxToken) { r[0]++ }
			}); err != nil {
				t.Fatal(err)
			}
		} else if err := s.SetSyntaxPlan(nil); err != nil {
			t.Fatal(err)
		}
		eofs = 0
		err := s.Begin(0, o, RegionLimits{}, func(_ int, data []byte, sc *Scratch) {
			if sc.Stats.ZeroSignalCertified != tc.cert || sc.witnessReady || sc.Stats.BehaviorWitness != 0 {
				t.Fatalf("%d %s: certified=%v witness=%x", i, tc.name, sc.Stats.ZeroSignalCertified, sc.Stats.BehaviorWitness)
			}
			if sc.TrackHasFlag(TrackRaw, closed) != (tc.name == "raw flag") || sc.TrackHasFlag(TrackDecoded, closed) != (tc.name == "decoded flag") {
				t.Fatalf("%s: wrong EOF flags", tc.name)
			}
			if sc.TrackHasFlag(TrackRaw, temporary) || sc.TrackHasFlag(TrackDecoded, temporary) {
				t.Fatal("transient flag still set")
			}
			if tc.cert {
				if sc.EnsureBehaviorWitness(data) != ComputeBehaviorWitness(data, sc.NormBytes(), sc.Stats.HasDecoded) {
					t.Fatal("witness")
				}
				return
			}
			if err := s.MaterializeCurrent(data, sc); err != nil {
				t.Fatal(err)
			}
			if tc.name == "ordinary" && (sc.Stats.Freq['J'] != 0 || sc.Stats.Freq['b'] != 1 || sc.Stats.HasDecoded || sc.Stats.HasWinEntropy || sc.Stats.TokenSwitches > 3) {
				t.Fatal("previous counters escaped")
			}
			if tc.name == "eof" && (sc.TrackSlot(TrackRaw, ends) != 1 || sc.TrackSlot(TrackDecoded, ends) != 1 || eofs != 2) {
				t.Fatalf("missing or repeated EOF: %d", eofs)
			}
			red := sc.TrackReduction(TrackRaw)
			if (red != nil && red[0] != 0) != (tc.name == "syntax") {
				t.Fatalf("%s: stale or missing token reduction %v", tc.name, red)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		push := s.PushZeroSignal
		if tc.name == "ordinary" {
			push = s.Push
		}
		if ok, err := push(i, []byte(tc.data)); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if count, err := s.Finish(); err != nil || count.Scanned != 1 || tc.name != "eof" && eofs != 0 {
			t.Fatal(tc.name, count, err, eofs)
		}
	}
}

// A callback during a prefix, a lagging decoded track or decoded EOF
// must see the same committed prefix as an ordinary region scan.
func TestZeroSignalActionPrefix(t *testing.T) {
	type event struct {
		track TrackKind
		end   int
		stats StreamStats
	}
	var events []event
	b := NewBuilder()
	b.OnMatch(b.Lit("noon"), func(c *ActionCtx) {
		events = append(events, event{c.Track(), c.MatchEnd(), *c.Stats()})
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	pad := strings.Repeat("weekday ", 20)
	for _, prog := range []*Program{p, p.PureGoView()} {
		s, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		for _, val := range []string{pad + "noon", pad + "%6Eoon", pad + "%6Eoon" + strings.Repeat(" day", 200)} {
			var want event
			for _, certify := range []bool{false, true} {
				events = nil
				if err := s.Begin(0, zeroTestOptions(), RegionLimits{}, func(_ int, data []byte, sc *Scratch) {
					if sc.Stats.ZeroSignalCertified {
						t.Fatal("action certified")
					}
					if err := s.MaterializeCurrent(data, sc); err != nil {
						t.Fatal(err)
					}
				}); err != nil {
					t.Fatal(err)
				}
				push := s.Push
				if certify {
					push = s.PushZeroSignal
				}
				if _, err := push(0, []byte(val)); err != nil {
					t.Fatal(err)
				}
				if _, err := s.Finish(); err != nil || len(events) != 1 {
					t.Fatal(err, len(events))
				}
				if !certify {
					want = events[0]
				} else if events[0] != want {
					got := events[0]
					a, b := reflect.ValueOf(got.stats), reflect.ValueOf(want.stats)
					for j := 0; j < a.NumField(); j++ {
						if !a.Field(j).Equal(b.Field(j)) {
							t.Fatalf("track=%d end=%d n=%d: %s=%v want %v", got.track, got.end, len(val), a.Type().Field(j).Name, a.Field(j), b.Field(j))
						}
					}
					t.Fatal("callback position", got.track, got.end, want.track, want.end)
				}
			}
		}
		s.Close()
	}
}
