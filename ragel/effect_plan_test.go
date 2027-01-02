package ragel

import "testing"

func TestEffectPlanSubscriptions(t *testing.T) {
	b := NewBuilder()
	f, g := b.Flag("sky"), b.Flag("soil")
	r, s := b.Reg("length"), b.Slot("plants")
	b.RuleFlag(f, b.Lit("blue"))
	b.RuleFlag(g, b.Lit("earth"))
	b.OnPrefixTrack(PrefixSOI, TrackMaskAll, false, func(c *ActionCtx) { c.SetReg(r, -3); c.AddSlot(s, 2) }, "blue")
	b.OnPrefixTrack(PrefixSOI, TrackMaskAll, false, func(c *ActionCtx) { c.SetReg(r, 2); c.SetReg(r, 0); c.AddSlot(s, -4); c.SetSlot(s, 0) }, "gold")
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	flags := []FlagID{f}
	var slots [MaxSlots / 64]uint64
	slots[s>>6] = 1 << (s & 63)
	q, err := CompileEffectPlan(
		EffectGroup{Tracks: TrackMaskAll, Output: 1, Flags: flags},
		EffectGroup{Tracks: TrackMaskRaw, Output: 2, Flags: []FlagID{f, g}},
		EffectGroup{Tracks: TrackMaskAll, Output: 4, Regs: []RegID{r, r}},
		EffectGroup{Tracks: TrackMaskAll, Output: 8, SlotSet: slots},
		EffectGroup{Tracks: TrackMaskDecoded, Output: 16, Flags: []FlagID{g, f}},
	)
	if err != nil {
		t.Fatal(err)
	}
	flags[0] = g
	for _, prog := range []*Program{p, p.PureGoView()} {
		sc, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		var stale EffectOutput
		for j, v := range []string{"blue", "%62lue", "gold", "earth%20blue", "gold", "white", "%65arth", "blue", "green"} {
			b := []byte(v)
			if _, err := prog.ScanStream(b, 0, StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 64}, sc); err != nil {
				t.Fatal(err)
			}
			out := RegionOutput{index: j, lane: sc, width: len(b)}
			got := out.Effects(q)
			if got != q.Project(sc) || got.Valid&TrackMaskRaw == 0 || got.ZeroDecision != sc.ZeroDecisionEffects() {
				t.Fatalf("missing output %d", j)
			}
			for _, tr := range []TrackKind{TrackRaw, TrackDecoded, TrackBase64} {
				if (got.Valid&(1<<tr) != 0) != (sc.trackPtr(tr) != nil) {
					t.Fatalf("role %d %d", j, tr)
				}
				var want uint64
				sky, soil := sc.TrackHasFlag(tr, f), sc.TrackHasFlag(tr, g)
				if sky {
					want |= 1
				}
				if sky || soil {
					if tr == TrackRaw {
						want |= 2
					}
					if tr == TrackDecoded {
						want |= 16
					}
				}
				if sc.TrackReg(tr, r) != 0 {
					want |= 4
				}
				if sc.TrackSlot(tr, s) != 0 {
					want |= 8
				}
				if want != [3]uint64{got.Raw, got.Decoded, got.Base64}[tr] {
					t.Fatalf("case %d track %d got %+v want %d", j, tr, got, want)
				}
			}
			if j == 0 {
				stale = got
			}
			if stale.Raw != 15 {
				t.Fatal("borrowed output escaped lane")
			}
		}
		if n := testing.AllocsPerRun(100, func() { stale = q.Project(sc) }); n != 0 {
			t.Fatalf("alloc %v", n)
		}
	}
}
func TestEffectPlanBoundsAndPending(t *testing.T) {
	for _, g := range []EffectGroup{{}, {Output: 1, Tracks: 8}, {Output: 1, Tracks: 1, Flags: []FlagID{MaxFlags}}, {Output: 1, Tracks: 1, Regs: []RegID{MaxRegs}}} {
		if _, err := CompileEffectPlan(g); err == nil {
			t.Fatal("invalid declaration accepted")
		}
	}
	p, err := CompileEffectPlan(EffectGroup{Output: 1, Tracks: TrackMaskRaw, ChainWord: true}, EffectGroup{Output: 2, Tracks: TrackMaskRaw, ChainActivity: true})
	if err != nil {
		t.Fatal(err)
	}
	s := new(Scratch)
	if p.Project(nil).Valid != 0 || (RegionOutput{}).Effects(p).Valid != 0 {
		t.Fatal("invalid source")
	}
	s.Stats.ZeroSignalCertified = true
	if p.Project(s).Valid != 0 {
		t.Fatal("pending certified lane")
	}
	s.Stats.ZeroSignalCertified = false
	r := &s.rawTrack
	for _, n := range []int{64, 65, 256, 257} {
		r.chainHits = make([]uint16, n)
		r.chainDepth = make([]float32, n)
		r.dirtyChainMask = [DirtyChainWords]uint64{}
		k := n - 1
		var want uint64
		if n > 64 {
			want = 1
		}
		if p.Project(s).Raw != want {
			t.Fatal("empty chain scope")
		}
		if n <= 256 {
			r.dirtyChainMask[k>>6] = 1 << (k & 63)
		}
		r.chainDepth[k] = 0.5
		if p.Project(s).Raw != 3 {
			t.Fatal("active chain scope")
		}
		r.chainDepth[k] = 0
		if n > 64 && p.Project(s).Raw != 1 {
			t.Fatal("cleared chain scope")
		}
	}
}
