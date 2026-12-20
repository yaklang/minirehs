package ragel

import "testing"

type regionEndObserver struct {
	order SlotID
	id    int32
}

func (*regionEndObserver) Reset()                     {}
func (s *regionEndObserver) EOFOnly() bool            { return s.id != 4 }
func (*regionEndObserver) Step(*ActionCtx, byte) bool { return true }
func (s *regionEndObserver) OnEOF(c *ActionCtx) {
	c.SetSlot(s.order, 10*c.Slot(s.order)+s.id)
}

func TestRegionEOFFilter(t *testing.T) {
	b := NewBuilder()
	order := b.Slot("end order")
	add := func(name string, id int32) SubMachineID {
		return b.RegisterTrackState(name, true, func() TrackState {
			return &regionEndObserver{order, id}
		})
	}
	first := add("first", 1)
	conditional := add("conditional", 2)
	skipped := add("skipped", 3)
	stepping := add("stepping", 4)
	b.OnMatch(b.Lit("mark"), func(c *ActionCtx) { c.TrackState(conditional) })
	b.SetRegionEOFFilter(func(c *ActionCtx, entered, accessed uint64) uint64 {
		if entered&(1<<skipped) != 0 {
			t.Fatal("excluded observer entered")
		}
		// Neither activating a skipped state nor suppressing a stepping
		// observer is allowed. Keep the conditional state only on access.
		return 1<<first | 1<<skipped | accessed
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	r, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, step := range []bool{false, true} {
		opts := StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 64, SkipSubMachines: 1 << skipped}
		if !step {
			opts.SkipSubMachines |= 1 << stepping
		}
		seen := 0
		visit := func(i int, _ []byte, sc *Scratch) {
			seen++
			check := func(track TrackKind, marked bool) {
				want := int32(1)
				if marked {
					want = 12
				}
				if step {
					want = want*10 + 4
				}
				if got := sc.TrackSlot(track, order); got != want {
					t.Fatalf("region %d track %d stepping %v got %d, want %d", i, track, step, got, want)
				}
			}
			check(TrackRaw, i%3 == 0)
			if i%3 == 1 {
				check(TrackDecoded, true)
			}
		}
		if err := r.Begin(0, opts, RegionLimits{}, visit); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 27; i++ {
			data := []byte([3]string{"mark", "%6dark", "next"}[i%3])
			if ok, err := r.Push(i, data); !ok || err != nil {
				t.Fatalf("push %d admitted %v, error %v", i, ok, err)
			}
		}
		if _, err := r.Finish(); err != nil || seen != 27 {
			t.Fatalf("visited %d regions, error %v", seen, err)
		}
	}
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	if _, err := p.ScanStream([]byte("next"), 0, StreamOptions{}, sc); err != nil || sc.TrackSlot(TrackRaw, order) != 1234 {
		t.Fatalf("ordinary callbacks changed, order %d, error %v", sc.TrackSlot(TrackRaw, order), err)
	}
}

// resetCount is instrumentation. Only value participates in the observer.
type regionResetProbe struct {
	resetCount, value int
	allow             bool
}

func (s *regionResetProbe) Reset() {
	s.resetCount++
	s.value = 0
}

func (s *regionResetProbe) EOFOnly() bool                   { return true }
func (s *regionResetProbe) ReuseUnchangedRegionReset() bool { return s.allow }
func (*regionResetProbe) Step(*ActionCtx, byte) bool        { return false }
func (s *regionResetProbe) OnEOF(*ActionCtx)                { s.value = 2 }

func TestRegionResetReuse(t *testing.T) {
	b := NewBuilder()
	id := b.RegisterTrackState("local", true, func() TrackState { return &regionResetProbe{allow: true} })
	strict := b.RegisterTrackState("strict", true, func() TrackState { return &regionResetProbe{} })
	bit := uint64(1) << id
	b.OnMatch(b.Lit("touch"), func(c *ActionCtx) { c.TrackState(id).(*regionResetProbe).value = 1 })
	b.OnMatch(b.Lit("wake"), func(c *ActionCtx) { c.EnterSubMachine(id) })
	var fire bool
	b.SetRegionEOFFilter(func(c *ActionCtx, entered, accessed uint64) uint64 {
		if fire {
			return bit
		}
		return 0
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	r, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// Finish one field per message to reuse the same raw and decoded lanes.
	for i, x := range []struct {
		text              string
		eof, borrow, skip bool
		resets, value     int
	}{
		{"%78", false, false, false, 1, 0},
		{"%78", false, false, false, 1, 0},
		{"touch%78", false, false, false, 1, 1},
		{"%78", false, false, false, 2, 0},
		{"%78", true, false, false, 2, 2},
		{"%78", false, true, false, 3, 0},
		{"%78", false, false, false, 4, 0},
		{"%78", false, false, true, 4, 0},
		{"%78", false, false, false, 5, 0},
		{"wake%78", false, false, false, 6, 0},
		{"%78", false, false, false, 7, 0},
	} {
		fire = x.eof
		opts := StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 64}
		if x.skip {
			opts.SkipSubMachines = bit
		}
		visit := func(_ int, _ []byte, sc *Scratch) {
			for _, kind := range [...]TrackKind{TrackRaw, TrackDecoded} {
				track := sc.trackPtr(kind)
				if track == nil {
					t.Fatalf("step %d missing track %d", i, kind)
				}
				// Inspect without borrowing. Only the explicit lookup below
				// should invalidate reuse.
				s := track.subs[id].(*regionResetProbe)
				if s.resetCount != x.resets || s.value != x.value {
					t.Fatalf("step %d track %d got (%d,%d), want (%d,%d)", i, kind, s.resetCount, s.value, x.resets, x.value)
				}
				if n := track.subs[strict].(*regionResetProbe).resetCount; n != i+1 {
					t.Fatalf("step %d track %d strict resets %d", i, kind, n)
				}
				if x.borrow {
					sc.TrackSubState(kind, id).(*regionResetProbe).value = 3
				}
			}
		}
		if err := r.Begin(0, opts, RegionLimits{}, visit); err != nil {
			t.Fatal(err)
		}
		if ok, err := r.Push(i, []byte(x.text)); err != nil || !ok {
			t.Fatalf("push %d admitted %v, error %v", i, ok, err)
		}
		if stats, err := r.Finish(); err != nil || stats.Scanned != 1 {
			t.Fatalf("step %d scanned %d, error %v", i, stats.Scanned, err)
		}
	}
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	for i := 1; i <= 2; i++ {
		if _, err := p.ScanStream([]byte("plain"), 0, StreamOptions{}, sc); err != nil {
			t.Fatal(err)
		}
		if s := sc.rawTrack.subs[id].(*regionResetProbe); s.resetCount != i || s.value != 2 {
			t.Fatalf("ordinary scan %d got %+v", i, s)
		}
	}
}
