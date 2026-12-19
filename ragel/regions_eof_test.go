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
