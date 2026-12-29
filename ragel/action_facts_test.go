package ragel

import "testing"

func TestRegionActionViews(t *testing.T) {
	var sc Scratch
	sc.rawTrack.flags[0] = 1 << 2
	sc.Stats.BytesTotal = 9
	sc.rawTrack.slots[3] = 8
	sc.rawTrack.regs[2] = -6
	sc.decTrack.trackRuntime = new(trackRuntime)
	sc.decTrack.flags[0] = 1 << 3
	sc.b64Track.trackRuntime = new(trackRuntime)
	sc.b64Track.flags[0] = 1 << 4
	o := RegionOutput{lane: &sc, width: 9}
	a := o.Actions()
	if !a.Available(TrackRaw) || a.Available(TrackDecoded) || !a.AnyFlag(2) || a.AnyFlag(3) || a.AnyFlag(4) || a.Flag(10, 2) {
		t.Fatal("uncommitted view")
	}
	sc.Stats.HasDecoded = true
	sc.Stats.B64Len = 5
	a = o.Actions()
	mask := BuildFlagMask(3)
	if !a.Available(TrackDecoded) || !a.Available(TrackBase64) || !a.VisibleFlag(true, 3) || a.VisibleFlag(false, 3) || a.VisibleFlag(true, 4) || !a.AnyFlag(4) || a.Intersects(TrackRaw, &mask) || !a.Intersects(TrackDecoded, &mask) {
		t.Fatal("view confusion")
	}
	if a.Register(TrackRaw, 2) != -6 || a.Slot(TrackRaw, 3) != 8 || a.Slot(TrackDecoded, 3) != 0 || a.Register(11, 2) != 0 || a.Slot(TrackRaw, 65535) != 0 || a.AnyFlag(65535) || a.Flag(TrackRaw, 65535) {
		t.Fatal("invalid register or slot")
	}
	sc.Stats.ZeroSignalCertified = true
	a = o.Actions()
	if a.Available(TrackRaw) || a.AnyFlag(2) {
		t.Fatal("premature actions")
	}
	sc.Stats.ZeroSignalCertified = false
	o.width = 2
	a = o.Actions()
	if a.Available(TrackRaw) {
		t.Fatal("mismatched region")
	}
}

func TestObservationFlagPreservesDecisionMask(t *testing.T) {
	b := NewBuilder()
	ordinary := b.Flag("ordinary")
	passive := b.ObservationFlag()
	b.RuleFlag(passive, b.LitI("green"))
	b.RuleFlag(ordinary, b.LitI("blue"))
	next := b.Flag("later")
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.DecisionFlags(BuildFlagMask(ordinary, passive, next)) != BuildFlagMask(ordinary, next) {
		t.Fatal("passive flag changed decision domain")
	}
	for _, pr := range []*Program{p, p.PureGoView()} {
		sc, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, sample := range []string{"green", "blue", "green", "blue"} {
			if _, err = pr.ScanStream([]byte(sample), 0, StreamOptions{}, sc); err != nil {
				t.Fatal(err)
			}
			a := sc.Actions()
			if a.Flag(TrackRaw, passive) != (sample == "green") || a.Flag(TrackRaw, ordinary) != (sample == "blue") {
				t.Fatal("action leak")
			}
		}
	}
}

func TestRegionChainFacts(t *testing.T) {
	var sc Scratch
	sc.Stats.BytesTotal = 15
	sc.Stats.HasDecoded = true
	sc.Stats.NormLen = 2
	sc.normRawFrom = []int32{0, 3}
	sc.normRawTo = []int32{3, 6}
	r := &sc.rawTrack
	r.chainHits = []uint16{3}
	r.fencedHits = []uint16{1}
	r.unfencedHits = []uint16{2}
	r.chainDepth = []float32{.75}
	r.unfencedDepth = []float32{.5}
	r.unfencedSpanFrom = []int32{1}
	r.unfencedSpanTo = []int32{8}
	r.dirtyChainMask[0] = 1
	r.unfFlags[0] = 8
	r.catHits[1] = 15
	r.catHits[2] = 19
	r.catHits[3] = 7
	r.bigram[0][1] = 8
	sc.decTrack.trackRuntime = new(trackRuntime)
	sc.decTrack.catHits[1] = 9
	sc.decTrack.catHits[4] = 1
	sc.decTrack.bigram[0][1] = 6
	sc.decTrack.bigram[0][2] = 5
	sc.decTrack.dirtyBigramRow = 1
	o := RegionOutput{lane: &sc, width: 15}
	a := o.Actions()
	if c := a.Chain(TrackRaw, 0); c != (ChainProgress{3, 2, 1, .75, .5}) || a.Chain(TrackRaw, 2) != (ChainProgress{}) || a.Chain(TrackBase64, 0) != (ChainProgress{}) {
		t.Fatalf("progress %+v", c)
	}
	if l, h := a.UnfencedSpan(TrackRaw, 0); l != 1 || h != 8 || a.ActiveChains(TrackRaw) != 1 || a.ChainWords(TrackRaw)[0] != 1 || !a.VisibleUnfenced(false, 3) || a.CategoryTotal(TrackRaw, 2) != 15 {
		t.Fatal("actions")
	}
	if l, h := a.UnfencedSpan(TrackBase64, 0); l != -1 || h != -1 {
		t.Fatal("invented span")
	}
	if both, lost, gained, ok := a.CategoryDelta(TrackRaw, TrackDecoded); !ok || both != 1 || lost != 2 || gained != 1 {
		t.Fatal("category delta")
	}
	if both, lost, gained, ok := a.CategoryDelta(TrackDecoded, TrackRaw); !ok || both != 1 || lost != 1 || gained != 2 {
		t.Fatal("reversed category delta")
	}
	if _, _, _, ok := a.CategoryDelta(TrackRaw, TrackBase64); ok {
		t.Fatal("unavailable categories")
	}
	if both, either, ok := o.lane.categoryOverlap(TrackRaw, TrackDecoded); !ok || both != 1 || either != 4 {
		t.Fatal("category overlap")
	}
	var dst [MaxCategories][MaxCategories]uint16
	a.CategoryPairs(&dst, true)
	if dst[0][1] != 8 || dst[0][2] != 5 || r.bigram[0][2] != 0 {
		t.Fatal("aliased pair matrix")
	}
	a.CategoryPairs(&dst, false)
	if dst[0][2] != 0 || dst[0][1] != 8 {
		t.Fatal("stale decoded pair")
	}
	coords := o.Facts().Coordinates()
	if l, h := coords.Original(1, 2); l != 3 || h != 6 {
		t.Fatalf("source %d..%d", l, h)
	}
}
