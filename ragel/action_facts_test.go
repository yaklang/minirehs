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
