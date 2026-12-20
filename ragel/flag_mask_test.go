package ragel

import "testing"

func TestFlagWordBounds(t *testing.T) {
	var sc Scratch
	c := ActionCtx{tr: &sc.rawTrack}
	for i := 0; i <= int(^FlagID(0)); i++ {
		f := FlagID(i)
		c.SetFlag(f)
		valid := i < MaxFlags
		if c.HasFlag(f) != valid || sc.HasFlag(f) != valid || sc.HasUnfencedFlag(f) != valid ||
			sc.TrackHasFlag(TrackRaw, f) != valid || sc.TrackHasUnfencedFlag(TrackRaw, f) != valid {
			t.Fatalf("set flag %d", i)
		}
		c.ClearFlag(f)
		if c.HasFlag(f) || sc.HasFlag(f) || sc.HasUnfencedFlag(f) {
			t.Fatalf("clear flag %d", i)
		}
	}
	c.SetFlag(0)
	c.SetFlag(MaxFlags - 1)
	c.ClearFlag(MaxFlags)
	c.ClearFlag(^FlagID(0))
	if !c.HasFlag(0) || !c.HasFlag(MaxFlags-1) {
		t.Fatal("out-of-range ID wrapped onto a live flag")
	}
}

func TestTrackHasAnyFlag(t *testing.T) {
	var sc Scratch
	sc.decTrack.trackRuntime = new(trackRuntime)
	sc.b64Track.trackRuntime = new(trackRuntime)
	var empty *Scratch
	ids := []FlagID{0, 63, 64, 64, 65, MaxFlags - 1, MaxFlags, ^FlagID(0)}
	mask := BuildFlagMask(ids...)
	if empty.TrackHasAnyFlag(TrackRaw, &mask) || sc.TrackHasAnyFlag(TrackRaw, nil) {
		t.Fatal("nil probe")
	}
	for _, tr := range [...]TrackKind{TrackRaw, TrackDecoded, TrackBase64} {
		sc.Stats.HasDecoded, sc.Stats.B64Len = true, 1
		track := sc.trackPtr(tr)
		for i := 0; i < MaxFlags; i++ {
			track.flags[i>>6] = uint64(1) << uint(i&63)
			one := BuildFlagMask(FlagID(i))
			for _, other := range [...]TrackKind{TrackRaw, TrackDecoded, TrackBase64} {
				var want bool
				for _, f := range ids {
					want = want || sc.TrackHasFlag(other, f)
				}
				if got := sc.TrackHasAnyFlag(other, &mask); got != want {
					t.Fatalf("track %d/%d bit %d got %v want %v", tr, other, i, got, want)
				}
				if sc.TrackHasAnyFlag(other, &one) != (tr == other) {
					t.Fatalf("wrong track for %d:%d", tr, i)
				}
			}
			sc.Stats.HasDecoded, sc.Stats.B64Len = false, 0
			if tr != TrackRaw && sc.TrackHasAnyFlag(tr, &one) {
				t.Fatal("stale track matched")
			}
			sc.Stats.HasDecoded, sc.Stats.B64Len = true, 1
			track.flags[i>>6] = 0
		}
	}
}

func TestFlagUnionOnlyIncludesActiveTracks(t *testing.T) {
	var sc Scratch
	sc.Stats.HasDecoded, sc.Stats.B64Len = true, 1
	if sc.HasFlag(1) || sc.HasUnfencedFlag(1) {
		t.Fatal("an unallocated track contributed a flag")
	}
	sc.decTrack.trackRuntime = new(trackRuntime)
	sc.b64Track.trackRuntime = new(trackRuntime)
	for i := 0; i < FlagWords; i++ {
		for j, tr := range []*trackRuntime{&sc.rawTrack, sc.decTrack.trackRuntime, sc.b64Track.trackRuntime} {
			tr.flags[i] = 1 << ((i + 23*j) % 64)
			tr.unfFlags[i] = 1 << ((i + 11*j + 3) % 64)
		}
	}
	for enabled := 0; enabled < 4; enabled++ {
		sc.Stats.HasDecoded, sc.Stats.B64Len = enabled&1 != 0, enabled>>1
		for f := FlagID(0); f <= MaxFlags; f++ {
			var any, unfenced bool
			for tr := TrackRaw; tr <= TrackBase64; tr++ {
				any = any || sc.TrackHasFlag(tr, f)
				unfenced = unfenced || sc.TrackHasUnfencedFlag(tr, f)
			}
			if sc.HasFlag(f) != any || sc.HasUnfencedFlag(f) != unfenced {
				t.Fatalf("enabled=%d flag=%d", enabled, f)
			}
		}
	}
}

func TestTrackEffects(t *testing.T) {
	var sc Scratch
	sc.decTrack.trackRuntime = new(trackRuntime)
	sc.b64Track.trackRuntime = new(trackRuntime)
	var empty *Scratch
	if flags, slots, chains := empty.TrackEffects(TrackRaw, nil, nil); flags || slots || chains != 0 {
		t.Fatal("nil probe")
	}
	for kind := TrackRaw; kind <= TrackBase64; kind++ {
		sc.Stats.HasDecoded, sc.Stats.B64Len = true, 1
		tr := sc.trackPtr(kind)
		c := ActionCtx{tr: tr, sc: &sc, trackKind: kind}
		tr.dirtyChainMask[0] = uint64(1) << uint(61+kind)
		for i := 0; i < MaxFlags; i++ {
			f, s := FlagID(i), SlotID(i%MaxSlots)
			fm := BuildFlagMask(f)
			var sm [MaxSlots / 64]uint64
			sm[s>>6] = 1 << (s & 63)
			c.SetFlag(f)
			c.SetSlot(s, -1)
			for k := TrackRaw; k <= TrackBase64; k++ {
				a, b, m := sc.TrackEffects(k, &fm, &sm)
				if a != sc.TrackHasAnyFlag(k, &fm) || b != (sc.TrackSlot(k, s) != 0) || m != sc.TrackActiveChainMask(k) {
					t.Fatalf("track %d/%d, flag %d slot %d", kind, k, f, s)
				}
			}
			c.ClearFlag(f)
			if a, b, m := sc.TrackEffects(kind, &fm, &sm); a || !b || m != tr.dirtyChainMask[0] {
				t.Fatal("flag cleared before EOF")
			}
			c.AddSlot(s, 1)
			if a, b, _ := sc.TrackEffects(kind, &fm, &sm); a || b {
				t.Fatal("dirty slot with zero value")
			}
		}
		tr.chainHits = make([]uint16, 65)
		if a, b, m := sc.TrackEffects(kind, nil, nil); a || b || m != ^uint64(0) {
			t.Fatal("large chain set")
		}
		sc.Stats.HasDecoded, sc.Stats.B64Len = false, 0
		if kind != TrackRaw {
			if a, b, m := sc.TrackEffects(kind, nil, nil); a || b || m != 0 {
				t.Fatal("unavailable track")
			}
		}
	}
}
