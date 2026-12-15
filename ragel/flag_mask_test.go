package ragel

import "testing"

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
