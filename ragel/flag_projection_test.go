package ragel

import "testing"

func TestFlagProjection(t *testing.T) {
	bindings := []FlagOutput{
		{0, 1 << 63}, {7, 6}, {8, 3}, {62, 1 << 61}, {62, 4}, {63, 64},
		{64, 0x800}, {65, 2}, {77, 0}, {MaxFlags - 1, 0x400011},
	}
	p, err := CompileFlagProjection(bindings)
	if err != nil {
		t.Fatal(err)
	}
	saved := append([]FlagOutput(nil), bindings...)
	clear(bindings)
	var raw, dec actionCells
	a := ActionScalars{tracks: [3]*actionCells{&raw, &dec, nil}}
	for k := 0; k < 512; k++ {
		for i := range raw.flags {
			raw.flags[i] = 0xa5566d59750f2f5b * uint64(k+3*i)
			dec.flags[i] = ^raw.flags[i]
		}
		frozen := a.Freeze()
		for _, src := range []ActionScalars{a, frozen.Scalars()} {
			for tr := TrackKind(0); tr <= TrackBase64+1; tr++ {
				var want uint64
				for _, v := range saved {
					if src.Flag(tr, v.Flag) {
						want |= v.Bits
					}
				}
				if got := p.Project(&src, tr); got != want {
					t.Fatalf("pattern=%d track=%d got=%x want=%x", k, tr, got, want)
				}
			}
		}
	}
	if got := testing.AllocsPerRun(100, func() { _ = p.Project(&a, TrackRaw) }); got != 0 {
		t.Fatalf("%g allocations", got)
	}
	if p.Project(nil, TrackRaw) != 0 {
		t.Fatal("missing actions")
	}
	if _, err := CompileFlagProjection([]FlagOutput{{MaxFlags, 1}}); err == nil {
		t.Fatal("accepted out-of-range flag")
	}
}
