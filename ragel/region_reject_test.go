package ragel

import "testing"

func TestRegionRejectMaskScope(t *testing.T) {
	b := NewBuilder()
	blue, amber := b.Flag("blue"), b.Flag("amber")
	b.RuleFlag(blue, b.LitI("blue"))
	b.RuleFlag(amber, b.LitI("amber"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var role [256]uint8
	for i := range role {
		role[i] = uint8(i % 6)
	}
	opts := StreamOptions{EnableZeroSignalFast: true, EnableInlineDecode: true, MaxDecodeBytes: 128 << 10, EnableSketch12: true, EnableWindowEntropy: true, EnableBase64Peek: true, CollectMorphology: true, RoleLUT: &role, SkipLegacyMaterialize: true, MinC99Bytes: 1}
	s, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var program, region [FlagWords]uint64
	program[blue>>6] = 1 << (blue & 63)
	region[amber>>6] = 1 << (amber & 63)
	values := []string{"blue fabric is ready for delivery", "amber fabric is ready for delivery", "plain fabric is ready for delivery"}
	for _, arena := range []bool{false, true} {
		for _, set := range []bool{false, true, false} {
			if set {
				// Program configuration must not retain a mutable caller buffer.
				mask := program
				p.SetZeroSignalRejectFlags(&mask)
				clear(mask[:])
			} else {
				p.SetZeroSignalRejectFlags(nil)
			}
			for _, perMessage := range []bool{true, false, true} {
				opts.ZeroSignalRejectFlags = nil
				if perMessage {
					opts.ZeroSignalRejectFlags = &region
				}
				seen := 0
				if err := s.Begin(0, opts, RegionLimits{}, func(i int, data []byte, sc *Scratch) {
					seen++
					want := !(set && i%3 == 0 || perMessage && i%3 == 1)
					if sc.Stats.ZeroSignalCertified != want {
						t.Errorf("arena=%t program=%t message=%t index=%d: certified=%t, want %t", arena, set, perMessage, i, sc.Stats.ZeroSignalCertified, want)
					}
					if sc.TrackHasFlag(TrackRaw, blue) != (i%3 == 0) || sc.TrackHasFlag(TrackRaw, amber) != (i%3 == 1) {
						t.Errorf("lost track flag at %d", i)
					}
				}); err != nil {
					t.Fatal(err)
				}
				n := len(values)
				if arena {
					if !s.EnableArena() {
						t.Fatal("arena unavailable")
					}
					n = 24
				}
				for i := 0; i < n; i++ {
					if _, err := s.PushZeroSignal(i, []byte(values[i%3])); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := s.Finish(); err != nil {
					t.Fatal(err)
				}
				if seen != n {
					t.Fatalf("visits=%d, want %d", seen, n)
				}
			}
		}
	}
}
