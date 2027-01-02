package ragel_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestRegionPlanBinding(t *testing.T) {
	p, flag := regionProgram(t)
	other, _ := regionProgram(t)
	s, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var lut [256]byte
	for i := range lut {
		lut[i] = byte(i % 6)
	}
	base := ragel.StreamOptions{CollectMorphology: true, RoleLUT: &lut, EnableInlineDecode: true, EnableSketch12: true, EnableWindowEntropy: true, EnableSyntaxWindow: true, EnableBase64Peek: true, SkipLegacyMaterialize: true}
	bad, err := other.CompileRegionPlan(base)
	if err != nil {
		t.Fatal(err)
	}
	visit := func(int, []byte, *ragel.Scratch) {}
	for _, wrong := range []*ragel.RegionPlan{nil, {}, bad} {
		if s.BeginPlan(0, wrong, ragel.RegionLimits{}, visit) == nil {
			t.Fatal("accepted invalid or foreign plan")
		}
	}
	var wantLUT = lut
	var plans [2]*ragel.RegionPlan
	for i := range plans {
		o := base
		if i == 1 {
			o.MaxDecodeBytes = 7
			o.EnableSyntaxWindow = false
			o.EnableMorpheme = true
			o.LazyMorpheme = true
		}
		plans[i], err = p.CompileRegionPlan(o)
		if err != nil {
			t.Fatal(err)
		}
	}
	lut['a'] = 255
	if _, err = p.CompileRegionPlan(base); err == nil {
		t.Fatal("accepted invalid roles")
	}
	if s.BeginPlan(0, plans[0], ragel.RegionLimits{MaxBytes: -1}, visit) == nil || s.BeginPlan(0, plans[0], ragel.RegionLimits{}, nil) == nil {
		t.Fatal("accepted invalid request")
	}
	opts := base
	opts.RoleLUT = &wantLUT
	parts := [][]byte{[]byte("bl"), []byte("ue"), nil, []byte("blue"), []byte("aaaa+bl%75e"), []byte("bl%75e"), []byte("bl\u005cu0075e"), bytes.Repeat([]byte("light blue %2b label "), 243)}
	type result struct {
		stats     ragel.StreamStats
		view      string
		raw, norm bool
	}
	for _, i := range []int{1, 0, 1, 0} {
		local := opts
		if i == 1 {
			local.MaxDecodeBytes = 7
			local.EnableSyntaxWindow = false
			local.EnableMorpheme = true
			local.LazyMorpheme = true
		}
		var reference []result
		var stats ragel.RegionStats
		for pass := 0; pass < 4; pass++ {
			var got []result
			collect := func(j int, raw []byte, sc *ragel.Scratch) {
				if j != len(got) || !bytes.Equal(raw, parts[j%len(parts)]) {
					t.Fatal("field order changed")
				}
				got = append(got, result{sc.Stats, string(sc.NormBytes()), sc.TrackHasFlag(ragel.TrackRaw, flag), sc.TrackHasFlag(ragel.TrackDecoded, flag)})
			}
			limit := ragel.RegionLimits{MaxRegions: 29}
			if pass == 0 || pass == 3 {
				err = s.Begin(0, local, limit, collect)
			} else {
				err = s.BeginPlan(0, plans[i], limit, collect)
			}
			if err != nil {
				t.Fatal(err)
			}
			if s.BeginPlan(0, plans[0], limit, visit) == nil {
				t.Fatal("accepted nested plan")
			}
			if pass == 1 && !s.EnableArena() {
				t.Fatal("arena unavailable")
			}
			if pass == 2 && !s.ReuseUnobservedRegions() {
				t.Fatal("sharing unavailable")
			}
			for j := 0; j < 37; j++ {
				in := parts[j%len(parts)]
				var ok bool
				switch j % 4 {
				case 0:
					ok, err = s.PushLiteralPlus(j, in)
				case 1:
					ok, err = s.PushNoMorpheme(j, in)
				case 2:
					ok, err = s.PushJSONString(j, in)
				default:
					ok, err = s.Push(j, in)
				}
				if err != nil || ok != (j < 29) {
					t.Fatalf("push %d %v %v", j, ok, err)
				}
			}
			r, err := s.Finish()
			if err != nil {
				t.Fatal(err)
			}
			if pass == 0 {
				reference = got
				stats = r
				continue
			}
			if stats != r || !slices.Equal(reference, got) {
				t.Fatalf("profile %d pass %d: stats %+v vs %+v", i, pass, r, stats)
			}
		}
	}
}

func TestRegionPlanCopiesRejectMasks(t *testing.T) {
	p, flag := regionProgram(t)
	s, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var mask [ragel.FlagWords]uint64
	mask[flag>>6] = 1 << (flag & 63)
	opts := ragel.StreamOptions{EnableZeroSignalFast: true, ZeroSignalRejectFlags: &mask, CollectMorphology: true, SkipLegacyMaterialize: true}
	compiled, err := p.CompileRegionPlan(opts)
	if err != nil {
		t.Fatal(err)
	}
	clear(mask[:])
	for _, planned := range []bool{true, false, true} {
		called := false
		visit := func(_ int, _ []byte, sc *ragel.Scratch) {
			called = true
			if sc.Stats.ZeroSignalCertified == planned {
				t.Fatalf("planned %v, certified %v", planned, sc.Stats.ZeroSignalCertified)
			}
		}
		if planned {
			err = s.BeginPlan(0, compiled, ragel.RegionLimits{}, visit)
		} else {
			err = s.Begin(0, opts, ragel.RegionLimits{}, visit)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.PushZeroSignal(0, []byte("blue fabric is ready for delivery")); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Finish(); err != nil || !called {
			t.Fatal(err, called)
		}
	}
}
