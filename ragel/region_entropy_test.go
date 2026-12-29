package ragel

import "testing"

func TestRegionEntropyRequiresCurrentHistogram(t *testing.T) {
	sc := new(Scratch)
	out := RegionOutput{lane: sc, width: 21}
	sc.Stats.BytesTotal = 21
	if _, ok := out.Facts().Entropy(); ok {
		t.Fatal("absent histogram")
	}
	sc.hasRawEntropy = true
	if h, ok := out.Facts().Entropy(); !ok || h != 0 {
		t.Fatal("true zero")
	}
	sc.cachedRawEntropy = 2.5
	if h, ok := out.Facts().Entropy(); !ok || h != 2.5 {
		t.Fatal("unexpected reduction")
	}
	sc.Stats.ZeroSignalCertified = true
	if _, ok := out.Facts().Entropy(); ok {
		t.Fatal("uncommitted")
	}
	sc.Stats.ZeroSignalCertified = false
	out.width++
	if _, ok := out.Facts().Entropy(); ok {
		t.Fatal("different width")
	}
	if _, ok := (RegionOutput{}).Facts().Entropy(); ok {
		t.Fatal("empty delivery")
	}
}
