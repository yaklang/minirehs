package ragel

import "testing"

func TestRegionTopKFinalRank(t *testing.T) {
	var k *RegionTopK
	if _, ok := k.FinalRank(0); ok {
		t.Fatal("nil")
	}
	k = new(RegionTopK)
	selection := RegionSelection{MinK: 2, MaxK: 2}
	if err := k.Reset(selection); err != nil {
		t.Fatal(err)
	}
	k.Offer(4, 0.1)
	if _, ok := k.FinalRank(0); ok {
		t.Fatal("open heap")
	}
	k.Offer(2, 0.5)
	finished := k.Finish()
	for i, x := range finished {
		got, ok := k.FinalRank(i)
		if !ok || got != x {
			t.Fatal(i, got, x)
		}
		got.Index = -1
		if again, ok := k.FinalRank(i); !ok || again != x {
			t.Fatal("borrowed")
		}
	}
	if len(finished) != 2 {
		t.Fatal("truncated")
	}
	for _, i := range []int{-1, 2} {
		if _, ok := k.FinalRank(i); ok {
			t.Fatal(i)
		}
	}
	if err := k.Reset(selection); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.FinalRank(0); ok {
		t.Fatal("stale rank")
	}
}
