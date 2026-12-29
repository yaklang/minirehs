package ragel

import "testing"

func TestPartitionAndIndependentSplits(t *testing.T) {
	var classes [256]uint8
	s := RollupSpec{MaxWidth: 64, Partition: &classes}
	for i := range classes {
		classes[i] = uint8(i % 6)
		s.Symbols[i] = RollupSymbol{Class: 1, Split: uint8(i % 4)}
	}
	p, err := CompileRollup(s)
	if err != nil {
		t.Fatal(err)
	}
	classes[0] = 6
	if _, err = CompileRollup(s); err == nil {
		t.Fatal("out-of-range partition accepted")
	}
	var r RollupReader
	r.Reset(p)
	for n := 1; n <= 64; n++ {
		r.Put(byte(n - 1))
		x := r.Finish()
		var groups [6]RollupSplit
		for i := 0; i < n; i++ {
			g := &groups[i%6]
			g.Total++
			if i < n/2 {
				g.Head++
			}
		}
		if !x.Complete || !x.Partitioned || x.Groups != groups || int(x.Split[0].Total) != n/2 {
			t.Fatalf("n=%d got %+v", n, x)
		}
	}
	r.Put('x')
	if r.Finish().Partitioned {
		t.Fatal("carried a partial distribution past the budget")
	}
}
