package ragel

import "testing"

func TestDistributionGroupsAndSyntax(t *testing.T) {
	s := testDistributionSpec(24)
	s.Syntax = true
	var group [256]byte
	for i := range group {
		s.Symbols[i].Split = 0
		group[i] = byte(i % 6)
	}
	table := group
	s.Groups = &table
	plan, err := CompileDistribution(s)
	if err != nil {
		t.Fatal(err)
	}
	table[11] = 6
	if _, err := CompileDistribution(s); err == nil {
		t.Fatal("accepted invalid group")
	}
	table = group
	s.Symbols['s'].Split = 1
	if _, err := CompileDistribution(s); err == nil {
		t.Fatal("accepted ambiguous partition")
	}
	table = [256]byte{}
	var input [2048]byte
	for i := range input {
		input[i] = byte(i*197 + i/32)
	}
	var r DistributionReader
	r.Reset(plan)
	for n := 1; n <= len(input); n++ {
		r.Put(input[n-1])
		x := r.Finish()
		if n > s.MaxWidth {
			if x != (Distribution{Width: n, OverLimit: true}) {
				t.Fatal("partial profile committed")
			}
			continue
		}
		if !x.Complete {
			t.Fatalf("incomplete view at %d", n)
		}
		if n > 260 && n%37 != 0 && n != s.MaxWidth {
			continue
		}
		want := plan.Project(input[:n])
		if x != want {
			t.Fatalf("known and streaming widths disagree at %d", n)
		}
		var mask [4]uint64
		win, _ := ObserveSyntax(input[:n], nil, &mask)
		var counts [6]DistributionSplit
		for i, b := range input[:n] {
			counts[group[b]].Total++
			if i < n/2 {
				counts[group[b]].Head++
			}
		}
		if x.Syntax != win || x.Groups != counts || x.Alphabet != mask {
			t.Fatalf("incorrect layout at %d", n)
		}
	}
	if got := testing.AllocsPerRun(30, func() { r.Reset(plan); r.Feed(input[:513]); _ = r.Finish() }); got != 0 {
		t.Fatalf("layout allocated %g", got)
	}
}
