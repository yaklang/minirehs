package ragel

import (
	"bytes"
	"slices"
	"testing"
)

func TestPartitionLayoutOutput(t *testing.T) {
	spec := PartitionSpec{Statement: ';', Target: 32, WideTarget: 64, WideAfter: 128, Short: 16, MaxParts: 2, ParagraphMin: 8, MinRun: 2, Surface: SurfaceSpec{Syntax: true}}
	p, err := CompilePartitions(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Layout(nil, 0, 0, PartitionActionsSpec{Prefixes: []string{""}}); err == nil {
		t.Fatal("empty anchor")
	}
	plan, err := p.Layout(nil, 0, 0, PartitionActionsSpec{Trim: " "})
	if err != nil {
		t.Fatal(err)
	}
	x := bytes.Repeat([]byte("abcd;"), 170)
	orig := bytes.Clone(x)
	var dst [200]Partition
	y := plan.Append(x, 16, dst[:0])
	if &y.Intervals()[0] != &dst[0] || y.Parts.Status != 0 || y.Parts.Count() <= spec.MaxParts || y.Complete {
		t.Fatalf("explicit partitions status=%d count=%d", y.Parts.Status, y.Parts.Count())
	}
	if _, ok := y.CompactFlags(); ok {
		t.Fatal("early proof on long field")
	}
	end := 0
	for i := 0; i < y.Parts.Count(); i++ {
		v, ok := y.Parts.At(i)
		if !ok || v.Start != end || v.End <= end || v.End > len(x) || dst[i] != v {
			t.Fatalf("bad interval %d at %d", i, end)
		}
		end = v.End
	}
	if end != len(x) || !bytes.Equal(x, orig) {
		t.Fatal("input incomplete or modified")
	}
	a := plan.Append([]byte("ab"), 0, dst[:])
	if _, ok := a.CompactFlags(); !ok || !a.Complete || a.Parts.Count() != 1 || a.Envelope.Trimmed != 2 {
		t.Fatal("no short proof after storage reuse")
	}
	b := plan.Append(x, 16, nil)
	if !slices.Equal(b.Parts.parts, plan.Append(x, 16, dst[:0]).Parts.parts) {
		t.Fatal("destination changed output")
	}
	if n := plan.Append(nil, 0, dst[:]); n.Parts.Count() != 0 || n.Complete {
		t.Fatal("empty layout retained an interval")
	}
}
