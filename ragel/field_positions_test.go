package ragel

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestFieldPositions(t *testing.T) {
	var idx FieldPositions
	var classes [MaxFieldPositions]uint32
	rng := rand.New(rand.NewSource(296))
	for i := range classes {
		if i%3 == 0 {
			classes[i] = rng.Uint32() & rng.Uint32()
		}
		idx.add(i, classes[i])
	}
	for i := 0; i < 100000; i++ {
		hi := rng.Intn(len(classes) + 1)
		lo := rng.Intn(hi + 1)
		mask := uint32(1) << rng.Intn(32)
		if i%2 == 0 {
			mask = rng.Uint32()
		}
		if i%9 == 0 {
			mask = 0
		}
		first, last, skip := hi, lo-1, hi
		for j, c := range classes[lo:hi] {
			if c&mask != 0 {
				first = min(first, lo+j)
				last = lo + j
			} else {
				skip = min(skip, lo+j)
			}
		}
		if idx.First(lo, hi, mask) != first || idx.Last(lo, hi, mask) != last || idx.Skip(lo, hi, mask) != skip || lo < hi && idx.At(lo, mask) != (first == lo) {
			t.Fatal(lo, hi, mask, first, last, skip)
		}
	}
}
func TestFieldPositionsCommitted(t *testing.T) {
	s := CompactFieldSpec{Keep: 1, Trim: " ", Count: " ", MaxCount: 2, Terms: []ContextTerm{
		{Text: "end", Marks: 2, Right: "."},
		{Text: "central", Marks: 4},
	}}
	s.Marks['d'] = 1
	p, err := CompileCompactField(s)
	if err != nil {
		t.Fatal(err)
	}
	var dst [600]byte
	var idx FieldPositions
	for n := 1; n <= MaxFieldPositions; n++ {
		r := p.StartIndexed(dst[:], &idx)
		r.Feed(bytes.Repeat([]byte("x"), n-1), false)
		r.Feed([]byte("D"), true)
		if idx.First(0, n, 1) != n-1 || idx.Last(0, n, 1) != n-1 || r.Facts().End != n {
			t.Fatal(n)
		}
	}
	r := p.StartIndexed(dst[:], &idx)
	r.Feed([]byte(" central  END"), false)
	if !idx.At(6, 4) || !idx.At(10, 1) || idx.At(10, 2) {
		t.Fatal("tentative end")
	}
	r.Feed([]byte("."), true)
	if !idx.At(10, 2) || idx.At(511, 1) {
		t.Fatal("end or reuse")
	}
	r = p.StartIndexed(dst[:], &idx)
	if r.Feed(bytes.Repeat([]byte("x"), len(dst)), true) != Overflow || r.Facts().End != MaxFieldPositions {
		t.Fatal(r.Facts())
	}
}
