package ragel

import (
	"math/rand"
	"testing"
)

func TestCompiledWordPlan(t *testing.T) {
	r := rand.New(rand.NewSource(1385))
	for _, n := range []int{2, 5, 39, 64} {
		var spec WordSpec
		spec.Stride = n
		for i := range spec.Code {
			if i%5 != 0 {
				spec.Code[i] = byte(1 + r.Intn(n-1))
			}
			spec.Tags[i] = byte(r.Intn(256))
		}
		spec.Count = [4]uint64{0xff, r.Uint64(), r.Uint64(), 1 << 63}
		var adj [256][256]byte
		for i := 0; i < 256; i++ {
			for _, v := range []byte{byte(i + 1), byte(i - 1)} {
				spec.Pairs = append(spec.Pairs, BytePair{byte(i), v, 1}, BytePair{byte(i), v, 8})
				adj[i][v] = 9
			}
		}
		for k := 0; k < 8; k++ {
			rows := make([]uint64, n*n)
			for i := n; i < len(rows); i++ {
				if i%n != 0 {
					rows[i] = r.Uint64() & ((uint64(1) << n) - 2)
				}
			}
			spec.Trigrams = append(spec.Trigrams, rows)
		}
		p, err := CompileWordPlan(spec)
		if err != nil {
			t.Fatal(err)
		}
		for size := 0; size < 300; size++ {
			buf := make([]byte, size)
			r.Read(buf)
			if size >= 6 {
				copy(buf, []byte{1, 2, 3, 4, 5, 6})
			}
			it := p.Words(buf)
			var m [4]uint64
			var count int
			var pairs byte
			for i, b := range buf {
				m[b>>6] |= 1 << (b & 63)
				count += int(spec.Count[b>>6] >> (b & 63) & 1)
				if i > 0 {
					pairs |= adj[buf[i-1]][b]
				}
			}
			for i := 0; i < size; {
				if spec.Code[buf[i]] == 0 {
					i++
					continue
				}
				want := WordSpan{Start: i}
				for i < size && spec.Code[buf[i]] != 0 {
					want.Tags |= spec.Tags[buf[i]]
					if i >= want.Start+2 {
						idx := int(spec.Code[buf[i-2]])*n + int(spec.Code[buf[i-1]])
						for j, rows := range spec.Trigrams {
							if rows[idx]>>spec.Code[buf[i]]&1 != 0 {
								want.Hits |= 1 << j
							}
						}
					}
					i++
				}
				want.End = i
				got, ok := it.Next()
				if !ok || got != want {
					t.Fatalf("size %d: got %+v want %+v", size, got, want)
				}
				tags, hits, ok := p.MatchWord(buf[want.Start:want.End])
				if !ok || tags != want.Tags || hits != want.Hits {
					t.Fatal("word and span disagree")
				}
			}
			if _, ok := it.Next(); ok || it.Mask != m || it.Pairs != pairs || it.Count != count {
				t.Fatal("incomplete word cursor")
			}
		}
	}
}

func TestWordPlanOwnership(t *testing.T) {
	rows := make([]uint64, 9)
	rows[5] = 1 << 1
	s := WordSpec{Stride: 3, Trigrams: [][]uint64{rows}, Pairs: []BytePair{{'a', 'b', 1}}}
	s.Code['a'], s.Code['b'] = 1, 2
	p, err := CompileWordPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	rows[5] = 0
	s.Code['a'] = 0
	if _, h, ok := p.MatchWord([]byte("aba")); !ok || h != 1 {
		t.Fatal("table aliased")
	}
	if _, _, ok := p.MatchWord([]byte("a ba")); ok {
		t.Fatal("separator lost")
	}
	b := []byte("ab a")
	if a := testing.AllocsPerRun(100, func() {
		it := p.Words(b)
		for w, ok := it.Next(); ok; w, ok = it.Next() {
			if w.Hits != 0 {
				panic("crossed boundary")
			}
		}
		if it.Pairs != 1 {
			panic("pair not observed")
		}
	}); a != 0 {
		t.Fatalf("allocs = %v", a)
	}
	for _, v := range []WordSpec{{}, {Stride: 65}, {Stride: 2, Trigrams: [][]uint64{{1}}}, {Stride: 2, Trigrams: [][]uint64{{0, 0, 0, 1}}}, {Stride: 2, Code: [256]byte{2}}} {
		if _, err := CompileWordPlan(v); err == nil {
			t.Error("bad word spec accepted")
		}
	}
}

func TestWordPlanFullPairRowsWithoutTrigrams(t *testing.T) {
	// The last row, the highest code and both flag bytes must coexist.
	spec := WordSpec{Stride: 64}
	spec.Code[255], spec.Tags[255] = 63, 255
	spec.Count[3] = 1 << 63
	for i := 0; i < 256; i++ {
		spec.Pairs = append(spec.Pairs, BytePair{byte(i), 0, 1})
	}
	spec.Pairs = append(spec.Pairs, BytePair{255, 0, 128}, BytePair{0, 255, 2})
	p, err := CompileWordPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.out) > spec.Stride {
		t.Fatal("allocated a trigram cube for an empty vocabulary")
	}
	input := []byte{255, 255, 255, 0, 255}
	if tags, hits, ok := p.MatchWord(input[:3]); !ok || tags != 255 || hits != 0 {
		t.Fatal("incorrect empty projection")
	}
	it := p.Words(input)
	if span, ok := it.Next(); !ok || span != (WordSpan{0, 3, 255, 0}) || it.Pairs != 129 || it.Count != 3 {
		t.Fatal("lost final pair row or delimiter")
	}
	if span, ok := it.Next(); !ok || span != (WordSpan{4, 5, 255, 0}) || it.Pairs != 131 || it.Count != 4 {
		t.Fatal("lost pair across cursor returns")
	}
	if _, ok := it.Next(); ok || it.Pairs != 131 || it.Count != 4 {
		t.Fatal("terminal cursor changed its statistics")
	}
}
