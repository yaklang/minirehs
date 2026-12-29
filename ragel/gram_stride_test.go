package ragel

import (
	"bytes"
	"slices"
	"testing"
)

func TestGramStrideBoundaries(t *testing.T) {
	for _, s := range []GramStrideSpec{
		{Min: 3, Max: 5, BucketBits: 14, PrefixBytes: 64, PrefixStep: 2, TailStarts: 64, Salts: [2]uint64{11, 97}, FoldASCII: true, Space: []byte{'\n'}},
		{Min: 1, Max: 7, BucketBits: 7, PrefixStep: 1, TailStarts: 4, Salts: [2]uint64{3, 17}},
		{Min: 2, Max: 2, BucketBits: 15, PrefixBytes: 64, PrefixStep: 16, TailStarts: 2, Salts: [2]uint64{89, 19}},
	} {
		p, err := CompileGramStride(s)
		if err != nil {
			t.Fatal(err)
		}
		all := bytes.Repeat([]byte("aBCz\n\x00\xff12"), 132)
		for _, n := range []int{0, 1, 2, 3, 4, 5, 6, 17, 61, 62, 63, 64, 65, 66, 67, 73, 97, 98, 99, 100, 130, 131, 132, 194, 256, 409, 1031} {
			raw := all[:n]
			want := make([]uint16, 0, p.Capacity())
			for i := 0; i+s.Min <= n; {
				gram := uint64(1)
				for j, b := range raw[i:min(i+s.Max, n)] {
					if slices.Contains(s.Space, b) {
						b = ' '
					} else if s.FoldASCII && b >= 'A' && b <= 'Z' {
						b += 32
					}
					gram = gram<<8 | uint64(b)
					if j+1 >= s.Min {
						for _, salt := range s.Salts {
							want = append(want, strideKey(gram+salt, (1<<s.BucketBits)-1))
						}
					}
				}
				if n-s.Min+1 <= s.PrefixBytes/s.PrefixStep+s.TailStarts {
					i++
				} else if i < s.PrefixBytes {
					i += s.PrefixStep
				} else {
					i += 1 + (n-s.Min-s.PrefixBytes)/s.TailStarts
				}
			}
			out := make([]uint16, len(want))
			for cut := 0; cut <= n; cut++ {
				r := p.Start(n, out)
				if k, st := r.Feed(raw[:cut], false); k != 0 || st != Partial {
					t.Fatal("premature commit")
				}
				k, st := r.Feed(raw[cut:], true)
				if st != 0 || k != len(want) || !slices.Equal(want, out) || r.Visits() > n {
					t.Fatalf("width %d length %d split %d got %d status %v visits %d", s.Max, n, cut, k, st, r.Visits())
				}
				if _, st = r.Feed(nil, true); st != Invalid {
					t.Fatal("repeated commit")
				}
			}
			if len(want) != 0 {
				if k, st := p.Project(raw, out[:len(out)-1]); k != 0 || st != Overflow {
					t.Fatal("overflow not surfaced")
				}
			}
		}
	}
}

func TestGramStrideInvalid(t *testing.T) {
	good := GramStrideSpec{Min: 2, Max: 3, BucketBits: 13, PrefixStep: 1, TailStarts: 7}
	for _, mutate := range []func(*GramStrideSpec){
		func(s *GramStrideSpec) { s.Min = 0 }, func(s *GramStrideSpec) { s.Max = 8 }, func(s *GramStrideSpec) { s.PrefixStep = 0 },
		func(s *GramStrideSpec) { s.PrefixBytes = 5; s.PrefixStep = 2 }, func(s *GramStrideSpec) { s.TailStarts = 4097 }, func(s *GramStrideSpec) { s.BucketBits = 16 },
	} {
		s := good
		mutate(&s)
		if _, err := CompileGramStride(s); err == nil {
			t.Fatal("invalid plan accepted")
		}
	}
	p, err := CompileGramStride(good)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{-1, 0, 2} {
		r := p.Start(n, nil)
		if _, st := r.Feed([]byte("a"), true); st != Invalid {
			t.Fatal("declared length mismatch")
		}
	}
}

func TestGramStrideClosed(t *testing.T) {
	raw := make([]byte, 4099)
	for i := range raw {
		raw[i] = byte(57*i + i/19)
	}
	for _, v := range [][2]int{{64, 64}, {0, 4}, {1024, 2}, {42, 23}, {2, 1}} {
		p, err := CompileGramStride(GramStrideSpec{Min: 3, Max: 5, PrefixBytes: v[0], PrefixStep: 2, TailStarts: v[1], BucketBits: 11, Salts: [2]uint64{101, 303}, FoldASCII: true, Space: []byte{'\r', '\n', '\t'}})
		if err != nil {
			t.Fatal(err)
		}
		a, b := make([]uint16, p.Capacity()), make([]uint16, p.Capacity())
		for n := 0; n <= len(raw); n++ {
			got, st := p.Project(raw[:n:n], a)
			r := p.Start(n, b)
			if k, st := r.Feed(raw[:n/2], false); k != 0 || st != Partial {
				t.Fatal("early commit")
			}
			want, st2 := r.Feed(raw[n/2:n], true)
			if st != 0 || st2 != 0 || got != want || !slices.Equal(a[:got], b[:want]) {
				t.Fatalf("prefix and tail %v, size %d lengths %d %d", v, n, got, want)
			}
		}
	}
	var empty GramStridePlan
	if k, st := empty.Project(raw, nil); k != 0 || st != Invalid {
		t.Fatal("zero plan")
	}
}
