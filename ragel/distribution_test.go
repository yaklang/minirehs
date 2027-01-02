package ragel

import (
	"math"
	"testing"
)

func testDistributionSpec(w int) DistributionSpec {
	s := DistributionSpec{RollupSpec: testRollupSpec(w)}
	s.MaxWidth = 2047
	if w != 0 {
		s.AdaptiveAfter, s.Divisor = 512, 32
	}
	for b := range s.Symbols {
		s.ExtraTags[b] = 1 << ((b >> 2) & 7)
		s.AlternativeLag2[b] = b%3 == 0
	}
	return s
}

// The reference materializes the whole fixture. It never inspects any
// reader state, compiler tables or selected stride.
func referenceDistribution(s DistributionSpec, src []byte) (v Distribution) {
	n := len(src)
	v.Width = n
	v.OverLimit = n > s.MaxWidth
	if n == 0 || v.OverLimit {
		return v
	}
	for i, b := range src {
		op := s.Symbols[b]
		if op.Class == 0 {
			return Distribution{Width: n}
		}
		var edge RollupEdge
		if i > 0 {
			edge = s.Edges[s.Symbols[src[i-1]].Class][op.Class]
			if src[i-1] == b {
				v.Adjacent++
			}
		}
		if i >= 3 && src[i-3] == b {
			v.Lag3++
			v.Periodic++
		} else if i >= 2 && s.AlternativeLag2[b] && src[i-2] == b {
			v.Periodic++
		}
		for j := range v.Counts {
			v.Counts[j] += uint16(op.Counts>>j&1) + uint16(edge.Counts>>j&1)
			v.Channels[j] += uint16(edge.Channels >> j & 1)
		}
		flags := uint16(op.Tags) | uint16(s.ExtraTags[b])<<8
		v.Tags |= flags
		if i == 0 {
			v.FirstTags = flags
		}
		v.LastTags = flags
		for j := range v.Split {
			if op.Split>>j&1 != 0 {
				v.Split[j].Total++
				if i < n/2 {
					v.Split[j].Head++
				}
			}
		}
	}
	v.Entropy = testRollupBits(src, false)
	if w := s.Window; w != 0 && n >= 2*w {
		stride := w / 2
		if s.AdaptiveAfter != 0 && n > s.AdaptiveAfter {
			stride = n / s.Divisor
		}
		lo, hi := 8., 0.
		for j := 0; j+w <= n; j += stride {
			h := testRollupBits(src[j:j+w], true)
			lo = math.Min(h, lo)
			hi = math.Max(h, hi)
		}
		v.Spread = hi - lo
	}
	if s.FoldedSketch {
		if n < 3 {
			var g uint32
			for _, c := range src {
				if c >= 'A' && c <= 'Z' {
					c += 32
				}
				g = g<<8 | uint32(c)
			}
			endShortGram(&v.Sketch, n, g)
		} else {
			for _, size := range []int{3, 4} {
				for j := size; j <= n; j++ {
					var key uint64
					for _, c := range src[j-size : j] {
						if 'A' <= c && c <= 'Z' {
							c += 32
						}
						key = key<<8 | uint64(c)
					}
					if size == 3 {
						h := sketchHash3(key)
						v.Sketch[h%12] += 4 - int16(h>>5&1)*8
					} else {
						h := sketchHash4(key)
						v.Sketch[h%12] += 3 - int16(h>>6&1)*6
					}
				}
			}
		}
	}
	v.Complete = true
	return v
}

func TestDistributionWidths(t *testing.T) {
	var data [4097]byte
	for i := range data {
		x := uint32(i*7331) + 1
		x ^= x << 11
		x ^= x >> 7
		data[i] = byte(x*1503>>12) % byte(1+(i/49)%93)
	}
	for _, w := range []int{0, 2, 14, 24, 32} {
		s := testDistributionSpec(w)
		p, err := CompileDistribution(s)
		if err != nil {
			t.Fatal(err)
		}
		var r DistributionReader
		r.Reset(p)
		for i := 0; i <= s.MaxWidth+1; i++ {
			if i > 0 {
				r.Put(data[i-1])
			}
			if w != 24 && i > 96 && i%97 != 0 && i < 2046 {
				continue
			}
			want := referenceDistribution(s, data[:i])
			if out := r.Finish(); out != want {
				t.Fatalf("stream width %d window %d\ngot %+v\nwant %+v", i, w, out, want)
			}
			if out := p.Project(data[:i]); out != want {
				t.Fatalf("known width %d window %d\ngot %+v\nwant %+v", i, w, out, want)
			}
		}
	}
	s := testDistributionSpec(32)
	s.MaxWidth, s.Divisor = 4096, 64
	p, err := CompileDistribution(s)
	if err != nil {
		t.Fatal(err)
	}
	clear(data[:])
	if p.Project(data[:4096]) != referenceDistribution(s, data[:4096]) {
		t.Fatal("counter width or sketch overflow")
	}
}

func TestDistributionOrderAndForks(t *testing.T) {
	for _, w := range []int{2, 4, 6, 10, 22, 24, 32} {
		for _, repeat := range []int{1, 2, 3, 7, 15, 16, 17, 24, 31, 32, 33, 127, 256} {
			s := testDistributionSpec(w)
			s.Divisor, s.AdaptiveAfter = 0, 0
			s.MaxWidth = 4096
			p, err := CompileDistribution(s)
			if err != nil {
				t.Fatal(err)
			}
			var a [549]byte
			for i := range a {
				a[i] = byte(i % repeat)
			}
			var x DistributionReader
			x.Reset(p)
			x.Feed(a[:222])
			y := x
			x.Feed(a[222:])
			if x.Finish() != referenceDistribution(s, a[:]) {
				t.Fatalf("w %d period %d", w, repeat)
			}
			clear(a[222:])
			for j := 222; j < len(a); j += 13 {
				y.Feed(a[j:min(j+13, len(a))])
			}
			if y.Finish() != referenceDistribution(s, a[:]) {
				t.Fatalf("fork w %d period %d", w, repeat)
			}
		}
	}
}

func TestDistributionLifecycle(t *testing.T) {
	s := testDistributionSpec(24)
	for _, fn := range []func(*DistributionSpec){
		func(d *DistributionSpec) { d.MaxWidth = 4097 }, func(d *DistributionSpec) { d.Divisor = 0 },
		func(d *DistributionSpec) { d.Divisor = 17 }, func(d *DistributionSpec) { d.Window = 0 },
		func(d *DistributionSpec) { d.Symbols[4] = RollupSymbol{} }, func(d *DistributionSpec) { d.AdaptiveAfter = 1 },
	} {
		c := s
		fn(&c)
		if _, e := CompileDistribution(c); e == nil {
			t.Fatal("invalid distribution accepted")
		}
	}
	s.Symbols[0], s.ExtraTags[0], s.AlternativeLag2[0] = RollupSymbol{}, 0, false
	p, e := CompileDistribution(s)
	if e != nil {
		t.Fatal(e)
	}
	s.Symbols[0] = RollupSymbol{Class: 1}
	var r DistributionReader
	r.Reset(p)
	r.Feed([]byte{1, 0, 2})
	if r.Finish() != (Distribution{Width: 3}) {
		t.Fatal("excluded symbol leaked results")
	}
	r.Feed(make([]byte, 2048))
	if v := r.Finish(); !v.OverLimit || v.Complete {
		t.Fatal("early exclusion hid overflow")
	}
	r.ResetSized(p, 4)
	r.Feed([]byte{1, 2})
	if r.Finish() != (Distribution{Width: 2}) {
		t.Fatal("published partial")
	}
	r.Feed([]byte{1, 2})
	if !r.Finish().Complete {
		t.Fatal("premature finish mutated state")
	}
	var data [2047]byte
	for i := range data {
		data[i] = byte(i%31 + 1)
	}
	if n := testing.AllocsPerRun(100, func() {
		r.Reset(p)
		r.Feed(data[:])
		if r.Finish() != p.Project(data[:]) {
			panic("projection mismatch")
		}
	}); n != 0 {
		t.Fatalf("%.1f allocations", n)
	}
}
