package ragel

import (
	"math"
	"reflect"
	"testing"
)

func testRollupSpec(window int) RollupSpec {
	s := RollupSpec{MaxWidth: 64, Window: window, FoldedSketch: true}
	for b := range s.Symbols {
		s.Symbols[b] = RollupSymbol{Class: 1 + uint8(b&1), Counts: 1, Split: uint8(b & 3), Tags: 1 << uint(b&7)}
	}
	for i := 1; i <= 2; i++ {
		for j := 1; j <= 2; j++ {
			s.Edges[i][j] = RollupEdge{Counts: 1, Channels: 1 << uint((i-1)*2+j-1)}
		}
	}
	return s
}

// The oracle uses ordinary materialized numeric fixtures only in tests.
// Global and local sums intentionally use different iteration orders.
func testRollupBits(b []byte, local bool) float64 {
	var f [256]int
	var order []int
	for _, v := range b {
		if local && f[v] == 0 {
			order = append(order, int(v))
		}
		f[v]++
	}
	if !local {
		for v := range f {
			if f[v] != 0 {
				order = append(order, v)
			}
		}
	}
	var total float64
	for _, v := range order {
		c := float64(f[v])
		total += float64(c * math.Log2(c))
	}
	n := float64(len(b))
	if local {
		return max(0., math.Log2(n)-float64(total*(1/n)))
	}
	return max(0., math.Log2(n)-total/n)
}

func TestRollupWindowOrder(t *testing.T) {
	var src [64]byte
	for _, win := range []int{0, 2, 4, 6, 12, 24, 32} {
		p, err := CompileRollup(testRollupSpec(win))
		if err != nil {
			t.Fatal(err)
		}
		for k := 1; k <= 9; k++ {
			var r rollupState
			r.reset(p)
			for i := range src {
				src[i] = byte((i*i + 3*i + k + i/9) % (2*k + 1) * 13)
				r.put(src[i])
				n := i + 1
				out := r.finish()
				if !out.Complete || out.Width != n || out.Counts != uint64(2*n-1) || out.Entropy != testRollupBits(src[:n], false) {
					t.Fatalf("width %d pattern %d window %d: invalid histogram", n, k, win)
				}
				var want float64
				if win != 0 && n >= 2*win {
					lo, hi := 8., 0.
					for start := 0; start+win <= n; start += win / 2 {
						h := testRollupBits(src[start:start+win], true)
						lo, hi = min(lo, h), max(hi, h)
					}
					want = hi - lo
				}
				if out.Spread != want {
					t.Fatalf("width %d pattern %d window %d: spread %g want %g", n, k, win, out.Spread, want)
				}
			}
		}
	}
}

func TestRollupLifecycle(t *testing.T) {
	spec := testRollupSpec(24)
	spec.Symbols[255] = RollupSymbol{}
	p, err := CompileRollup(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Symbols[0] = RollupSymbol{}
	const n = 7
	src := [n]byte{0, 0, 1, 0, 3, 2, 0}
	var r RollupReader
	checkWidth := func(n int) {
		if x := r.Finish(); x != (Rollup{Width: n}) {
			t.Fatalf("published partial facts for width %d", n)
		}
	}
	r.Reset(nil)
	r.Put(1)
	checkWidth(1)
	r.Reset(p)
	checkWidth(0)
	for _, b := range src {
		r.Put(b)
	}
	first := r.Finish()
	if !first.Complete || first.Width != n || first.Tags != 15 || first.Split != [2]RollupSplit{{1, 2}, {0, 2}} ||
		first.Adjacent != 1 || first.Lag3 != 2 || first.Channels != 2|(2<<8)|(2<<16) || first != r.Finish() {
		t.Fatalf("unexpected counters %+v", first)
	}
	fork := r
	r.Put(255)
	r.Put(1)
	checkWidth(n + 2)
	if fork.Finish() != first {
		t.Fatal("copy shared mutable state")
	}
	r.Reset(p)
	for i := 0; i < 64; i++ {
		r.Put('a')
	}
	if got := r.Finish(); !got.Complete || got.Counts != 127 || got.Entropy != 0 || got.Spread != 0 || got.Adjacent != 63 || got.Lag3 != 61 {
		t.Fatalf("limit %+v", got)
	}
	for i := 65; i <= 1000; i++ {
		r.Put('a')
		checkWidth(i)
	}
	r.Reset(p)
	for _, b := range src {
		r.Put(b)
	}
	if r.Finish() != first {
		t.Fatal("leaked field or view")
	}
}

func TestRollupPlanBounds(t *testing.T) {
	for i, edit := range []func(*RollupSpec){
		func(s *RollupSpec) { s.MaxWidth = 0 },
		func(s *RollupSpec) { s.MaxWidth = 65 },
		func(s *RollupSpec) { s.Window = 3 },
		func(s *RollupSpec) { s.Window = 34 },
		func(s *RollupSpec) { s.Symbols[0].Split = 4 },
		func(s *RollupSpec) { s.Symbols[1].Class = 8 },
		func(s *RollupSpec) { s.Symbols[1].Class = 0 },
		func(s *RollupSpec) { s.Edges[0][1].Counts = 1 },
		func(s *RollupSpec) { s.Symbols = [256]RollupSymbol{} },
	} {
		s := testRollupSpec(24)
		edit(&s)
		if _, err := CompileRollup(s); err == nil {
			t.Fatalf("accepted invalid declaration %d", i)
		}
	}
	s := testRollupSpec(24)
	s.MaxWidth = 7
	s.FoldedSketch = false
	p, err := CompileRollup(s)
	if err != nil {
		t.Fatal(err)
	}
	var r rollupState
	r.reset(p)
	for i := 0; i < 7; i++ {
		r.put(byte(i))
	}
	if out := r.finish(); !out.Complete || out.Sketch != [12]int16{} || out.Spread != 0 {
		t.Fatal("disabled plan")
	}
	r.put(8)
	if out := r.finish(); out != (Rollup{Width: 8}) {
		t.Fatal("partial result after custom limit")
	}
}

func TestRollupAllocations(t *testing.T) {
	p, err := CompileRollup(testRollupSpec(24))
	if err != nil {
		t.Fatal(err)
	}
	var got Rollup
	allocs := testing.AllocsPerRun(25, func() {
		var r rollupState
		r.reset(p)
		for i := 0; i < 64; i++ {
			r.put(byte(i % 11))
		}
		got = r.finish()
	})
	if allocs != 0 || !got.Complete {
		t.Fatalf("allocations %v", allocs)
	}
}

// Detached facts may cross a numeric-only boundary. In particular a
// projection must not acquire the plan, the rolling history or a byte
// accessor through either a nested field or a method.
func TestRollupDetached(t *testing.T) {
	var check func(reflect.Type)
	check = func(typ reflect.Type) {
		t.Helper()
		if reflect.PointerTo(typ).NumMethod() != 0 {
			t.Fatalf("unexpected method on %s", typ)
		}
		switch typ.Kind() {
		case reflect.Array:
			if typ.Elem().Kind() == reflect.Uint8 || typ.Elem().Kind() == reflect.Int32 {
				t.Fatalf("byte or rune buffer in result %s", typ)
			}
			check(typ.Elem())
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				check(typ.Field(i).Type)
			}
		case reflect.Bool, reflect.Int, reflect.Uint64, reflect.Uint8, reflect.Int16, reflect.Float64:
		default:
			t.Fatalf("unexpected result capability %s", typ)
		}
	}
	check(reflect.TypeFor[Rollup]())
	t.Logf("plan %d, field state %d, detached result %d bytes", reflect.TypeFor[RollupPlan]().Size(), reflect.TypeFor[rollupState]().Size(), reflect.TypeFor[Rollup]().Size())
}

func TestRollupMaximumBins(t *testing.T) {
	p, err := CompileRollup(testRollupSpec(24))
	if err != nil {
		t.Fatal(err)
	}
	var r rollupState
	for _, stride := range []int{1, 3, 7} {
		r.reset(p)
		for i := 0; i < 64; i++ {
			// All 32 counters active at the final symbol, crossing the
			// full byte alphabet including zero and the upper half.
			r.put(byte(8*((i*stride)%32) + i%8))
			if i == 31 && r.used != 0 {
				t.Fatal("singleton consumed counter")
			}
		}
		v := r.finish()
		if r.used != 32 || v.Entropy != 5 || v.Spread != 0 || !v.Complete {
			t.Fatalf("maximum bins %d entropy %g spread %g", r.used, v.Entropy, v.Spread)
		}
	}
	r.reset(p)
	for i := 0; i < 64; i++ {
		r.put(byte(255 - i))
	}
	if v := r.finish(); r.used != 0 || v.Entropy != 6 || v.Spread != 0 {
		t.Fatal("unexpected evidence from singleton histogram")
	}
}
