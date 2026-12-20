package ragel

import (
	"bytes"
	"math/rand"
	"testing"
)

// Force every spill slot in turn, including the offset at the end of
// input. Read the block while growing and again after all promotions.
func TestCompactEndpointTable(t *testing.T) {
	for _, limit := range []int{denseNormLimit + 1, denseNormLimit + 127, 65535, 65536, 65537, 131081} {
		table := make([]int32, normEndpointWords(limit))
		bitmap := make([]int32, bitmapEndpointWords(limit))
		if len(table) > limit*3/8+5 || len(bitmap) > limit*11/128+11 {
			t.Fatal("unexpected word budget")
		}
		want := make([]int32, limit)
		rng := rand.New(rand.NewSource(int64(limit)))
		for pass := 0; pass < 7; pass++ {
			var v int32
			for i := range want {
				switch pass {
				case 0:
					if i&15 == 1+i/16%15 && int(v) <= limit-256 {
						v += 256
					}
				case 1:
					v = int32(i + 1)
				case 2:
					v = min(int32(limit), v+int32(rng.Intn(3)))
				case 3:
					if i&15 == 1 && int(v) <= limit-255 {
						v += 255
					}
				case 4:
					// Including the last valid bit at 2*limit-1.
					v = int32(limit)
				case 5:
					if i == 63 {
						v = int32(limit)
					}
				case 6:
					if i%65 == 0 {
						v = min(int32(limit), v+int32(rng.Intn(65536)))
					}
				}
				want[i] = v
				putNormEndpoint(table, limit, i, v)
				putNormEndpoint(bitmap, limit, i, v)
				if normEndpoint(table, i) != v || normEndpoint(table, i&^15) != want[i&^15] ||
					bitmapEndpoint(bitmap, i) != v || bitmapEndpoint(bitmap, i&^63) != want[i&^63] {
					t.Fatalf("partial pass %d limit %d byte %d", pass, limit, i)
				}
			}
			for i, v := range want {
				if plain, packed := normEndpoint(table, i), bitmapEndpoint(bitmap, i); plain != v || packed != v {
					t.Fatalf("pass %d limit %d byte %d: got %d/%d want %d", pass, limit, i, plain, packed, v)
				}
			}
		}
	}
}

func TestLargeNormRawRange(t *testing.T) {
	for _, bitmap := range []bool{false, true} {
		checkLargeNormRawRange(t, bitmap)
	}
}

func checkLargeNormRawRange(t *testing.T, bitmap bool) {
	b := NewBuilder()
	type span struct{ start, end, from, to int }
	var matches []span
	b.OnMatch(b.Lit("resume"), func(ctx *ActionCtx) {
		if ctx.Track() == TrackDecoded {
			matches = append(matches, span{ctx.MatchStart(), ctx.MatchEnd(), ctx.RawStart(), ctx.RawEnd()})
		}
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ref := p.PureGoView()
	small, err := ref.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	opts := StreamOptions{EnableInlineDecode: true, CompactLargeOffsets: bitmap}
	for _, unit := range [][]byte{
		[]byte("abc/%2572esume%20foo%20%20%5Bplain%5D/"),
		[]byte("abc/%72esume%20\\u65e5/back%25%36%31/"),
		append(append([]byte("xyz/%72esume/*"), bytes.Repeat([]byte("q"), 511)...), []byte("*/one/")...),
	} {
		opts.MaxDecodeBytes = DefaultMaxDecodeBytes
		if _, err := ref.ScanStream(unit, 0, opts, small); err != nil {
			t.Fatal(err)
		}
		n := len(small.NormBytes())
		if n == 0 {
			t.Fatal("missing reference decode")
		}
		for _, program := range []*Program{p, ref} {
			for _, copies := range []int{2, 1 + (65536 / len(unit)), 1 + (131072 / len(unit)), 2048 / len(unit), 1 + (denseNormLimit / len(unit)), 1} {
				raw := bytes.Repeat(unit, copies)
				opts.MaxDecodeBytes = len(raw)
				matches = matches[:0]
				if _, err := program.ScanStream(raw, 0, opts, sc); err != nil {
					t.Fatal(err)
				}
				if sc.bitmapNorm != (bitmap && normEndpointWords(len(raw)) > denseNormLimit) {
					t.Fatalf("unexpected layout after %d bytes, compact=%v", len(raw), bitmap)
				}
				if !bytes.Equal(sc.NormBytes(), bytes.Repeat(small.NormBytes(), copies)) {
					t.Fatalf("normalization differs for %d copies of %d bytes", copies, len(unit))
				}
				for i := range sc.NormBytes() {
					a, z := sc.NormRawRange(i, i+1)
					x, y := small.NormRawRange(i%n, i%n+1)
					off := (i / n) * len(unit)
					if a != x+off || z != y+off {
						t.Fatalf("size %d byte %d: got %d..%d, want %d..%d", len(raw), i, a, z, x+off, y+off)
					}
				}
				if len(matches) != copies {
					t.Fatalf("got %d callbacks, want %d", len(matches), copies)
				}
				for _, m := range matches {
					a, z := sc.NormRawRange(m.start, m.end)
					if a != m.from || z != m.to {
						t.Fatalf("input %d callback %+v want %d..%d", len(raw), m, a, z)
					}
				}
			}
		}
	}
}

func TestCompactLateForkAndLimit(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("late"), b.Lit("end"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	data := append(bytes.Repeat([]byte("abc"), 43692), []byte("%65nd%20rest")...)
	for _, backend := range []*Program{p, p.PureGoView()} {
		sc, err := backend.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		n := len(data) - len("%65nd%20rest")
		for turn, end := range []int{n + 3, n + 5, n + 2, len(data), denseNormLimit, n + 5} {
			opts := StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: end, CompactLargeOffsets: turn&1 != 0}
			if _, err := backend.ScanStream(data, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			if end < n+3 {
				if sc.Stats.HasDecoded {
					t.Fatal("past the explicit budget")
				}
				continue
			}
			for i := 0; i < n; i++ {
				if a, z := sc.NormRawRange(i, i+1); a != i || z != i+1 {
					t.Fatalf("prefix %d mapped to %d..%d", i, a, z)
				}
			}
			if a, z := sc.NormRawRange(n, n+1); a != n || z != n+3 {
				t.Fatalf("late fork mapped to %d..%d", a, z)
			}
			if a, z := sc.NormRawRange(-1, len(data)); a != 0 || z != end {
				t.Fatalf("clamped range mapped to %d..%d, want 0..%d", a, z, end)
			}
		}
	}
}

func TestBitmapEndpointCapacity(t *testing.T) {
	for _, limit := range []int{denseNormLimit + 1, 131072, 2 << 20, 1<<31 - 1} {
		words := bitmapEndpointWords(limit)
		if words >= limit/4 || normEndpointWords(limit) < limit/4 {
			t.Fatal("bitmap and block layouts must have distinct sizes")
		}
		last := uint64(limit)*2 - 1
		bitmapEnd := 1 + (last/256+1)*9
		indexStart := uint64(words) - (uint64(limit)+63)/64
		if bitmapEnd != indexStart || uint64(words)*2 > 1<<31-1 {
			t.Fatalf("limit %d words %d bitmap end %d vs index start %d", limit, words, bitmapEnd, indexStart)
		}
	}
}

func TestBitmapBatchReuse(t *testing.T) {
	p := contentProgram(t)
	for _, backend := range []*Program{p, p.PureGoView()} {
		opts := StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 1 << 20, CompactLargeOffsets: true}
		lanes := []*Scratch{newContentScratch(t, backend), newContentScratch(t, backend), newContentScratch(t, backend)}
		short := []byte("a%62")
		long := append(bytes.Repeat([]byte("a%20"), 40000), []byte("%2562")...)
		middle := append(bytes.Repeat([]byte("c"), 52000), []byte("%62")...)
		inputs := [][]byte{long, middle, short}
		run := func() {
			if err := backend.ScanStreamBatch(inputs, 0, opts, lanes); err != nil {
				t.Fatal(err)
			}
			for i, sc := range lanes {
				n, suffix := len(inputs[i]), 3
				if n == len(long) {
					suffix = 5
				}
				if sc.bitmapNorm != (n == len(long) && opts.CompactLargeOffsets) {
					t.Fatalf("wrong offset table for lane %d, length %d", i, n)
				}
				x := sc.NormBytes()
				from, to := sc.NormRawRange(len(x)-1, len(x))
				if len(x) == 0 || x[len(x)-1] != 'b' || from != n-suffix || to != n {
					t.Fatalf("lane %d: got %d..%d at %d", i, from, to, n)
				}
			}
		}
		run()
		if got := cap(lanes[0].normSpan); got > 2*max(denseNormLimit, bitmapEndpointWords(len(lanes[0].normBuf))) {
			t.Fatal("bitmap used legacy capacity", got)
		}
		for i := 0; i < len(inputs); i++ {
			inputs[0], inputs[1], inputs[2] = inputs[2], inputs[0], inputs[1]
			run()
		}
		opts.CompactLargeOffsets = false
		run()
		opts.CompactLargeOffsets = true
		if n := testing.AllocsPerRun(5, run); n != 0 {
			t.Fatalf("warm batch allocated %g times", n)
		}
	}
}

func BenchmarkLargeNormOffsets(b *testing.B) {
	p := contentProgram(b)
	data := bytes.Repeat([]byte("one%20two%25three/four/"), 16000)
	for _, name := range []string{"block", "bitmap"} {
		sc := newContentScratch(b, p)
		opts := StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: len(data), CompactLargeOffsets: name == "bitmap"}
		scan := func() {
			if _, err := p.ScanStream(data, 0, opts, sc); err != nil {
				b.Fatal(err)
			}
		}
		scan()
		b.Run(name+"/scan", func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			b.ReportMetric(float64(cap(sc.normSpan)*4), "offset-B/worker")
			for i := 0; i < b.N; i++ {
				scan()
			}
		})
		b.Run(name+"/lookup", func(b *testing.B) {
			b.ReportAllocs()
			n := len(sc.NormBytes())
			for i, pos := 0, 0; i < b.N; i++ {
				if a, z := sc.NormRawRange(pos, pos+1); z <= a {
					b.Fatal("empty mapping")
				}
				pos += 503
				if pos >= n {
					pos -= n
				}
			}
		})
	}
}

// Build two source maps with unrelated drops and repeats. Check prefix
// reads while appending and arbitrary intervals after the last append.
func FuzzBitmapEndpoints(f *testing.F) {
	for _, seed := range [][]byte{{0, 0, 255, 255}, {255, 0, 1, 0}, bytes.Repeat([]byte{1, 1}, 129), bytes.Repeat([]byte{0, 0}, 260)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, seq []byte) {
		const limit = 65537
		if len(seq) == 0 || len(seq) > 4096 {
			return
		}
		sc := &Scratch{normBuf: make([]byte, limit), bitmapNorm: true}
		const poison = -1
		words := bitmapEndpointWords(limit)
		storage := make([]int32, 2*words)
		for j := range storage {
			storage[j] = poison
		}
		sc.normRawFrom, sc.normRawTo = storage[:words:words], storage[words:]
		sc.Stats.HasDecoded = true
		sc.Stats.BytesTotal = limit
		var from, to int32
		type span struct{ a, z int32 }
		var want [4096]span
		for i, b := range seq {
			step := int32(b & 63)
			if b&64 != 0 {
				step *= 257
			}
			if b&128 != 0 {
				from = min(int32(limit), from+step)
				to = max(to, from)
			} else {
				to = min(int32(limit), to+step)
			}
			putBitmapEndpoint(sc.normRawFrom, i, from)
			putBitmapEndpoint(sc.normRawTo, i, to)
			sc.Stats.NormLen = i + 1
			want[i] = span{from, to}
			a, z := sc.NormRawRange(i, i+1)
			if a != int(from) || z != int(to) {
				t.Fatalf("append %d %d..%d want %d..%d", i, a, z, from, to)
			}
		}
		for i, b := range seq {
			j := min(i+int(b), len(seq)-1)
			a, z := sc.NormRawRange(i, j+1)
			if a != int(want[i].a) || z != int(want[j].z) {
				t.Fatalf("interval %d..%d got %d..%d", i, j, a, z)
			}
		}
	})
}

// A folded comment consumes an arbitrary source span and emits one blank.
// Place it at both ends and inside a block so the two endpoint tables
// independently cross the one-byte delta limit. Reuse the same scratch
// through a spill followed by a packed block and vice versa.
func TestLiteralEndpointGroups(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("data"), b.Lit("sample"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	for _, excess := range []int{241, 240, 242, 239} {
		for _, at := range []int{0, 7, 15} {
			unit := bytes.Repeat([]byte{'a'}, 64+excess)
			unit[at], unit[at+1] = '/', '*'
			unit[at+excess-1], unit[at+excess] = '*', '/'
			raw := bytes.Repeat(unit, 1+denseNormLimit/len(unit))
			opts := StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: len(raw)}
			if _, err := p.ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			out := sc.NormBytes()
			if len(out) != len(raw)/len(unit)*64 {
				t.Fatalf("excess %d at %d: normalized length %d", excess, at, len(out))
			}
			for i, b := range out {
				j := i % 64
				want := byte('a')
				start := i/64*len(unit) + j
				end := start + 1
				if j > at {
					start += excess
				}
				if j >= at {
					end += excess
				}
				if j == at {
					want = ' '
				}
				if a, z := sc.NormRawRange(i, i+1); b != want || a != start || z != end {
					t.Fatalf("excess %d at %d: byte %d got %x [%d,%d), want %x [%d,%d)", excess, at, i, b, a, z, want, start, end)
				}
			}
		}
	}
}
