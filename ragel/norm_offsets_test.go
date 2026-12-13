package ragel

import (
	"bytes"
	"math/rand"
	"testing"
)

// Force every spill slot in turn, including the offset at the end of
// input. Read the block while growing and again after all promotions.
func TestCompactEndpointTable(t *testing.T) {
	for _, limit := range []int{denseNormLimit + 1, 65535, 65536, 65537, 131081} {
		table := make([]int32, normEndpointWords(limit))
		if len(table) > limit*3/8+5 {
			t.Fatal("unexpected word budget")
		}
		want := make([]int32, limit)
		rng := rand.New(rand.NewSource(int64(limit)))
		for pass := 0; pass < 4; pass++ {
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
				}
				want[i] = v
				putNormEndpoint(table, limit, i, v)
				if normEndpoint(table, i) != v || normEndpoint(table, i&^15) != want[i&^15] {
					t.Fatalf("partial pass %d limit %d byte %d", pass, limit, i)
				}
			}
			for i, v := range want {
				if got := normEndpoint(table, i); got != v {
					t.Fatalf("pass %d limit %d byte %d: got %d want %d", pass, limit, i, got, v)
				}
			}
		}
	}
}

func TestLargeNormRawRange(t *testing.T) {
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
	opts := StreamOptions{EnableInlineDecode: true}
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
			for _, copies := range []int{2, 1 + (65536 / len(unit)), 2048 / len(unit), 1 + (denseNormLimit / len(unit)), 1} {
				raw := bytes.Repeat(unit, copies)
				opts.MaxDecodeBytes = len(raw)
				matches = matches[:0]
				if _, err := program.ScanStream(raw, 0, opts, sc); err != nil {
					t.Fatal(err)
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
	data := append(bytes.Repeat([]byte("abc"), 21849), []byte("%65nd%20rest")...)
	for _, backend := range []*Program{p, p.PureGoView()} {
		sc, err := backend.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		n := len(data) - len("%65nd%20rest")
		for _, end := range []int{n + 3, n + 5, n + 2, len(data), denseNormLimit, n + 5} {
			opts := StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: end}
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
