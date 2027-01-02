package ragel

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"
)

func TestLiteralMaskSuffixParity(t *testing.T) {
	r := rand.New(rand.NewSource(482))
	special := []byte{'a', 'a', 'B', 'b', '\x00', 'c', '%', 0xff, '_', '!', '1'}
	for round := 0; round < 70; round++ {
		spec := []LiteralBit{{0, "A"}, {1, "aA"}, {63, "AaA"}, {64, "a"}, {127, "aaa"}, {127, "bAA"}, {126, "\x00a"}, {65, "\xffb"}}
		var buf []byte
		for i := 0; i < 28; i++ {
			txt := make([]byte, 1+r.Intn(7))
			for j := range txt {
				txt[j] = special[r.Intn(len(special))]
			}
			spec = append(spec, LiteralBit{r.Intn(128), string(txt)})
		}
		for i := 0; i < 440; i++ {
			buf = append(buf, special[r.Intn(len(special))])
		}
		if round%3 == 0 {
			for i := range spec {
				spec[i].Text = "%" + spec[i].Text
			}
		}
		if round%3 == 1 {
			spec = []LiteralBit{{0, "%"}, {1, "%%"}, {4, "%%a"}, {64, "%A"}, {127, "%aA%"}}
		}
		m, err := CompileLiteralMask(spec)
		if err != nil {
			t.Fatal(err)
		}
		fold := func(b []byte) []byte {
			out := bytes.Clone(b)
			for i, c := range out {
				if c >= 'A' && c <= 'Z' {
					out[i] = c + 32
				}
			}
			return out
		}
		pats := make([][]byte, len(spec))
		for j, s := range spec {
			pats[j] = fold([]byte(s.Text))
		}
		var state uint16
		var seen [2]uint64
		fb := fold(buf)
		for i, c := range buf {
			var want [2]uint64
			for j, s := range spec {
				if bytes.HasSuffix(fb[:i+1], pats[j]) {
					want[s.Bit>>6] |= 1 << uint(s.Bit&63)
				}
			}
			var got [2]uint64
			state, got[0], got[1] = m.Step(state, c)
			if got != want {
				t.Fatalf("round %d offset %d got %x, want %x", round, i, got, want)
			}
			seen[0] |= got[0]
			seen[1] |= got[1]
			if i%17 == 0 || i == len(buf)-1 {
				s := buf[:i+1]
				mask, fmask := BuildByteSetMask(string(s)), BuildByteSetMask(string(fb[:i+1]))
				got[0], got[1] = m.Matches(s)
				if seen != got {
					t.Fatalf("raw %d got %x want %x", i, got, seen)
				}
				for _, mm := range []*[4]uint64{&mask, &fmask, nil} {
					got[0], got[1] = m.MatchesMasked(s, mm)
					if seen != got {
						t.Fatalf("masked %d got %x want %x", i, got, seen)
					}
				}
			}
		}
	}
}
func TestLiteralMaskValidation(t *testing.T) {
	for _, in := range [][]LiteralBit{nil, {{1, ""}}, {{-1, "a"}}, {{128, "A"}}, {{1, strings.Repeat("x", 16385)}}, make([]LiteralBit, 4097)} {
		if _, err := CompileLiteralMask(in); err == nil {
			t.Fatal("accepted invalid definition")
		}
	}
	m, err := CompileLiteralMask([]LiteralBit{{63, "aB"}, {64, "aB"}, {127, "ba"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"a", "b", "", "A-B"} {
		if a, b := m.Matches([]byte(s)); (a | b) != 0 {
			t.Fatal("cross-field state leaked")
		}
	}
	in := []byte("abABa")
	if n := testing.AllocsPerRun(100, func() {
		a, b := m.Matches(in)
		if a != 1<<63 || b != 1<<63|1 {
			t.Fatal("mismatch")
		}
	}); n != 0 {
		t.Fatalf("allocated %v", n)
	}
}

// At stride 256, 256 rows use all 16 offset bits. Just one more row
// needs state IDs. Exercise the last row (including the high bit), a
// terminal failure link, and chunked input on both sides of the limit.
func TestLiteralMaskRowEncoding(t *testing.T) {
	for _, n := range []int{2, 25, 160, 255, 256, 401} {
		raw := make([]byte, n)
		for i := range raw {
			raw[i] = byte(i)
		}
		spec := []LiteralBit{{0, string(raw)}, {127, string(raw[n-2:])}}
		if n == 255 || n == 256 {
			// This suffix uses existing nodes at the root, giving n+1 states.
			raw[n-1] = raw[0]
			spec = []LiteralBit{{0, string(raw)}, {127, string(raw[:1])}}
		}
		mask, err := CompileLiteralMask(spec)
		if err != nil {
			t.Fatal(err)
		}
		wide := len(mask.trans) > 1<<16
		if (n >= 256) != wide || (mask.rowShift != 0) != wide || n == 255 && len(mask.trans) != 1<<16 {
			t.Fatalf("size %d entries %d shift %d", n, len(mask.trans), mask.rowShift)
		}
		if lo, hi := mask.Matches(raw); lo != 1 || hi != 1<<63 {
			t.Fatalf("size %d whole %x/%x", n, lo, hi)
		}
		var state uint16
		var view LiteralView
		for i, c := range raw {
			next, lo, hi := mask.Step(state, c)
			mask.Observe(&view, raw[i:i+1])
			if view.state != next {
				t.Fatalf("size %d byte %d: chunk state %d, want %d", n, i, view.state, next)
			}
			if a, b := mask.Terminal(raw[:i+1]); a != lo || b != hi {
				t.Fatalf("size %d byte %d: terminal %x/%x, want %x/%x", n, i, a, b, lo, hi)
			}
			if i == n-1 && (lo != 1 || hi != 1<<63) || i < n-1 && lo != 0 {
				t.Fatalf("size %d byte %d outputs %x/%x", n, i, lo, hi)
			}
			state = next
		}
	}
}

func BenchmarkLiteralMaskProjection(b *testing.B) {
	m, err := CompileLiteralMask([]LiteralBit{{0, "item"}, {3, "inventory"}, {12, "article"}, {64, "number"}, {126, "revision"}, {127, "catalog"}})
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct{ name, block string }{
		{"empty", "books-products-goods-reference-413015-"},
		{"hits", "catalog-books-item-number-51-posters-"},
	} {
		raw := []byte(strings.Repeat(tc.block, 32))
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(raw)))
			for i := 0; i < b.N; i++ {
				m.Matches(raw)
			}
		})
	}
}

func TestLiteralMaskPackedBoundary(t *testing.T) {
	// Test overlapping matches, multiple outputs, NUL and high bytes,
	// including the last position of the packed word and one beyond it.
	for _, n := range []int{63, 64, 65} {
		spec := []LiteralBit{{0, "aA"}, {64, "aa"}, {65, "AAa"}, {2, "\x00\x80b"}, {127, strings.Repeat("a", n-10)}}
		m, err := CompileLiteralMask(spec)
		if err != nil {
			t.Fatal(err)
		}
		if (m.packed != nil) != (n <= 64) {
			t.Fatalf("unexpected representation at size %d", n)
		}
		raw := []byte("\xffaAaa_\x00\x80B" + strings.Repeat("Aa", 35))
		var state uint16
		var lo, hi uint64
		for i, c := range raw {
			next, x, y := m.Step(state, c)
			state = next
			lo |= x
			hi |= y
			if a, b := m.Matches(raw[:i+1]); a != lo || b != hi {
				t.Fatalf("size %d prefix %d got %x/%x want %x/%x", n, i+1, a, b, lo, hi)
			}
		}
		if lo != 5 || hi != 3|1<<63 {
			t.Fatalf("missing outputs at size %d: %x/%x", n, lo, hi)
		}
		if n := testing.AllocsPerRun(100, func() { m.Matches(raw) }); n != 0 {
			t.Fatalf("allocated %v times", n)
		}
	}
}

func TestLiteralViewEveryCut(t *testing.T) {
	p, err := CompileLiteralMask([]LiteralBit{{0, "sample"}, {2, "PLE"}, {70, "am"}, {126, "AM"}, {127, "\x00x"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"", "ample", "xSaMpLE!", "\x00X\xff", "xxampl", "aMsample"} {
		b := []byte(s)
		x, y := p.Matches(b)
		var mask [4]uint64
		for _, c := range b {
			mask[c>>6] |= 1 << (c & 63)
		}
		for i := 0; i <= len(b); i++ {
			var got LiteralView
			p.Observe(&got, b[:i])
			p.Observe(&got, nil)
			p.Observe(&got, b[i:])
			if got.Bits != [2]uint64{x, y} || got.Mask != mask {
				t.Fatalf("%q cut=%d %+v", s, i, got)
			}
		}
	}
	b := []byte("example")
	if n := testing.AllocsPerRun(100, func() { var v LiteralView; p.Observe(&v, b) }); n != 0 {
		t.Fatal(n)
	}
}

func TestLiteralTerminal(t *testing.T) {
	m, err := CompileLiteralMask([]LiteralBit{{0, "ice"}, {2, ".ice"}, {64, ".i"}, {65, "twig"}, {66, "ce"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		text      string
		low, high uint64
	}{
		{"", 0, 0}, {"ic", 0, 0}, {"ice", 1, 4}, {"br.ICE", 5, 4}, {"br.icE.", 0, 0}, {"br.I", 0, 1}, {"\xff.iCE", 5, 4}, {"twig", 0, 2}, {"twig.ice ", 0, 0},
	} {
		l, h := m.Terminal([]byte(c.text))
		if l != c.low || h != c.high {
			t.Errorf("%q: %d %d", c.text, l, h)
		}
	}
}

// Exercise both AC row representations. Each suffix of the folded final
// word produces a different group of bits, including on an odd last byte.
func TestLiteralViewACAllOutputsEveryCut(t *testing.T) {
	for _, wide := range []bool{false, true} {
		var spec []LiteralBit
		for i := 0; i < 128; i++ {
			spec = append(spec, LiteralBit{i, "Leaf"[i%4:]})
		}
		if wide {
			for i := 0; i < 256; i++ {
				spec = append(spec, LiteralBit{i % 128, string([]byte{byte(i), 0, byte(i), '.'})})
			}
		}
		m, err := CompileLiteralMask(spec)
		if err != nil {
			t.Fatal(err)
		}
		if m.packed != nil || (m.rowShift != 0) != wide {
			t.Fatalf("unexpected AC representation, wide=%t", wide)
		}
		for _, prefix := range []string{"", " "} {
			data := []byte(prefix + "Garden/雪\xfd\x00\xfd. café: LeAf")
			// Read the table directly, as consumers of the encoded cursor do.
			want := make([]LiteralView, len(data)+1)
			for i, c := range data {
				v := want[i]
				v.Mask[c>>6] |= 1 << (c & 63)
				v.state = m.trans[int(v.state)<<m.rowShift|int(m.alpha[c])]
				out := m.output[v.state>>m.outputShift]
				v.Bits[0] |= out[0]
				v.Bits[1] |= out[1]
				want[i+1] = v
				if a, b := m.Matches(data[:i+1]); [2]uint64{a, b} != v.Bits {
					t.Fatalf("wide=%t byte %d: union differs", wide, i)
				}
			}
			if a, b := m.Terminal(data); a != ^uint64(0) || b != ^uint64(0) {
				t.Fatalf("wide=%t: incomplete terminal outputs", wide)
			}
			for cut := 0; cut <= len(data); cut++ {
				var got LiteralView
				m.Observe(&got, data[:cut])
				m.Observe(&got, nil)
				if got != want[cut] {
					t.Fatalf("wide=%t cut %d: prefix differs", wide, cut)
				}
				m.Observe(&got, data[cut:])
				if got != want[len(data)] {
					t.Fatalf("wide=%t cut %d: resumed view differs", wide, cut)
				}
			}
		}
	}
}
