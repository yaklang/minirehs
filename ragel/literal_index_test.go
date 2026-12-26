package ragel

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestFoldedLiteralIndex(t *testing.T) {
	lower := func(b []byte) []byte {
		d := bytes.Clone(b)
		for i, c := range d {
			if c >= 'A' && c <= 'Z' {
				d[i] += 32
			}
		}
		return d
	}
	r := rand.New(rand.NewSource(3))
	for _, key := range []string{"", "a", "AA", "b", "aBa", "?", "\x00Q", "a02^-", "\xc3\x98", "abBA", "ZbB", "AA1-0", "A2", "EightLetTers", "aaababba"} {
		p := CompileFoldedLiteral(key)
		k := lower([]byte(key))
		if p.Canonical() != (key == string(k)) {
			t.Fatalf("canonical %q", key)
		}
		for n := 0; n < 100; n++ {
			b := make([]byte, n)
			r.Read(b)
			for i := range b {
				if r.Intn(3) != 0 {
					b[i] = "abAB"[r.Intn(4)]
				}
			}
			if n > 0 && n%2 == 0 {
				copy(b[r.Intn(n):], k)
			}
			for cut := range b {
				c := b[cut:len(b):len(b)]
				want := bytes.Index(lower(c), k)
				if key == "" {
					want = -1
				}
				if got := p.Index(c); got != want {
					t.Fatalf("%q in %x at %d want %d", key, c, got, want)
				}
			}
		}
	}
	// Bit five cannot turn a punctuation mark into another one.
	for c := 0; c < 256; c++ {
		b := bytes.Repeat([]byte{byte(c) ^ 32}, 19)
		b[len(b)-1] = byte(c)
		p := CompileFoldedLiteral(string([]byte{byte(c)}))
		if off := p.Index(b); off != bytes.Index(lower(b), lower(b[18:])) {
			t.Fatalf("byte %d at %d", c, off)
		}
	}
}

func TestLiteralMaskMatchesString(t *testing.T) {
	key := string(bytes.Repeat([]byte("Alpha:Beta\xfe.middle"), 128))
	for _, spec := range [][]LiteralBit{
		{{Bit: 2, Text: "alpha:"}, {Bit: 65, Text: "Ta\xfe."}},
		{{Bit: 64, Text: ":betA"}, {Bit: 127, Text: ":zz"}},
		{{Bit: 26, Text: "Alpha:"}, {Bit: 88, Text: "\xFE.m"}, {Bit: 89, Text: key[:70]}},
	} {
		m, e := CompileLiteralMask(spec)
		if e != nil {
			t.Fatal(e)
		}
		x, y := m.Matches([]byte(key))
		if n := testing.AllocsPerRun(50, func() {
			if a, b := m.MatchesString(key); a != x || b != y {
				t.Fatalf("got %x,%x want %x,%x", a, b, x, y)
			}
		}); n != 0 {
			t.Fatalf("allocated %v", n)
		}
	}
}
