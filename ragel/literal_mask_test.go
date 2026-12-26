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
