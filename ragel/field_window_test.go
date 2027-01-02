package ragel

import (
	"math/rand"
	"testing"
)

func TestLiteralWindowEdgeAgreement(t *testing.T) {
	r := rand.New(rand.NewSource(770))
	for _, spec := range [][]LiteralBit{
		{{Text: "cd"}},
		{{Text: "ab"}, {Text: "abca"}, {Text: "bbb"}, {Text: "z"}},
		{{Text: "aa"}, {Text: "aaaaaa"}, {Text: "bb"}, {Text: "ab"}},
		{{Text: "abcdefghijklmnopqrstuvwxyz"}, {Text: "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz"}, {Text: "aBC"}},
	} {
		m, err := CompileLiteralMask(spec)
		if err != nil {
			t.Fatal(err)
		}
		for iter := 0; iter < 2500; iter++ {
			b := make([]byte, r.Intn(60))
			for i := range b {
				b[i] = "aabABCcD\x00\xFF"[r.Intn(10)]
			}
			l, r := r.Intn(len(b)+3)-1, r.Intn(len(b)+3)-1
			want := l >= 0 && r >= 0 && l+r <= len(b) && m.ContainsAny(b[l:len(b)-r])
			for _, complete := range []bool{true, false} {
				if got := m.ContainsWithin(b, l, r, complete, complete && m.ContainsAny(b)); got != want {
					t.Fatalf("size=%d left=%d right=%d complete=%v got=%v want=%v", len(b), l, r, complete, got, want)
				}
			}
		}
	}
}
