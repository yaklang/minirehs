package ragel

import (
	"math/rand"
	"testing"
)

func TestASCIIPresence(t *testing.T) {
	rng := rand.New(rand.NewSource(87))
	for _, spec := range [][]string{
		{"[+-]?[0-9]+", "-?[0-9]+[.][0-9]{1,8}"},
		{"[a-fA-F0-9]+", "[a-fA-F]+", "[a-fA-F0-9]+", "[a-fA-F]*"},
		{"a[bc]+", "a[bc]*d", "[a-z]*", "a(?:xx)*z", "[0-9]{3,}"},
		{"a+b", "a*b", "a+", "(?:b|aa)+", "x?", "[ab]+c?[ab]*"},
	} {
		m, err := CompileASCIIClassifier(spec, 512)
		if err != nil {
			t.Fatal(err)
		}
		for _, keep := range []uint64{0, 1, 2, 3, 6, ^uint64(0)} {
			p := m.CompilePresence(keep)
			check := func(data []byte) {
				t.Helper()
				var set [2]uint64
				for _, c := range data {
					set[c>>6] |= 1 << (c & 63)
				}
				want := m.Classify(data) & keep
				if got := p.Classify(data, &set); got != want || p.Classify(data, nil) != want {
					t.Fatalf("%q subset=%x: input %q got %x want %x", spec, keep, data, got, want)
				}
			}
			check(nil)
			for _, v := range []string{"0", "-1", "1-1", "0.0", "99999", "12+", "bbba", "aaxxz", "aaxz", "bbaa", "\x00\x7f"} {
				check([]byte(v))
			}
			for i := 0; i < 128; i++ {
				for j := 0; j < 128; j++ {
					check([]byte{byte(i), byte(j)})
				}
			}
			const alphabet = "abcdeF12.-+xz"
			var data [72]byte
			for j := 0; j < 1200; j++ {
				n := rng.Intn(len(data))
				for i := 0; i < n; i++ {
					data[i] = alphabet[rng.Intn(len(alphabet))]
				}
				check(data[:n])
			}
		}
	}
}

func TestASCIIPresenceCompilesResidual(t *testing.T) {
	m, err := CompileASCIIClassifier([]string{"[+-]?[0-9]+", "-?[0-9]+[.][0-9]{1,8}"}, 48)
	if err != nil {
		t.Fatal(err)
	}
	a := m.CompilePresence(1)
	if a.ordered != [2]uint64{1<<'+' | 1<<'-', 0} || len(a.tests) != 1 {
		t.Fatalf("got ordered=%x tests=%v", a.ordered, a.tests)
	}
	digest, err := CompileASCIIClassifier([]string{"[0-9a-fA-F]+", "[a-fA-F]+", "[a-fA-F]+"}, 12)
	if err != nil {
		t.Fatal(err)
	}
	b := digest.CompilePresence(7)
	if b.ordered != [2]uint64{} || len(b.tests) != 2 {
		t.Fatalf("got ordered=%x tests=%v", b.ordered, b.tests)
	}
}
