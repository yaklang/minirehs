package ragel

import (
	"bytes"
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

func TestASCIIClassifierParity(t *testing.T) {
	expr := []string{"", "a*", "(?:ab|b)+", "[a-z]+", "(?i)ab", "[0-9]+", "[[:xdigit:]]{1,8}", "[^x]*", "(a|b)*", ".*", "(?s).*", "ab", "(a?)*"}
	m, err := CompileASCIIClassifier(expr, 256)
	if err != nil {
		t.Fatal(err)
	}
	var re []*regexp.Regexp
	for _, s := range expr {
		re = append(re, regexp.MustCompile("\\A(?:"+s+")\\z"))
	}
	check := func(b []byte) {
		t.Helper()
		var bits uint64
		var mask [4]uint64
		ascii := true
		for _, c := range b {
			mask[c/64] |= 1 << (c % 64)
			ascii = ascii && c < 128
		}
		if ascii {
			for i, r := range re {
				if r.Match(b) {
					bits |= 1 << i
				}
			}
		}
		flags, seen := m.ClassifyWithMask(b)
		if v := m.Classify(b); v != bits || m.ClassifyString(string(b)) != bits || flags != bits || seen != mask {
			t.Fatalf("input %x: got %x/%x mask %x, want %x mask %x", b, v, flags, seen, bits, mask)
		}
	}
	check(nil)
	check([]byte("ab"))
	check([]byte("AB"))
	check([]byte{255, 66, 130, 13})
	rng := rand.New(rand.NewSource(42))
	alphabet := []byte("aAbB0123xz|\n")
	for i := 0; i < 4096; i++ {
		b := make([]byte, rng.Intn(40))
		for k := range b {
			b[k] = alphabet[rng.Intn(len(alphabet))]
		}
		if i%7 == 0 && len(b) > 0 {
			b[len(b)/2] = byte(rng.Intn(256))
		}
		check(b)
	}
	b := []byte("abcd")
	if n := testing.AllocsPerRun(1000, func() { m.Classify(b); m.ClassifyWithMask(b) }); n != 0 {
		t.Fatalf("steady-state allocations %v", n)
	}
}

func TestASCIIClassifierLimits(t *testing.T) {
	expr := make([]string, 64)
	for i := range expr {
		expr[i] = "abc"
	}
	m, err := CompileASCIIClassifier(expr, 4)
	if err != nil || m.Classify([]byte("abc")) != ^uint64(0) {
		t.Fatalf("shared accepting state: %v", err)
	}
	for _, tc := range []struct {
		expr []string
		n    int
	}{
		{nil, 10}, {append(expr, "x"), 10}, {expr, 3}, {expr, 0}, {expr, 1025},
		{[]string{"x", "a$"}, 10}, {[]string{"("}, 1}, {[]string{strings.Repeat("a", 8193)}, 128},
		{[]string{"x{1000}", "y{1000}", "z{1000}"}, 1000},
	} {
		if _, err := CompileASCIIClassifier(tc.expr, tc.n); err == nil {
			t.Error("expected budget or syntax rejection")
		}
	}
	var zero ASCIIClassifier
	if f, mask := zero.ClassifyWithMask([]byte{0, 255}); zero.Classify(nil) != 0 || f != 0 || mask[3]>>63 != 1 || mask[0] != 1 {
		t.Error("zero value")
	}
}
func BenchmarkASCIIClassifier(b *testing.B) {
	m, err := CompileASCIIClassifier([]string{"[0-9]+", "[a-zA-Z0-9_]+", "[a-z]+[0-9]+", "[a-zA-Z0-9_.-]+"}, 128)
	if err != nil {
		b.Fatal(err)
	}
	text := bytes.Repeat([]byte("sea_green-72."), 12)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if m.Classify(text) != 8 {
			b.Fatal("bad result")
		}
	}
}

func TestLongestPrefix(t *testing.T) {
	m, err := CompileASCIIClassifier([]string{"", "ab", "(?i:abc)", "ab[cd]", "abcde", "abc"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		input string
		bits  uint64
		end   int
	}{
		{"", 1, 0}, {"zab", 1, 0}, {"ab", 2, 2}, {"abcf", 44, 3}, {"abcd.F", 44, 3},
		{"ABC", 4, 3}, {"abd", 8, 3}, {"abcde\xff", 16, 5}, {"\xffab", 1, 0}, {"ab\xffcde", 2, 2},
	} {
		if bits, end := m.LongestPrefix([]byte(tc.input)); bits != tc.bits || end != tc.end {
			t.Fatalf("prefix of %q = %x/%d, want %x/%d", tc.input, bits, end, tc.bits, tc.end)
		}
	}
	for _, empty := range []*ASCIIClassifier{nil, {}} {
		if bits, end := empty.LongestPrefix([]byte("abc")); bits != 0 || end != 0 {
			t.Fatal("uninitialized machine accepted a prefix")
		}
	}
	text := []byte("abc " + strings.Repeat("z", 1<<15))
	if n := testing.AllocsPerRun(500, func() { m.LongestPrefix(text) }); n != 0 {
		t.Fatalf("prefix classifier allocated %v", n)
	}
}

func TestOpaqueHighByteColumn(t *testing.T) {
	c, err := CompileASCIIClassifier([]string{"(?:[^@]|@[A-Za-z])*", "a..b"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	d, err := CompileASCIIClassifier([]string{"[a-z]*", "[^@]*"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 256; n++ {
		for _, data := range [][]byte{nil, {'a', byte(n), byte(n), 'b'}, {'@', byte(n)}, {byte(n), '@'}, {'a', '@', 'B'}} {
			for _, other := range []byte{127, 128, 'z', '@'} {
				x := append([]byte(nil), data...)
				for i, b := range x {
					if b >= 128 {
						x[i] = other
					}
				}
				for _, primary := range []*ASCIIClassifier{nil, {}, d} {
					for _, aux := range []*ASCIIClassifier{nil, {}, c} {
						var want uint64
						if other < 128 {
							want = aux.Classify(x)
						}
						p, q := primary.ClassifyWithOpaque(data, aux, other)
						if p != primary.Classify(data) || q != want {
							t.Fatalf("input %x other=%d bits=%d,%d", data, other, p, q)
						}
					}
				}
			}
		}
	}
}

func TestASCIIClassifierPrefixClasses(t *testing.T) {
	p, err := CompileASCIIClassifier([]string{"", "(?i:ab)", "abc", "abcd", "[a-z]{3}"}, 48)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"", "ab", "ABcd", "abcd!", "ab\xc3\xa9", "abc", "abx", "!a"} {
		b := []byte(text)
		var all, last uint64
		var cut int
		for i := 0; i <= len(b); i++ {
			if bits := p.Classify(b[:i]); bits != 0 {
				all |= bits
				last, cut = bits, i
			}
		}
		if v, n := p.PrefixClasses(b); v != all || n != cut {
			t.Fatalf("%q: prefixes %#x @%d", text, v, n)
		}
		if v, n := p.LongestPrefix(b); v != last || n != cut {
			t.Fatalf("%q: terminal %#x @%d", text, v, n)
		}
	}
}

func BenchmarkASCIIClassifierShort(b *testing.B) {
	m, err := CompileASCIIClassifier([]string{"(?i:alpha|beta|alphabet|many-parts|z)", "[ab][a-z0-9]{1,15}"}, 128)
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		text string
	}{
		{"root-miss", "xylophone"},
		{"late-miss", "many-pair"},
		{"one", "Z"},
		{"short", "beta"},
		{"long", "abcde4321abcde45"},
	} {
		data := []byte(tc.text)
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			var sum uint64
			for i := 0; i < b.N; i++ {
				sum ^= m.Classify(data)
			}
			classifierPlanSink = sum
		})
	}
}
