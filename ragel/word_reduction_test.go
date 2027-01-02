package ragel

import (
	"encoding/base64"
	"math/rand"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func wordReductionFixture(t *testing.T) (*WordPlan, *WordReduction) {
	t.Helper()
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
	spec := WordSpec{
		Stride: 3, Tags: Base64WordTags(),
		Pairs:    []BytePair{{'.', '.', 1}, {'k', ' ', 2}, {' ', '0', 4}},
		Trigrams: [][]uint64{{4: 1 << 1, 8: 1 << 2}, {4: 1 << 2, 8: 0}},
	}
	for i := range alphabet {
		c := alphabet[i]
		spec.Code[c] = 1
		if c >= '0' && c <= '9' {
			spec.Code[c] = 2
		}
	}
	spec.Count[0] = 1<<'.' | 1<<' '
	w, err := CompileWordPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	d, err := CompileExactWords([]string{"Oak", "maple", "Map", "Oak", "007"})
	if err != nil {
		t.Fatal(err)
	}
	whole, err := CompileASCIIClassifier([]string{"(?i:oak|maple)", "[A-Z][a-z]+", "[0-9]+"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := CompileASCIIClassifier([]string{"(?i:ma)", "Oak", "a*", "map"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileWordReduction(WordReductionSpec{Exact: d, Whole: whole, Prefix: prefix, Decimal: true, URLPreview: true})
	if err != nil {
		t.Fatal(err)
	}
	return w, p
}

func TestWordReductionAllCuts(t *testing.T) {
	w, p := wordReductionFixture(t)
	for _, input := range []string{
		"", ".", "..", "..Oak 007..MAPLE Maple Map maple 0000 __mix-42..", "OaK.0.05.999.01z.1z3.9999",
		"0a 00-9 1 02 17 000 1234 Oak 0", "中文 Oak\x00maple\xff", "a b     ..", "maple",
		base64.RawURLEncoding.EncodeToString([]byte("One day on a sunny hill")) + " oak",
	} {
		b := []byte(input)
		it := w.Words(b)
		var want []WordFacts
		for part, ok := it.Next(); ok; part, ok = it.Next() {
			word := b[part.Start:part.End]
			prefix, _ := p.spec.Prefix.PrefixClasses(word)
			f := WordFacts{WordSpan: part, Prefix: prefix, Whole: p.spec.Whole.Classify(word),
				Exact: uint16(p.spec.Exact.Lookup(word)), LeadingZero: word[0] == '0',
				Final: part.End == len(b), Preview: Base64WordPreview(word, part.Tags)}
			if n, err := strconv.ParseUint(string(word), 10, 16); err == nil && len(word) <= 3 {
				f.Decimal, f.SmallDecimal = uint16(n), true
			}
			want = append(want, f)
		}
		for cut := 0; cut <= len(b); cut++ {
			s := p.Start(w)
			var got []WordFacts
			visit := func(x WordFacts) bool {
				got = append(got, x)
				return true
			}
			piece := slices.Clone(b[:cut])
			status := s.Feed(piece, false, visit)
			clear(piece) // a committed byte must no longer depend on the caller's backing store
			expected := Partial
			if cut > 0 && w.alphabet[b[cut-1]].id() != 0 {
				expected |= Pending
			}
			if status != expected || s.Read != cut || s.Feed(b[cut:], true, visit) != 0 || !slices.Equal(got, want) ||
				s.Read != len(b) || s.Mask != it.Mask || s.Count != it.Count || s.Pairs != it.Pairs || s.Stopped {
				t.Fatalf("length %d cut %d changed word facts or field summary", len(b), cut)
			}
			if s.Feed(nil, true, visit) != Invalid {
				t.Fatal("accepted second EOF")
			}
		}
	}
}

func TestWordReductionPreview(t *testing.T) {
	w, p := wordReductionFixture(t)
	var accepted, rejected int
	check := func(b []byte) {
		t.Helper()
		tags, _, ok := w.MatchWord(b)
		if !ok {
			t.Fatal("bad preview fixture")
		}
		want := Base64WordPreview(b, tags)
		if want {
			accepted++
		} else {
			rejected++
		}
		for _, width := range []int{1, 13, len(b)} {
			s := p.Start(w)
			seen := 0
			visit := func(x WordFacts) bool {
				seen++
				if !x.Final || x.Start != 0 || x.End != len(b) || x.Preview != want {
					t.Fatalf("preview mismatch at length %d with chunks of %d", len(b), width)
				}
				return true
			}
			for i := 0; i < len(b); i += width {
				end := min(i+width, len(b))
				status := s.Feed(b[i:end], end == len(b), visit)
				if end < len(b) && status != Partial|Pending || end == len(b) && status != 0 {
					t.Fatalf("unexpected preview status %d", status)
				}
			}
			if seen != 1 {
				t.Fatal("preview changed event cardinality")
			}
		}
	}
	r := rand.New(rand.NewSource(451))
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
	text := []byte(strings.Repeat("Breeze from the lake. ", 50))
	for _, n := range []int{1, 2, 3, 14, 15, 16, 17, 18, 20, 22, 23, 24, 25, 26, 27, 35, 73, 255, 507, 509, 510, 511, 677, 678, 679, 680, 681, 682, 683, 684, 900} {
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[r.Intn(len(alphabet))]
		}
		check(b)
		check([]byte(base64.RawURLEncoding.EncodeToString(text[:n])))
		check([]byte(strings.Repeat("A", n) + "z-"))
	}
	for _, n := range []int{25, 50, 100, 500} {
		for bad := 0; bad <= n/3; bad++ {
			b := slices.Clone(text[:n])
			clear(b[:bad])
			check([]byte(base64.RawURLEncoding.EncodeToString(b)))
			b[0] = 255 // ensures URL punctuation
			check([]byte(base64.RawURLEncoding.EncodeToString(b)))
		}
	}
	if accepted == 0 || rejected == 0 {
		t.Fatal("missing preview branch coverage")
	}
}

func TestWordReductionStopAndIsolation(t *testing.T) {
	w, p := wordReductionFixture(t)
	for _, input := range []string{"Oak", "Oak maple"} {
		s := p.Start(w)
		calls := 0
		stop := func(x WordFacts) bool {
			calls++
			return false
		}
		if s.Feed([]byte(input), true, stop) != Partial || !s.Stopped || s.Read != min(4, len(input)) ||
			s.Feed(nil, true, stop) != Invalid || calls != 1 {
			t.Fatal("stop crossed a word boundary")
		}
	}
	s := p.Start(w)
	s.Read = int(^uint(0) >> 1)
	if s.Feed([]byte("a"), false, nil) != Overflow || s.Feed(nil, true, nil) != Invalid {
		t.Fatal("offset overflow was not terminal")
	}
	for _, spec := range []WordReductionSpec{{Exact: &ExactWords{}}, {Whole: &ASCIIClassifier{}}, {Prefix: &ASCIIClassifier{}}} {
		if _, err := CompileWordReduction(spec); err == nil {
			t.Fatal("accepted uncompiled side output")
		}
	}
	slim, err := CompileWordReduction(WordReductionSpec{Prefix: p.spec.Prefix, OmitFieldStats: true})
	if err != nil {
		t.Fatal(err)
	}
	a, b := slim.Start(w), slim.Start(w)
	var last WordFacts
	visit := func(x WordFacts) bool { last = x; return true }
	if a.Feed([]byte("ma"), false, visit) != Partial|Pending || b.Feed([]byte("0..Oak"), true, visit) != 0 ||
		last.Start != 3 || last.Prefix != 6 || last.Whole != 0 || last.Exact != 0 ||
		b.Count != 0 || b.Mask != [4]uint64{} || b.Pairs != 0 ||
		a.Feed([]byte("ple"), true, visit) != 0 || last.Start != 0 || last.End != 5 || last.Prefix != 13 {
		t.Fatal("optional lanes or field isolation changed")
	}
}

func TestWordReductionAllocations(t *testing.T) {
	w, p := wordReductionFixture(t)
	b := []byte("Oak 007..maple " + base64.RawURLEncoding.EncodeToString([]byte("Over the meadow today")))
	var count int
	visit := func(x WordFacts) bool { count++; return true }
	if alloc := testing.AllocsPerRun(20, func() {
		s := p.Start(w)
		count = 0
		s.Feed(b[:5], false, visit)
		s.Feed(b[5:], true, visit)
	}); alloc != 0 || count != 4 {
		t.Fatalf("word reduction allocated %g times, saw %d events", alloc, count)
	}
}
