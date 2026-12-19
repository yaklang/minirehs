package ragel

import (
	"bytes"
	"math"
	"testing"
)

// The C and pure Go loops share EOF reduction, so check it independently
// against raw bytes, including saturation, packed sum limits and lane reuse.
func TestHistogramProjection(t *testing.T) {
	p := contentProgram(t)
	sc := newContentScratch(t, p)
	opt := StreamOptions{CollectMorphology: true}
	check := func(raw []byte) {
		t.Helper()
		if _, err := p.ScanStream(raw, 0, opt, sc); err != nil {
			t.Fatal(err)
		}
		var want StreamStats
		for _, b := range raw {
			if want.Freq[b] < 65535 {
				want.Freq[b]++
			}
			switch {
			case b > 127:
				want.HighBytes++
			case b == ' ':
				want.Spaces++
			case bytes.IndexByte([]byte("\t\n\r\v\f"), b) >= 0:
				want.Spaces++
				want.WeirdSpaces++
			case b < 32 || b == 127:
				want.Ctrls++
			case b >= '0' && b <= '9':
				want.Digits++
			case b >= 'a' && b <= 'z':
				want.Lowers++
				want.Alphas++
			case b >= 'A' && b <= 'Z':
				want.Uppers++
				want.Alphas++
			default:
				want.Symbols++
				if want.Freq[b] == 1 {
					want.DistinctSyms++
				}
			}
			if bytes.IndexByte([]byte("0123456789ABCDEFabcdef"), b) >= 0 {
				want.HexChars++
			}
			if bytes.IndexByte([]byte("aeiouAEIOU"), b) >= 0 {
				want.Vowels++
			}
			switch b {
			case '/':
				want.Slashes++
			case '\\':
				want.Backslashes++
			case '\'':
				want.QuotesSingle++
			case '"':
				want.QuotesDouble++
			case '`':
				want.QuotesTick++
			}
			if bytes.IndexByte([]byte("/+=-_"), b) >= 0 {
				want.B64Chars++
			}
		}
		want.B64Chars += want.Alphas + want.Digits
		got := &sc.Stats
		counts := func(s *StreamStats) [18]int {
			return [18]int{s.Digits, s.Alphas, s.Uppers, s.Lowers, s.HexChars, s.B64Chars, s.Spaces, s.WeirdSpaces, s.Ctrls, s.HighBytes, s.Symbols, s.DistinctSyms, s.Slashes, s.Backslashes, s.QuotesSingle, s.QuotesDouble, s.QuotesTick, s.Vowels}
		}
		if got.Freq != want.Freq || counts(got) != counts(&want) {
			t.Fatalf("length %d, got %v, want %v, frequencies match %v", len(raw), counts(got), counts(&want), got.Freq == want.Freq)
		}
	}
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
		check(all[i : i+1])
	}
	for _, pat := range [][]byte{all, {'A'}, {'e'}, {'5'}, {'/'}, {'\n'}, {0}, {255}} {
		raw := bytes.Repeat(pat, 70000/len(pat)+1)
		for _, n := range []int{65535, 65536, 70000, 1, 0} {
			check(raw[:n])
		}
	}
}

func TestCachedRawEntropyRegionReuse(t *testing.T) {
	p := contentProgram(t)
	r, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	pattern := []byte("pause%41aBC_a1d=e99\x00\x7f\x81\xff")
	inputs := []struct {
		data  []byte
		morph bool
		hit   bool
	}{
		{bytes.Repeat(pattern, 32)[:511], true, true},
		{bytes.Repeat([]byte{'x'}, 512), true, false},
		{pattern, true, true},
		{pattern, false, false},
		{[]byte("a"), true, true},
		{nil, true, false},
		{bytes.Repeat([]byte{0xff}, 511), true, true},
		{bytes.Repeat([]byte{'A'}, 65536), true, false},
	}
	for i, c := range inputs {
		visit := func(_ int, raw []byte, sc *Scratch) {
			h, ok := sc.CachedRawEntropy()
			if ok != c.hit {
				t.Fatalf("region %d hit=%v, want %v", i, ok, c.hit)
			}
			if !ok {
				return
			}
			var counts [256]uint16
			for _, b := range raw {
				counts[b]++
			}
			if counts != sc.Stats.Freq {
				t.Fatalf("region %d histogram changed", i)
			}
			var sum float64
			for _, v := range counts {
				if v > 1 {
					sum += float64(float64(v) * math.Log2(float64(v)))
				}
			}
			n := float64(len(raw))
			want := max(0, math.Log2(n)-sum/n)
			if math.Float64bits(h) != math.Float64bits(want) {
				t.Fatalf("region %d entropy %.17g want %.17g", i, h, want)
			}
		}
		opt := StreamOptions{CollectMorphology: c.morph, EnableInlineDecode: true}
		if err := r.Begin(0, opt, RegionLimits{}, visit); err != nil {
			t.Fatal(err)
		}
		if ok, err := r.Push(i, c.data); err != nil || !ok {
			t.Fatalf("region %d accepted=%v: %v", i, ok, err)
		}
		if stats, err := r.Finish(); err != nil || stats.Scanned != 1 {
			t.Fatalf("region %d stats=%+v: %v", i, stats, err)
		}
	}
}
