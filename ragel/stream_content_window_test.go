package ragel

import (
	"bytes"
	"math"
	"testing"
)

// The same field can reach a half-window run, the shorter grouped
// reducers and the single-window path on either side of a callback.
// Keep every Q12 sample in order, including the first and last ones.
func TestContentWindowCommitParity(t *testing.T) {
	p := contentProgram(t)
	q := p.PureGoView()
	got, want := newContentScratch(t, p), newContentScratch(t, q)
	opts := contentOptions()
	text := []byte("Blue%20Park  Lake 北口 34, Morning train.   ")
	for _, n := range []int{47, 48, 59, 60, 71, 72, 73, 127, 253, 511, 512, 513, 735, 768, 911, 4097} {
		for _, stop := range []int{-1, 22, 23, 24, 35, 36, 47, 48, 59, 60, 71, 72, 107, 509} {
			if stop+5 > n {
				continue
			}
			raw := bytes.Repeat(text, 1+n/len(text))[:n]
			if stop >= 0 {
				copy(raw[stop:], "pause")
			}
			for _, min := range []int{1, 0} {
				opts.ContentMinBytes = min
				a, err := p.ScanStream(raw, 0, opts, got)
				if err != nil {
					t.Fatal(err)
				}
				b, err := q.ScanStream(raw, 0, opts, want)
				if err != nil {
					t.Fatal(err)
				}
				checkContent(t, raw, got, want, opts)
				if a != b || math.Float64bits(got.Stats.MinWinEntropy) != math.Float64bits(want.Stats.MinWinEntropy) ||
					math.Float64bits(got.Stats.MaxWinEntropy) != math.Float64bits(want.Stats.MaxWinEntropy) {
					t.Fatalf("window mismatch at length %d callback %d content threshold %d", n, stop, min)
				}
			}
		}
	}
}
