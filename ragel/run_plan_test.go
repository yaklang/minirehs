package ragel

import (
	"math"
	"strings"
	"testing"
)

func TestRunPlanMappingEveryCut(t *testing.T) {
	p, err := CompileRuns(RunSpec{Trigger: 5, Keep: 2, Exclude: "\n", MaxGaps: 2, MaxView: 10})
	if err != nil {
		t.Fatal(err)
	}
	// The last run activates the reduction of the first. Line breaks
	// contribute to the histogram and are deliberately not reduced.
	s := []byte("aaa\n\n\n\n\nbccccc")
	bounds := []int{0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 14}
	var c RunCursor
	for i := 0; i <= len(s); i++ {
		c.Reset(p)
		c.Feed(s[:i])
		c.Feed(nil)
		c.Feed(s[i:])
		f := c.Finish()
		if f.Overflow || !f.Matched || !p.Contains(s) || f.ViewWidth != 10 || string(f.View(s)) != "aa\n\n\n\n\nbcc" || f.Width != len(s) {
			t.Fatalf("cut %d, result %+v", i, f)
		}
		if f.View(s[:7]) != nil {
			t.Fatal("accepted incompatible source")
		}
		for j, x := range bounds {
			if y := f.SourceOffset(j); x != y {
				t.Fatalf("cut %d at %d: got %d want %d", i, j, y, x)
			}
		}
		h := math.Log2(14) - (3*math.Log2(3)+10*math.Log2(5))/14
		if math.Abs(h-f.Entropy) > 1e-12 {
			t.Errorf("cut %d, entropy %f want %f", i, f.Entropy, h)
		}
		c.Feed(s)
		if c.Finish().Width != len(s) {
			t.Error("reopened at EOF")
		}
	}
	for _, tc := range []struct {
		s         string
		hit, over bool
	}{
		{"aaa\n\n\n\n\nb", false, false}, {"", false, false}, {"aaabbbccc", false, false},
		{"aaaaabbbccc", true, true}, {"aaaaaaaaabcdefghij", true, true},
		{strings.Repeat("x", 65536), true, false},
	} {
		c.Reset(p)
		c.Feed([]byte(tc.s))
		f := c.Finish()
		if f.Matched != tc.hit || p.Contains([]byte(tc.s)) != tc.hit || f.Overflow != tc.over || f.SourceOffset(f.ViewWidth) != len(tc.s) {
			t.Fatalf("width=%d result=%+v", len(tc.s), f)
		}
		if (f.Overflow || !f.Matched) && string(f.View([]byte(tc.s))) != tc.s {
			t.Error("an incomplete view escaped")
		}
	}
}

func TestRunPlanGuards(t *testing.T) {
	for _, s := range []RunSpec{{}, {Trigger: 1}, {Trigger: 3, Keep: 3}, {Trigger: 3, Keep: 1, MaxGaps: 1}, {Trigger: 3, Keep: 1, MaxView: 1}, {Trigger: 3, Keep: -1}} {
		if _, err := CompileRuns(s); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
	p, err := CompileRuns(RunSpec{Trigger: 4, Keep: 2, MaxGaps: 2, MaxView: 8})
	if err != nil {
		t.Fatal(err)
	}
	in := []byte("abcdef")
	var c RunCursor
	if n := testing.AllocsPerRun(100, func() {
		c.Reset(p)
		c.Feed(in)
		if &c.Finish().View(in)[0] != &in[0] {
			panic("copied original")
		}
	}); n != 0 {
		t.Errorf("unmodified allocated %g", n)
	}
}
