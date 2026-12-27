package ragel

import "testing"

func TestRegionEnvelopePlan(t *testing.T) {
	pairs := []DelimiterPair{{'(', ')', 1}, {'[', ']', 2}, {'(', ')', 4}}
	p, err := CompileEnvelopes(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	pairs[0].Right = ']'
	for _, tt := range []struct {
		l, r        byte
		width, trim int
		want        uint64
	}{
		{'(', ')', 2, 2, 5}, {')', '(', 2, 2, 0}, {'[', ']', 24, 24, 2}, {'[', ')', 2, 2, 0},
		{'[', ']', 3, 2, 0}, {'[', ']', 1, 1, 0}, {'[', ']', 2, 0, 0},
	} {
		v := TrackTrimStats{FirstByte: tt.l, LastByte: tt.r, TrimLen: tt.trim}
		if got := p.At(&v, tt.width); got != tt.want {
			t.Fatalf("got %d, want %d", got, tt.want)
		}
	}
	if _, err := CompileEnvelopes(pairs...); err == nil {
		t.Fatal("accepted ambiguous opening")
	}
	if _, err := CompileEnvelopes(DelimiterPair{}); err == nil {
		t.Fatal("accepted missing class")
	}
	if _, err := CompileEnvelopes(); err == nil {
		t.Fatal("accepted empty plan")
	}
	if p.At(nil, 2) != 0 {
		t.Fatal("absent facts")
	}
}
