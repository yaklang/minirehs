package ragel

import (
	"math"
	"testing"
)

func TestGramSampleLimits(t *testing.T) {
	s := GramSampleSpec{Head: 3, Center: 1, Tail: 1, MaxSource: 7, Percent: true, Taps: []GramTap{{Positions: 3, Weight: 1}}}
	p, err := CompileGramSample(s)
	if err != nil {
		t.Fatal(err)
	}
	var r gramReader
	r.reset(p)
	for _, b := range []byte("01%3533") {
		r.push(b)
		if b == '5' {
			r.encoded('5')
		}
	}
	f := r.result()
	if f.Symbols != 5 || f.Source != 7 || f.Status != 0 {
		t.Fatal(f)
	}
	r.push('0')
	f = r.result()
	if f.Status != Overflow || f.Symbols != 0 {
		t.Fatal("incomplete sample published", f)
	}
	r.reset(p)
	if f = r.result(); f != (GramSample{}) {
		t.Fatal("retained state", f)
	}
	s.Taps[0].Positions = 0
	if _, err := CompileGramSample(s); err == nil {
		t.Fatal("zero tap")
	}
	s.Taps[0].Positions = 1
	s.Taps[0].Weight = float32(math.NaN())
	if _, err := CompileGramSample(s); err == nil {
		t.Fatal("invalid weight")
	}
	s.Taps[0].Weight = 1
	s.MaxSource = 2
	if _, err := CompileGramSample(s); err == nil {
		t.Fatal("invalid width")
	}
	if n := testing.AllocsPerRun(100, func() { r.reset(p); r.push('x'); r.push('y'); _ = r.result() }); n != 0 {
		t.Fatalf("allocations %g", n)
	}
}
