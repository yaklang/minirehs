package ragel

import (
	"math"
	"testing"
)

func TestAtomLexiconAndNumber(t *testing.T) {
	p, err := CompileAtomPlan(AtomSpec{
		Terms:        []AtomTerm{{"beta", 1, false}, {"Beta", 4, false}, {"Row", 2, true}},
		DecimalBytes: 20, ExcludeInitial: "'\"",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		s                        string
		class                    Class
		numeric, whole, excluded bool
		n                        float64
	}{
		{"beta", 5, false, false, false, 0}, {"BETA", 5, false, false, false, 0}, {"Row", 2, false, false, false, 0}, {"row", 0, false, false, false, 0},
		{"'beta", 0, false, false, true, 0}, {"", 0, false, false, false, 0}, {"0003", 0, true, true, false, 3},
		{"-3.", 0, true, false, false, -3}, {"+.5", 0, true, false, false, .5}, {"1.2.3", 0, false, false, false, 0},
		{"-0", 0, true, false, false, math.Copysign(0, -1)}, {"1e1", 0, false, false, false, 0}, {"12 ", 0, false, false, false, 0},
		{"00000000000000000000", 0, true, true, false, 0}, {"000000000000000000000", 0, false, false, false, 0},
	} {
		a := p.Read([]byte(x.s))
		if a.Class != x.class || a.Width != len(x.s) || a.Numeric != x.numeric || a.Unsigned != x.whole || a.Excluded != x.excluded || math.Float64bits(a.Number) != math.Float64bits(x.n) {
			t.Errorf("%q: %+v", x.s, a)
		}
	}
	if p.Read([]byte("beta")).ID != p.Read([]byte("BeTa")).ID {
		t.Fatal("folded token identity")
	}
	for _, s := range []AtomSpec{{DecimalBytes: -1}, {Terms: []AtomTerm{{"", 1, false}}}, {Terms: []AtomTerm{{"x", 1, true}, {"X", 2, false}}}} {
		if _, err := CompileAtomPlan(s); err == nil {
			t.Fatal("accepted ambiguous or invalid declaration")
		}
	}
}
