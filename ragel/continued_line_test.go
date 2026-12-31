package ragel

import "testing"

func TestContinuedLine(t *testing.T) {
	p, err := CompileContinuedLine([2]byte{'|', ';'}, "~", '_')
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		in, want string
		n        int
		status   GrammarStatus
	}{
		{"|;", "", 0, 0}, {"a|;~b|;q", "a__~b", 5, 0}, {"a|;~b|;q", "", 4, Overflow}, {"a|", "", 5, Partial}, {"a;", "", 5, Invalid},
	} {
		dst := make([]byte, tc.n)
		o := p.Read([]byte(tc.in), dst, tc.n)
		if o.Status != tc.status || string(dst[:o.End]) != tc.want || o != p.Read([]byte(tc.in), nil, tc.n) {
			t.Fatal(tc, o)
		}
	}
}
