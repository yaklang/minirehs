package ragel

import "testing"

func TestRollupAlternativeLag2(t *testing.T) {
	s := testRollupSpec(8)
	s.AlternativeLag2['-'] = true
	p, err := CompileRollup(s)
	if err != nil {
		t.Fatal(err)
	}
	s.AlternativeLag2['-'] = false
	for _, tc := range []struct {
		word       string
		lag3, lag2 int
	}{
		{"-----", 2, 1}, {"a-b-c", 0, 1}, {"a b c", 0, 0}, {"--", 0, 0}, {"abcabc", 3, 0},
	} {
		var r RollupReader
		r.Reset(p)
		for _, b := range []byte(tc.word) {
			r.Put(b)
		}
		v := r.Finish()
		if !v.Complete || int(v.Lag3) != tc.lag3 || int(v.Lag2Only) != tc.lag2 {
			t.Errorf("%s: lag3=%d lag2=%d", tc.word, v.Lag3, v.Lag2Only)
		}
	}
}
