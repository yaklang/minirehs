package ragel

import "testing"

func TestLinkTailRequirements(t *testing.T) {
	const a = uint64(1) << 33 // 'a' in mask word 1
	const b = uint64(1) << 34
	s := ColumnSuffix{MinWidth: 2, Multiple: 4, MaxTail: 2, Allow: [4]uint64{0, a | b}, Require: [][4]uint64{{0, a}, {0, b}}}
	if !s.valid() {
		t.Fatal("valid suffix rejected")
	}
	for _, tc := range []struct {
		word    uint64
		n, tail int
		ok      bool
	}{
		{a | b, 2, 2, true}, {a, 2, 2, false}, {a | b | 4, 3, 1, false}, {a | b, 3, 1, true}, {a | b, 4, 2, false}, {a | b, 5, 3, false},
	} {
		f := ViewFacts{Bytes: tc.n, Mask: [4]uint64{0, tc.word}}
		if s.accepts(&f, tc.tail) != tc.ok {
			t.Fatal(tc)
		}
		f.Status = Truncated
		if s.accepts(&f, tc.tail) {
			t.Fatal("incomplete key accepted")
		}
	}
	s.Require = append(s.Require, [4]uint64{1})
	if s.valid() {
		t.Fatal("impossible requirement accepted")
	}
}
