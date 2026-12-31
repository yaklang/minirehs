package ragel

import (
	"reflect"
	"testing"
)

func TestLengthFieldsAcrossChunks(t *testing.T) {
	for _, flags := range []bool{false, true} {
		s := LengthSpec{MaxFields: 4, Flagged: flags, KindBits: 2, MaxTag: 100, MaxDepth: 1, Kinds: [16]LengthCode{LengthBlock, UnsignedField, OpenLengthScope, CloseLengthScope}}
		p, err := CompileLengthPlan(s)
		if err != nil {
			t.Fatal(err)
		}
		raw := []byte{6, 4, 3, 5, 6, 7, 5, 128, 0, 7}
		want := []LengthField{{Tag: 1, Code: LengthBlock, Start: 1, Value: 3, End: 6, Depth: 1, Canonical: true}, {Tag: 1, Code: UnsignedField, Start: 6, Value: 7, End: 9, Depth: 1, Canonical: false}}
		if flags {
			raw = []byte{2, 0, 0, 0, 0, 0, 0, 0, 0, 1, 23}
			want = []LengthField{{Tag: 2, Code: LengthBlock, Value: 5, End: 5, Canonical: true}, {Code: LengthBlock, Start: 5, Value: 10, End: 11, Canonical: true}}
		}
		for i := 0; i <= len(raw); i++ {
			var r LengthReader
			r.Reset(p, 0)
			var got []LengthField
			for j, part := range [][]byte{raw[:i], raw[i:]} {
				for len(part) > 0 || j == 1 {
					var x LengthField
					n, ok, err := r.Next(part, j == 1, &x)
					if err != nil || len(part) > 0 && n == 0 {
						t.Fatal(i, n, err)
					}
					if ok {
						got = append(got, x)
					}
					part = part[n:]
					if len(part) == 0 {
						break
					}
				}
			}
			if !reflect.DeepEqual(got, want) || r.Status() != 0 {
				t.Fatal(i, got, r.Status())
			}
		}
	}
}
func TestLengthBudgetAndInvalid(t *testing.T) {
	p, _ := CompileLengthPlan(LengthSpec{KindBits: 1, Kinds: [16]LengthCode{LengthBlock, UnsignedField}, MaxTag: 10, MaxFields: 1})
	for _, tc := range []struct {
		b      []byte
		status GrammarStatus
	}{{[]byte{2, 2, 'a'}, Truncated}, {[]byte{3, 1, 3, 2}, Overflow}, {[]byte{0}, Invalid}, {[]byte{3, 255, 255, 255, 255, 255, 255, 255, 255, 255, 129}, Invalid}} {
		var r LengthReader
		r.Reset(p, 0)
		for b := tc.b; len(b) > 0; {
			var e LengthField
			n, ok, err := r.Next(b, true, &e)
			if err != nil {
				t.Fatal(err)
			}
			if !ok {
				break
			}
			b = b[n:]
		}
		if r.Status()&tc.status == 0 {
			t.Fatal(tc, r.Status())
		}
	}
}
