package ragel

import (
	"math/rand"
	"testing"
)

func TestDelimiterPlanSpan(t *testing.T) {
	r := rand.New(rand.NewSource(519))
	for _, decl := range [][2]string{{"", ""}, {"/", "+"}, {"&=", "&%"}, {"\x00\x80\xff", "\x80\x80\n"}} {
		var tags [256]uint16
		var stop, counted [256]bool
		for i := range tags {
			tags[i] = uint16(1) << uint(i&15)
		}
		for _, c := range []byte(decl[0]) {
			stop[c] = true
		}
		for _, c := range []byte(decl[1]) {
			counted[c] = true
		}
		plan := CompileDelimiterPlan(decl[0], decl[1], tags)
		for length := 0; length < 512; length++ {
			b := make([]byte, length)
			r.Read(b)
			i, count := 0, 0
			var f uint16
			for ; i < len(b) && !stop[b[i]]; i++ {
				f |= tags[b[i]]
				if counted[b[i]] {
					count++
				}
			}
			if end, m, n := plan.Span(b); end != i || m != f || n != count {
				t.Fatalf("span length %d got %d/%x/%d want %d/%x/%d", length, end, m, n, i, f, count)
			}
			for ; i < len(b); i++ {
				f |= tags[b[i]]
				if counted[b[i]] {
					count++
				}
			}
			if m, n := plan.Facts(b); m != f || n != count {
				t.Fatalf("facts length %d got %x/%d want %x/%d", length, m, n, f, count)
			}
		}
	}
}

func TestPrefixedDelimiter(t *testing.T) {
	p := CompileDelimiterPlan("02\x00", "", [256]uint16{})
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"", false}, {"0", false}, {"0%", false}, {"%%2", true}, {"%\x00", true}, {"\x00%", false}, {"%a0%2", true}, {"%a%7", false},
	} {
		if p.HasPrefixedDelimiter([]byte(tc.text), '%') != tc.want {
			t.Errorf("length %d want %t", len(tc.text), tc.want)
		}
	}
}

func TestUnquotedEnd(t *testing.T) {
	p := CompileDelimiterPlan(",;", "", [256]uint16{})
	for _, tc := range []struct {
		s      string
		end    int
		closed bool
	}{
		{"", 0, true}, {",ab", 0, true}, {"a;b", 1, true}, {"abc", 3, true},
		{`a="b,c",d`, 7, true}, {`'x,"y';d`, 6, true}, {`'x;z`, 4, false},
		{`a='x';"y`, 5, true}, {`a='x"`, 5, false},
	} {
		if n, closed := p.UnquotedEnd([]byte(tc.s), '\'', '"'); n != tc.end || closed != tc.closed {
			t.Errorf("field %q got %d/%t", tc.s, n, closed)
		}
	}
}
