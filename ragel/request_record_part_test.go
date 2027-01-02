package ragel

import (
	"reflect"
	"strings"
	"testing"
)

func TestRequestRecordParts(t *testing.T) {
	words, err := CompileLiteralMask([]LiteralBit{{0, "name="}, {1, "memo"}, {2, "y\n-x"}, {64, "file="}})
	if err != nil {
		t.Fatal(err)
	}
	headers, err := fixtureProperties(PropertySpec{Keys: []PropertyKey{{Name: "Content-Disposition", Role: 7}}})
	if err != nil {
		t.Fatal(err)
	}
	const base = 11
	for _, tc := range []struct {
		lines bool
		src   string
		limit int
	}{
		{false, "--memo\r\nContent-Disposition: form-data; name=day\r\n\r\nMay\r\n--memo--\r\n", 4},
		{false, "May\n-x\n--memo\n--note\n--file=June\n-", 2},
		{false, "\n--May\n--\n--", 5},
		{true, "--memo\n\tContent-Disposition: form-data; name=day\r\n \t\r\nMay\n--memo--\n", 6},
		{true, "Content-Disposition : note\n\tmemo  ", 4},
	} {
		read := func(cut int) (RequestPartFacts, []RequestPart) {
			var r RequestPartReader
			b := make([]RequestPart, tc.limit)
			var err error
			if tc.lines {
				err = r.ResetLines(headers, words, base, b)
			} else {
				err = r.Reset(words, base, b)
			}
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < len(tc.src); {
				n := len(tc.src)
				if cut < 0 {
					n = i + 1
				} else if i < cut {
					n = cut
				}
				buf := []byte(tc.src[i:n])
				if err := r.Feed(buf, false); err != nil {
					t.Fatal(err)
				}
				clear(buf)
				if r.Done() || r.Status()&Partial == 0 {
					t.Fatal(r.Status())
				}
				i = n
			}
			if err := r.Feed(nil, true); err != nil || !r.Done() {
				t.Fatal(err)
			}
			f := r.Facts()
			return f, b[:f.Count]
		}
		f, parts := read(0)
		sep := "\n--"
		if tc.lines {
			sep = "\n"
		}
		want := strings.Split(tc.src, sep)
		if want[len(want)-1] == "" {
			want = want[:len(want)-1]
		}
		if f.Next != base+len(tc.src) || f.Count != min(tc.limit, len(want)) || (len(want) > tc.limit) != (f.Status&Overflow != 0) {
			t.Fatal(f, want)
		}
		var lo, hi uint64
		for i, s := range want {
			if tc.lines {
				s = strings.TrimSpace(s)
			}
			a, b := words.Matches([]byte(s))
			lo |= a
			hi |= b
			if i >= tc.limit {
				continue
			}
			e := parts[i]
			if tc.src[e.Start-base:e.End-base] != s || e.Lo != a || e.Hi != b || (e.Role == 7) != (tc.lines && strings.HasPrefix(s, "Content-Disposition:")) {
				t.Fatalf("got %+v want %q", e, s)
			}
			if e.Terminated != (i+1 < len(want) || strings.HasSuffix(tc.src, sep)) {
				t.Fatal(tc.src, i, e)
			}
		}
		if f.Lo != lo || f.Hi != hi {
			t.Fatal(f, lo, hi)
		}
		for cut := -1; cut <= len(tc.src); cut++ {
			g, q := read(cut)
			if g != f || !reflect.DeepEqual(parts, q) {
				t.Fatal(tc.src, cut, g, q)
			}
		}
	}
}
