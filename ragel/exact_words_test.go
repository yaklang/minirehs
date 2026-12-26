package ragel

import (
	"strconv"
	"strings"
	"testing"
)

func TestExactWordsStreaming(t *testing.T) {
	words := []string{"alph", "alpha", "beta", "alph", "a\x00z", "a\xffz", strings.Repeat("p", 68)}
	for i := 0; i < 501; i++ {
		words = append(words, strconv.Itoa(i))
	}
	p, err := CompileExactWords(words)
	if err != nil {
		t.Fatal(err)
	}
	words[0] = "replaced"
	for _, tc := range []struct {
		s  string
		id int
	}{{"alph", 1}, {"alpha", 2}, {"Alpha", 0}, {"alphas", 0}, {"beta", 3}, {"a\x00z", 5}, {"a\xffz", 6}, {"", 0}, {"a", 0}, {"500", 508}, {"005", 0}, {strings.Repeat("p", 68), 7}, {strings.Repeat("p", 4), 0}} {
		b := []byte(tc.s)
		if got := p.Lookup(b); got != tc.id {
			t.Errorf("lookup %q = %d", tc.s, got)
		}
		for i := 0; i <= len(b); i++ {
			r := p.Start()
			if id, status := r.Feed(b[:i], false); id != 0 || status&Partial == 0 {
				t.Fatal("published partial match")
			}
			if id, status := r.Feed(b[i:], true); id != tc.id || status != 0 {
				t.Errorf("feed %q cut %d = %d, %v", tc.s, i, id, status)
			}
			if _, status := r.Feed(nil, true); status != Invalid {
				t.Error("reused completed field")
			}
		}
	}
	data := []byte("alpha")
	if allocs := testing.AllocsPerRun(100, func() {
		r := p.Start()
		r.Feed(data[:2], false)
		id, _ := r.Feed(data[2:], true)
		if p.Lookup(data) != id {
			panic("different")
		}
	}); allocs != 0 {
		t.Fatal(allocs)
	}
}

func TestExactWordsBounded(t *testing.T) {
	for _, words := range [][]string{{""}, {strings.Repeat("f", 65535)}, {strings.Repeat("f", 33000), strings.Repeat("g", 33000)}, make([]string, 65536)} {
		if _, err := CompileExactWords(words); err == nil {
			t.Error("accepted invalid declaration")
		}
	}
	p, err := CompileExactWords(nil)
	if err != nil || p.Lookup(nil) != 0 || p.Lookup([]byte("abc")) != 0 {
		t.Error("nonempty dictionary")
	}
	r := new(ExactWords).Start()
	if _, s := r.Feed(nil, true); s != Invalid {
		t.Error("zero plan accepted")
	}
}
