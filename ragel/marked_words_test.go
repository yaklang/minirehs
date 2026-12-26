package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func demoWords(t *testing.T) MarkedWordsSpec {
	t.Helper()
	words, err := CompileASCIIClassifier([]string{"(?i:alpha)", "/n"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	s := MarkedWordsSpec{
		Mark: '~', Alternate: '%', Space: " \t", Pair: "|", Break: ";", Quote: "'\"", MarkedSpace: ' ', NoEscape: '\'', HeadLead: '/',
		Words: words, Head: 1, Selector: 2,
	}
	for i := range s.Allowed {
		s.Allowed[i] = (i >= 32 && i < 127) || i == 9
		s.Escapable[i] = i >= 'a' && i <= 'z' || i >= 'A' && i <= 'Z'
	}
	return s
}

func TestMarkedWordsBoundaries(t *testing.T) {
	p, err := CompileMarkedWords(demoWords(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		"", "Alpha", "Al~pha~ /n ca~~rd", "alpha /n name mar~~k", "alpha~~/n~~str~~eet", "alpha~~/n~~:~",
		"car%t||note 'green | tree' ; i%tem", "alpha 'red~blue'", "a~", "a|", "a''b", "a||b", "a~~", "alpha~~/n~~" + strings.Repeat("a", 65),
		"one two %three", "~a %b", "left~|right", "a; b ; c ; d ; e", strings.Repeat("a ", 13),
	} {
		b := []byte(input)
		var w MarkedReader
		if err := w.Reset(p); err != nil {
			t.Fatal(err)
		}
		one, err := w.Feed(b, true)
		if err != nil {
			t.Fatal(err)
		}
		want := *one
		if one.FirstMark != strings.IndexByte(input, '~') {
			t.Fatal("first mark")
		}
		for cut := 0; cut <= len(b); cut++ {
			if err = w.Reset(p); err != nil {
				t.Fatal(err)
			}
			if v, e := w.Feed(b[:cut], false); v != nil || e != nil {
				t.Fatal("partial")
			}
			v, e := w.Feed(b[cut:], true)
			if e != nil || *v != want {
				t.Fatalf("cut %d: %s", cut, input)
			}
			if _, e = w.Feed(nil, true); e == nil {
				t.Fatal("continued beyond finish")
			}
		}
	}
}

func TestMarkedWordsRoles(t *testing.T) {
	s := demoWords(t)
	p, err := CompileMarkedWords(s)
	if err != nil {
		t.Fatal(err)
	}
	var r MarkedReader
	read := func(input string) *MarkedWords {
		if r.Reset(p) != nil {
			t.Fatal("reset")
		}
		v, e := r.Feed([]byte(input), true)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	v := read("Al~pha~ /n ca~~rd||green \"a|b\"")
	if v.Status != 0 || v.Count != 2 || !v.Rows[0].Nested || v.Rows[0].Words[0].Marks != 2 || v.Rows[0].Words[2].Marks != 1 || v.Rows[1].Count != 2 || v.Rows[1].Nested || string(v.Text[:v.Size]) != "Alpha/ncardgreena|b" {
		t.Fatal("wrong row roles")
	}
	tail := v.Rows[1].Words[1]
	if tail.RawStart != 25 || tail.RawEnd != 30 || string(v.Text[tail.Start:tail.End]) != "a|b" {
		t.Fatalf("tail %+v", tail)
	}
	v = read("alpha~~/n~~str~~eet")
	if string(v.Wrapped[:v.WrappedSize]) != "street" || v.Status&Invalid == 0 {
		t.Fatal("independent spelling")
	}
	if read("one~~/n~~text").WrappedSize != 0 || read("alpha /n red~~").Status != Invalid || read("alpha /n 'red~a'").Status != Invalid || read("x;y;z;a;b").Status != Overflow || read(strings.Repeat("abc ", 13)).Status != Overflow {
		t.Fatal("missed boundary")
	}
	if _, e := CompileMarkedWords(MarkedWordsSpec{}); e == nil {
		t.Fatal("empty schema")
	}
	s.Space += ";"
	if _, e := CompileMarkedWords(s); e == nil {
		t.Fatal("ambiguous alphabet")
	}
	r.Reset(p)
	if _, e := r.Feed(make([]byte, 513), false); e == nil {
		t.Fatal("input overflow")
	}
}

func TestMarkedWordsRandomChunks(t *testing.T) {
	p, err := CompileMarkedWords(demoWords(t))
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(881))
	const chars = " a/bb c~''\"\"/n|abc/;n\t%\x80\x00"
	var one, many MarkedReader
	s := make([]byte, 512)
	for i := 0; i < 2000; i++ {
		b := s[:rng.Intn(len(s)+1)]
		for j := range b {
			b[j] = chars[rng.Intn(len(chars))]
		}
		one.Reset(p)
		many.Reset(p)
		v, err := one.Feed(b, true)
		if err != nil {
			t.Fatal(err)
		}
		for len(b) > 0 {
			n := min(len(b), 1+rng.Intn(13))
			if _, e := many.Feed(b[:n], false); e != nil {
				t.Fatal(e)
			}
			b = b[n:]
		}
		u, e := many.Feed(nil, true)
		if e != nil || *u != *v {
			t.Fatalf("iteration %d", i)
		}
	}
	if alloc := testing.AllocsPerRun(100, func() {
		var w MarkedReader
		w.Reset(p)
		_, _ = w.Feed(s, true)
	}); alloc != 0 {
		t.Fatalf("allocations %v", alloc)
	}
}
