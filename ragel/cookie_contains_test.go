package ragel

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func TestCookieContainsEveryCut(t *testing.T) {
	const hit = 1 << 58
	spec := cookieTestSchema(t)
	spec.ExtraForms = nil
	spec.Fields.MaxValueBytes = 80
	spec.Fields.MaxFormBytes = 80
	base, e := CompileCookieSchema(spec)
	if e != nil {
		t.Fatal(e)
	}
	base, e = base.WithObjectForms(spec.Fields.Forms)
	if e != nil {
		t.Fatal(e)
	}
	terms := []string{"Apricot", "BOOK", "yz", "ffx", "7b%22nu", "!!", "1234", "p", "tuner."}
	g, e := base.WithValueContains(hit, terms...)
	if e != nil {
		t.Fatal(e)
	}
	check := func(src string, every bool) {
		b := []byte(src)
		cur, ref := g.Read(b), base.Read(b)
		var nw, old CookieNames
		var got []CookieEvent
		for {
			var x, y CookieEvent
			more := cur.Next(&x, &nw, false)
			if more != ref.Next(&y, &old, false) {
				t.Fatal("event count")
			}
			if !more {
				break
			}
			if y.Value.FormsKnown {
				value := strings.ToLower(src[y.Equal+1 : y.End])
				for _, term := range terms {
					if strings.Contains(value, strings.ToLower(term)) {
						y.Value.Forms |= hit
					}
				}
			}
			if x != y {
				t.Fatalf("projection %q %+v expected %+v", src, x, y)
			}
			got = append(got, x)
		}
		if !every {
			return
		}
		for i := 0; i <= len(b); i++ {
			r := g.Reader(nil)
			var xs []CookieEvent
			for pass, d := range [][]byte{b[:i], b[i:]} {
				for {
					var e CookieEvent
					n, ok := r.Next(d, pass != 0, false, &e)
					d = d[n:]
					if !ok {
						break
					}
					xs = append(xs, e)
				}
			}
			if !reflect.DeepEqual(xs, got) {
				t.Fatalf("cut %d of %q: %+v vs %+v", i, src, xs, got)
			}
		}
	}
	for _, word := range terms {
		for n := 0; n <= 12; n++ {
			check("a="+strings.Repeat("0", n)+word+"99;a2=ok;unbound; h="+strings.ToUpper(word), true)
		}
	}
	for _, s := range []string{"a=%7B%22NU%22;v=blue", "z=%7b%22nu", "x=P  ;c=bo;d=ok", "v= a P q;w=", "a=" + strings.Repeat("s", 79) + "yz", "z=你好;w=fF", "x=123;z=4;Key=1234"} {
		check(s, true)
	}
	rng := rand.New(rand.NewSource(812))
	const val = "aBFxyzp!13049_ \t.oFk;="
	for i := 0; i < 4000; i++ {
		b := make([]byte, rng.Intn(130))
		for k := range b {
			b[k] = val[rng.Intn(len(val))]
		}
		check("k="+string(b), false)
	}
	for _, bad := range []string{"", "x ", "j;", "x\n", "aβ", strings.Repeat("j", 64)} {
		if _, e := base.WithValueContains(hit, bad); e == nil {
			t.Fatal("invalid accepted")
		}
	}
	if _, e := base.WithValueContains(1, "apple"); e == nil {
		t.Fatal("output collision")
	}
}

func TestCookieContainsBlockPrefixes(t *testing.T) {
	const hit = 1 << 58
	s := cookieTestSchema(t)
	s.Fragment, s.ExtraForms = Schema{}, nil
	s.Fields.MaxValueBytes, s.Fields.MaxFormBytes = 80, 80
	base, err := CompileCookieSchema(s)
	if err != nil {
		t.Fatal(err)
	}
	base, err = base.WithObjectForms(s.Fields.Forms)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		terms []string
		value string
		want  bool
	}{
		{[]string{"x", "Abc"}, "000X0000", true},
		{[]string{"Abc"}, "0000000aBC000000", true},
		{[]string{"Abc"}, "000000ABc0000000", true},
		{[]string{"Abc"}, "000aBC00", true},
		{[]string{"Abc"}, "000000a0BC000000", false},
		{[]string{"Abc", "x7"}, "000000X7", true},
	} {
		g, err := base.WithValueContains(hit, tc.terms...)
		if err != nil {
			t.Fatal(err)
		}
		for _, prefix := range []string{"k=", "k=%7B%22"} {
			raw := []byte(prefix + tc.value)
			cur := g.Read(raw)
			var e CookieEvent
			if !cur.Next(&e, nil, false) || !e.Value.FormsKnown || (e.Value.Forms&hit != 0) != tc.want {
				t.Fatalf("%q terms %v: %+v", raw, tc.terms, e)
			}
			for cut := 0; cut <= len(raw); cut++ {
				got := cookieParts(t, g, raw, [][]byte{raw[:cut], raw[cut:]})
				if len(got) != 1 || got[0] != e {
					t.Fatalf("%q cut %d: %+v want %+v", raw, cut, got, e)
				}
			}
		}
	}
}

func TestCookieContainsComposition(t *testing.T) {
	g, e := compactCookieGrammar(t, true).WithValueContains(32, "K", "kk", "Foo", "z", "barbaz", "abcdefg", "I")
	if e != nil {
		t.Fatal(e)
	}
	p := g.fields.contains
	for _, prefix := range []string{"", "k", "f", "fo", "a", "ABCDef", "barba", "zz"} {
		var start cookieWordState
		for i := range len(prefix) {
			start.step(p, prefix[i])
		}
		for a := range 128 {
			for b := range 128 {
				s, two := start, start
				s.step(p, byte(a))
				s.step(p, byte(b))
				two.pair(p, uint64(a|b<<8))
				if s.active != two.active || (s.seen&p.end != 0) != (two.seen&p.end != 0) {
					t.Fatalf("pair %s %d %d", prefix, a, b)
				}
			}
		}
	}
}
