package ragel

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestCookieDictionaryValues(t *testing.T) {
	spec := cookieTestSchema(t)
	spec.ExtraForms = nil
	spec.Fragment = Schema{}
	base, err := CompileCookieSchema(spec)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := CompileExactIDs([]string{"a", "a b", "a b c", "alpha", "apple", "ax", "*", "{}"}, []uint16{9, 8, 3, 7, 6, 4, 13, 55})
	g, err := base.WithValueDictionary(d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.WithValueDictionary(d); err == nil {
		t.Fatal("double projection")
	}
	if _, err := CompileFlow(FlowSchema{Cookies: FlowCookies{Grammar: g}, Bindings: []FlowBinding{{Part: FlowCookieValue, Exact: d}}}); err == nil {
		t.Fatal("duplicated exact matcher")
	}
	check := func(x *CookieEvent, raw []byte) {
		eligible := x.Equal > x.Start && !x.NameMatch
		var id int
		if eligible {
			id = d.Lookup(raw[x.Equal+1 : x.End])
		}
		if x.ValueIndexed != eligible || int(x.ValueID) != id {
			t.Fatalf("dictionary mismatch with width %d at %d, active %v vs %v id %d vs %d", len(raw), x.Start, x.ValueIndexed, eligible, x.ValueID, id)
		}
	}
	run := func(raw []byte, wire bool) {
		a, b := base.Read(raw), g.Read(raw)
		if wire {
			a, b = base.CookieHeaders(), g.CookieHeaders()
			if !a.startLine(raw) || !b.startLine(raw) {
				t.Fatal("line unavailable")
			}
		}
		var n, m CookieNames
		for {
			var x, y CookieEvent
			ok := a.Next(&x, &n, false)
			if ok != b.Next(&y, &m, false) {
				t.Fatal("pair count")
			}
			if !ok {
				break
			}
			check(&y, raw)
			y.ValueID, y.ValueIndexed = 0, false
			if x != y || a.cursor.pos != b.cursor.pos || a.cursor.wire != b.cursor.wire {
				t.Fatalf("pair evidence changed at width %d pos %d, wire %v: %+v vs %+v", len(raw), x.Start, wire, x, y)
			}
		}
	}
	for _, raw := range [][]byte{
		[]byte("n=a; n=a b ; m=a b c; name=apple; k=alpha ;x=ax; n=;=a; Key=a; y;z=a "),
		[]byte("n={}; name=* ; v=a ; z= a; q=alpha \t \r\n"), []byte("n=a b \t z;k=a\x00"),
	} {
		run(raw, false)
		run(raw, true)
		for i := 0; i <= len(raw); i++ {
			for _, v := range cookieParts(t, g, raw, [][]byte{raw[:i], raw[i:]}) {
				check(&v, raw)
			}
		}
	}
	rng := rand.New(rand.NewSource(57))
	for i := 0; i < 3000; i++ {
		source := []byte("a bcx=\r;\"%\t\x00\xff")
		raw := append([]byte("n=a"), bytes.Repeat([]byte{'a'}, i%51)...)
		for j := 3; j < len(raw); j++ {
			raw[j] = source[rng.Intn(len(source))]
		}
		run(raw, false)
		run(raw, true)
	}
	sample := []byte("n=alpha; q=a b; r=*; s=z")
	if a := testing.AllocsPerRun(100, func() {
		v := g.Read(sample)
		var e CookieEvent
		for v.Next(&e, nil, false) {
		}
	}); a != 0 {
		t.Fatalf("allocated %g", a)
	}
}
