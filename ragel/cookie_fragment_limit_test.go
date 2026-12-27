package ragel

import (
	"bytes"
	"strings"
	"testing"
)

func TestCookieFragmentPrefixLimit(t *testing.T) {
	names, err := CompileTextPlan(TextSpec{Words: []Word{{ID: 1, Text: "tea", Match: WordExact}}})
	if err != nil {
		t.Fatal(err)
	}
	a, err := CompileASCIIClassifier([]string{"[a-z \\t\\v,]*>[a-z >]+", "[a-z]+ ", "green"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileCookieNamesWithFragmentPlan(CookieSchema{}, names, CookieFragmentPlan{Forms: a, First: 5, Prefixes: 2, ContinueAfter: " \t\v,>"})
	if err != nil {
		t.Fatal(err)
	}
	spec := CookiePrefixLimit{On: 5, Separator: '>', Trim: " \t\v", MaxBytes: 4}
	g, err := p.WithFragmentPrefixLimit(spec)
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range []CookiePrefixLimit{{5, '>', "\r", 4}, {5, '>', ">", 4}, {6, '>', " ", 4}, {5, ':', " ", 4}, {5, '>', "", 1021}, {33, '>', "", 4}, {1, '>', "", 4}} {
		if _, err = p.WithFragmentPrefixLimit(v); err == nil {
			t.Fatalf("accepted invalid width spec %d", i)
		}
	}
	if _, err = g.WithFragmentPrefixLimit(spec); err == nil {
		t.Fatal("replaced another register")
	}
	raw := []byte("tea>green; lake  >blue;earth >green; \v\vlake\t\v> blue; t  a>red; t   a>red; tea    >new; \v\v\t>blue; t,v v>blue>sky; seedling>dry=one;green>2;green>blue;apple >  ;green")
	c := p.Read(raw)
	var want []CookieEvent
	var e CookieEvent
	for c.Next(&e, nil, false) {
		if e.PrefixWithinLimit {
			t.Fatal("original plan changed")
		}
		left, _, ok := bytes.Cut(raw[e.Start:e.End], []byte(">"))
		e.PrefixWithinLimit = ok && e.Has(5) && len(bytes.Trim(left, spec.Trim)) <= spec.MaxBytes
		want = append(want, e)
	}
	checkCookieDetailCuts(t, g, raw, want)
	for _, n := range []int{1, 4, 128, 1020} {
		spec.MaxBytes = n
		r, err := p.WithFragmentPrefixLimit(spec)
		if err != nil {
			t.Fatal(err)
		}
		for _, delta := range []int{-1, 0, 1} {
			for _, trim := range []string{"", strings.Repeat("\v", 1100)} {
				x := strings.Repeat("a", n+delta)
				b := []byte("; " + trim + x + trim + ">lake")
				c := r.Read(b)
				if !c.Next(&e, nil, false) || !e.Has(5) || e.PrefixWithinLimit != (delta <= 0) {
					t.Fatalf("wrong limit %d delta %d", n, delta)
				}
			}
		}
	}
}
