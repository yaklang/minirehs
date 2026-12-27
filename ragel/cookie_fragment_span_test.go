package ragel

import (
	"strings"
	"testing"
)

func TestCookieSuffixSpan(t *testing.T) {
	names, err := CompileTextPlan(TextSpec{Words: []Word{{ID: 1, Text: "memo", Match: WordExact}}})
	if err != nil {
		t.Fatal(err)
	}
	forms := func(xs ...string) *ASCIIClassifier {
		p, err := CompileASCIIClassifier(xs, 32)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p, err := CompileCookieNamesWithFragmentPlan(CookieSchema{}, names, CookieFragmentPlan{Forms: forms("tag ", "entry "), First: 1, Prefixes: 3, ContinueAfter: "t"})
	if err != nil {
		t.Fatal(err)
	}
	span := CookieSuffixSpan{Begin: 2, Mark: 4, Forms: forms("blue", "[a-z]+", "[a-z~]+")}
	a := CookieFragmentSuffix{After: 1, Plan: CookieFragmentPlan{First: 3, Forms: forms(" +[a-z~]+!", " +[a-z~]+", " +[a-z~]+")}, Span: span, Opaque: '~'}
	b := CookieFragmentSuffix{After: 2, Plan: CookieFragmentPlan{First: 4, Forms: forms("[a-z! ]+!", "[a-z! ]+", "[a-z! ]*[a-z!]")}, Span: span}
	b.Span.Previous = true
	g, err := p.WithFragmentSuffixes(a, b)
	if err != nil {
		t.Fatal(err)
	}
	for i, edit := range []func(*CookieFragmentSuffix){
		func(a *CookieFragmentSuffix) { a.Span.Mark = 0 }, func(a *CookieFragmentSuffix) { a.Span.Forms = nil },
		func(a *CookieFragmentSuffix) { a.Span.Begin = 8 }, func(a *CookieFragmentSuffix) { a.Count = 2; a.MaxBytes = 2 },
	} {
		s := a
		edit(&s)
		if _, err = p.WithFragmentSuffixes(s); err == nil {
			t.Fatalf("accepted span %d", i)
		}
	}
	raw := []byte("tag   blue!;tag  b\xff!;tag  blue!=dark;tag  blue;entry blue  !;entry tea!!;entry red!  ;entry lake! next;entry !!!;tag  blue!")
	spans := []CookieSpan{{6, 10, 7}, {5, 7, 0}, {}, {}, {6, 10, 7}, {6, 10, 0}, {6, 9, 6}, {}, {6, 8, 0}, {5, 9, 7}}
	c := g.Read(raw)
	var e CookieEvent
	var want []CookieEvent
	for c.Next(&e, nil, false) {
		if len(want) >= len(spans) || e.FragmentSpan != spans[len(want)] {
			t.Fatalf("wrong interval %d", len(want))
		}
		want = append(want, e)
	}
	if len(want) != len(spans) {
		t.Fatal("missing events")
	}
	checkCookieDetailCuts(t, g, raw, want)
	if n := testing.AllocsPerRun(50, func() {
		cur := g.Read(raw)
		for cur.Next(&e, nil, false) {
		}
	}); n != 0 {
		t.Fatalf("allocated %v", n)
	}
	for _, n := range []int{65528, 65529, 65536} {
		b := []byte("tag  " + strings.Repeat("a", n+1) + "!")
		c := g.Read(b)
		if !c.Next(&e, nil, false) || (e.FragmentSpan.Start != 0) != (len(b) <= 65535) {
			t.Fatalf("span overflow %d", n)
		}
	}
}

func TestCookieSuffixPendingEnd(t *testing.T) {
	names, err := CompileTextPlan(TextSpec{Words: []Word{{ID: 1, Text: "memo", Match: WordExact}}})
	if err != nil {
		t.Fatal(err)
	}
	root, err := CompileASCIIClassifier([]string{"memo "}, 32)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileCookieNamesWithFragmentPlan(CookieSchema{}, names, CookieFragmentPlan{Forms: root, First: 2, Prefixes: 1})
	if err != nil {
		t.Fatal(err)
	}
	form, err := CompileASCIIClassifier([]string{"[a-z ]+!?", "[a-z ]+"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	detail, err := CompileASCIIClassifier([]string{"tea", "tea +", "tea +time"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	s := CookieFragmentSuffix{After: 2, Plan: CookieFragmentPlan{First: 3, Forms: form}, Span: CookieSuffixSpan{Begin: 2, Mark: 2, Forms: detail}}
	g, err := p.WithFragmentSuffixes(s)
	if err != nil {
		t.Fatal(err)
	}
	s.Span.Previous = true
	if _, err := p.WithFragmentSuffixes(s); err == nil {
		t.Fatal("accepted conflicting pending marks")
	}
	raw := []byte("memo tea   ;memo tea   !   ;memo tea  time  ;memo tea  =yes;memo tea  ")
	spans := []CookieSpan{{5, 8, 1}, {5, 11, 2}, {5, 14, 4}, {}, {5, 8, 1}}
	var want []CookieEvent
	c := g.Read(raw)
	var e CookieEvent
	for c.Next(&e, nil, false) {
		if len(want) >= len(spans) || e.FragmentSpan != spans[len(want)] {
			t.Fatalf("pending end %d: %v", len(want), e.FragmentSpan)
		}
		want = append(want, e)
	}
	if len(want) != len(spans) {
		t.Fatal("lost event")
	}
	checkCookieDetailCuts(t, g, raw, want)
}
