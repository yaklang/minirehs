package ragel

import "testing"

func TestCookieFragmentSuffix(t *testing.T) {
	names, err := CompileTextPlan(TextSpec{Words: []Word{{ID: 1, Text: "tea", Match: WordExact}}})
	if err != nil {
		t.Fatal(err)
	}
	classify := func(xs ...string) *ASCIIClassifier {
		x, err := CompileASCIIClassifier(xs, 64)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	primary := CookieFragmentPlan{Forms: classify("tea ", "book,", "book,[a-z]+", "leaf,", "[a-z]+>green"), First: 2, Prefixes: 11, ContinueAfter: "t ,>"}
	g, err := CompileCookieNamesWithFragmentPlan(CookieSchema{}, names, primary)
	if err != nil {
		t.Fatal(err)
	}
	g, err = g.WithFragmentPrefixLimit(CookiePrefixLimit{6, '>', " ", 3})
	if err != nil {
		t.Fatal(err)
	}
	s := CookieFragmentSuffix{After: 2, Plan: CookieFragmentPlan{First: 14, Forms: classify("[a-z]+", "b", "[a-z]+"), Prefixes: 2}, Count: 4, MaxBytes: 4}
	a := CookieFragmentSuffix{After: 5, Plan: CookieFragmentPlan{First: 8, Forms: classify("(?:[a-z~]+,)*[a-z~]+", "(?:[a-z~]+,)*[a-z~]+", "(?:[a-z~]+,)*")}, Count: 2, Reset: 4, MaxBytes: 3, Opaque: '~'}
	for i, edit := range []func(*CookieFragmentSuffix){
		func(s *CookieFragmentSuffix) { s.After = 3 },
		func(s *CookieFragmentSuffix) { s.After = 9 },
		func(s *CookieFragmentSuffix) { s.Plan.First = 4 },
		func(s *CookieFragmentSuffix) { s.Opaque = 255 },
		func(s *CookieFragmentSuffix) { s.MaxBytes = 1023 },
		func(s *CookieFragmentSuffix) { s.Count = 64 },
		func(s *CookieFragmentSuffix) { s.Reset = s.Count },
		func(s *CookieFragmentSuffix) { s.Plan.Forms = nil },
	} {
		b := s
		edit(&b)
		if _, err = g.WithFragmentSuffixes(b); err == nil {
			t.Fatalf("accepted suffix %d", i)
		}
	}
	q, err := g.WithFragmentSuffixes(a, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = q.WithFragmentSuffixes(s); err == nil {
		t.Fatal("reattached suffix")
	}
	raw := []byte("tea blue;tea brown;tea red;tea blu=sky;tea ; tea \xff;leaf,big; leaf,\xffab;leaf,green,red;leaf,green;leaf,red,;leaf,big ,red;bee>green;book,read; tea b   ")
	extra := []uint64{3 << 13, 2 << 13, 1 << 13, 0, 0, 0, 128, 128, 128, 0, 0, 0, 0, 0, 3 << 13}
	base := g.Read(raw)
	var e CookieEvent
	var want []CookieEvent
	for base.Next(&e, nil, false) {
		if e.FragmentFacts>>6 != 0 || len(want) >= len(extra) {
			t.Fatal("source plan changed")
		}
		e.FragmentFacts |= extra[len(want)]
		want = append(want, e)
	}
	if len(want) != len(extra) {
		t.Fatal("wrong event count")
	}
	checkCookieDetailCuts(t, q, raw, want)
}
