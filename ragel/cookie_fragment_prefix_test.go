package ragel

import "testing"

func TestCookieFragmentPrefixExclusion(t *testing.T) {
	names, err := CompileTextPlan(TextSpec{Words: []Word{{ID: 1, Text: "tea", Match: WordExact}}})
	if err != nil {
		t.Fatal(err)
	}
	forms, err := CompileASCIIClassifier([]string{`[a-zA-Z]+[ \t]`, `[a-z]+[0-9]+`}, 32)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileCookieNamesWithFragmentPlan(CookieSchema{}, names, CookieFragmentPlan{Forms: forms, First: 12, Prefixes: 1})
	if err != nil {
		t.Fatal(err)
	}
	spec := CookiePrefixFilter{On: 12, Exact: []string{"tea ", "tea\t"}, FoldASCII: []string{"Lake ", "Lake\t"}}
	q, err := p.WithFragmentPrefixFilter(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Exact[0] = "June "
	for i, bad := range []CookiePrefixFilter{{On: 12}, {On: 13, Exact: []string{"tea "}}, {On: 12, Exact: []string{""}}, {On: 12, FoldASCII: []string{"abcdefghijklmnop "}}} {
		if _, err = p.WithFragmentPrefixFilter(bad); err == nil {
			t.Fatalf("accepted invalid filter %d", i)
		}
	}
	if _, err = q.WithFragmentPrefixFilter(spec); err == nil {
		t.Fatal("replaced an existing filter")
	}
	raw := []byte("June first; tea notes; Tea\tlight; LAkE 读书; June morning; June   ; June July=blue; Lake;June7 dawn; June \t \xff; ;")
	flags := []bool{false, false, true, false, true, false, false, false, false, true}
	base := p.Read(raw)
	var want []CookieEvent
	var ev CookieEvent
	for base.Next(&ev, nil, false) {
		if ev.PrefixExcluded || len(want) >= len(flags) {
			t.Fatal("original grammar changed")
		}
		ev.PrefixExcluded = flags[len(want)]
		want = append(want, ev)
	}
	if len(want) != len(flags) {
		t.Fatal("fixture event count changed")
	}
	for cut := -1; cut <= len(raw); cut++ {
		n := 0
		check := func() {
			if n >= len(want) || ev != want[n] {
				t.Fatalf("cut %d event %d: wrong proof or changed evidence", cut, n)
			}
			n++
		}
		if cut < 0 {
			c := q.Read(raw)
			for c.Next(&ev, nil, false) {
				check()
			}
		} else {
			r := q.Reader(nil)
			for j, b := range [][]byte{raw[:cut], raw[cut:]} {
				for {
					used, ok := r.Next(b, j == 1, false, &ev)
					b = b[used:]
					if !ok {
						break
					}
					check()
				}
			}
		}
		if n != len(want) {
			t.Fatalf("cut %d: missing events", cut)
		}
	}
	// A handoff before the boundary must carry the running key digest.
	early, err := CompileCookieNamesWithFragmentPlan(CookieSchema{}, names, CookieFragmentPlan{Forms: forms, First: 12, Prefixes: 1, ContinueAfter: "Jt"})
	if err != nil {
		t.Fatal(err)
	}
	early, err = early.WithFragmentPrefixFilter(CookiePrefixFilter{On: 12, Exact: []string{"tea "}})
	if err != nil {
		t.Fatal(err)
	}
	c := early.Read([]byte("; June morning; tea notes"))
	if !c.Next(&ev, nil, false) || !ev.Has(12) || !ev.PrefixExcluded || !c.Next(&ev, nil, false) || !ev.Has(12) || ev.PrefixExcluded {
		t.Fatal("continuation lost the original prefix")
	}
}
