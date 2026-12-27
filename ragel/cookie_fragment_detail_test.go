package ragel

import "testing"

func TestCookieFragmentDetail(t *testing.T) {
	names, err := CompileTextPlan(TextSpec{Words: []Word{{ID: 1, Text: "tea", Match: WordExact}}})
	if err != nil {
		t.Fatal(err)
	}
	forms := func(xs ...string) *ASCIIClassifier {
		p, err := CompileASCIIClassifier(xs, 64)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	primary := CookieFragmentPlan{Forms: forms("tea", "tea ", "tea *leaf", "([a-z]+)"), First: 1, Prefixes: 2, ContinueAfter: " ,"}
	detail := CookieFragmentPlan{Forms: forms("morning", "morning,", "morning,? *tea", "tea leaf", "tea, .*"), First: 8, Prefixes: 2}
	base, err := CompileCookieNamesWithFragmentPlan(CookieSchema{}, names, primary)
	if err != nil {
		t.Fatal(err)
	}
	g, err := CompileCookieNamesWithFragmentDetail(CookieSchema{}, names, primary, detail, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range []CookieFragmentPlan{{}, {Forms: detail.Forms, First: 3}, {Forms: detail.Forms, First: 63}, {Forms: detail.Forms, First: 9, Prefixes: 32}, {Forms: detail.Forms, First: 9, ContinueAfter: "t"}} {
		if _, err = CompileCookieNamesWithFragmentDetail(CookieSchema{}, names, primary, p, 0); err == nil {
			t.Fatalf("invalid detail %d compiled", i)
		}
	}
	raw := []byte("tea;tea leaf; tea   leaf; tea ;tea, paper; morning,;morning,  tea;morning tea; morning, \xff;tea leaf=x;morning, tea=y; tea, green  ;morning; green=tea;tea tail")
	c := base.Read(raw)
	var want []CookieEvent
	var e CookieEvent
	for c.Next(&e, nil, false) {
		if e.Equal < 0 {
			x := raw[e.Start:e.End]
			bits, _ := detail.Forms.PrefixClasses(x)
			e.FragmentFacts |= (detail.Forms.Classify(x) | bits&detail.Prefixes) << (detail.First - 1)
		}
		want = append(want, e)
	}
	checkCookieDetailCuts(t, g, raw, want)
	b := g.Read(raw)
	if a := testing.AllocsPerRun(50, func() {
		b = g.Read(raw)
		for b.Next(&e, nil, false) {
		}
	}); a != 0 {
		t.Fatalf("allocated: %v", a)
	}
}

func checkCookieDetailCuts(t *testing.T, g *CookieGrammar, raw []byte, want []CookieEvent) {
	t.Helper()
	for cut := -2; cut <= len(raw); cut++ {
		var e CookieEvent
		n := 0
		check := func() {
			if n >= len(want) || want[n] != e {
				t.Fatalf("cut %d event %d: projection drift", cut, n)
			}
			n++
		}
		if cut == -2 {
			c := g.Read(raw)
			for c.Next(&e, nil, false) {
				check()
			}
		} else {
			r := g.Reader(nil)
			feed := func(chunk []byte, final bool) {
				for {
					used, ok := r.Next(chunk, final, false, &e)
					chunk = chunk[used:]
					if !ok {
						break
					}
					check()
				}
			}
			if cut < 0 {
				for i := range raw {
					feed(raw[i:i+1], false)
				}
				feed(nil, true)
			} else {
				feed(raw[:cut], false)
				feed(raw[cut:], true)
			}
		}
		if n != len(want) {
			t.Fatalf("cut %d: missing event", cut)
		}
	}
}

func TestCookieDetailGuard(t *testing.T) {
	m, err := CompileASCIIClassifier([]string{"tea+", "[a-z]+", "blue|teaa"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	g := selectCookieOutputs(m, 1)
	if g == nil || g.next[1]['b'] != 0 || m.next[1]['b'] == 0 || selectCookieOutputs(m, 8) != nil {
		t.Fatal("wrong liveness or original changed")
	}
	for _, s := range []string{"blue", "tea", "teaa", "teaaaaa", "te", "blue tea", "teas"} {
		b := []byte(s)
		want := m.Classify(b)
		if want&1 == 0 {
			want = 0
		}
		if g.Classify(b) != want {
			t.Fatal("lost conditioned detail output")
		}
	}
}
