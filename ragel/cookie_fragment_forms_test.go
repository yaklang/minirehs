package ragel

import (
	"strings"
	"testing"
)

func TestCookieFragmentForms(t *testing.T) {
	names, err := CompileTextPlan(TextSpec{Words: []Word{{ID: 1, Text: "tea", Match: WordExact, Class: 8}}})
	if err != nil {
		t.Fatal(err)
	}
	forms, err := CompileASCIIClassifier([]string{`tea(?:[ \t]+[0-9]+)?`, `tea.*`, `"iced tea"`}, 64)
	if err != nil {
		t.Fatal(err)
	}
	spec := CookieSchema{
		Fields: CookieSpec{OrphanHeaders: []string{"language"}},
		Fragment: Schema{
			Words:   []Word{{ID: 1, Text: "tea", Match: WordContains}},
			Grammar: Grammar{Rules: []Production{When(1, AllOf(InRole(CookieLaterFragment), HasWord(1)))}},
		},
	}
	base, err := CompileCookieNames(spec, names)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := CompileCookieNamesWithFragmentForms(spec, names, forms, 62)
	if err != nil {
		t.Fatal(err)
	}
	for _, first := range []FactID{0, 1, 63, 65} {
		if _, err := CompileCookieNamesWithFragmentForms(spec, names, forms, first); err == nil {
			t.Fatalf("accepted invalid fact range starting at %d", first)
		}
	}
	if _, err := CompileCookieNamesWithFragmentForms(spec, names, nil, 62); err == nil {
		t.Fatal("missing forms")
	}
	for k, text := range []string{
		" tea ;tea=blue; tea   ; tea 3  ;tea 3 =x; tea=green;=tea; tea\t12 ",
		";;tea; Tea; tea%20; \"iced tea\" ; \"iced;tea\"; \"iced tea;茶;tea\x00;tea;tea 1extra",
		"language: en; language: zh; tea\r \t; tea\r5; t;ea;tea   =; ;",
		"tea " + strings.Repeat("3", 600) + "   ;tea 5" + strings.Repeat(" ", 700) + "; tea",
	} {
		raw := []byte(text)
		var want []CookieEvent
		var index CookieNames
		ref := base.Read(raw)
		var event CookieEvent
		for ref.Next(&event, &index, false) {
			if event.Equal < 0 {
				event.FragmentFacts |= forms.Classify(raw[event.Start:event.End]) << 61
			}
			want = append(want, event)
		}
		check := func(source string, i int, event CookieEvent) {
			if i >= len(want) || want[i] != event {
				t.Fatalf("%s case %d event %d: observation or span mismatch", source, k, i)
			}
		}
		for _, wire := range []bool{false, true} {
			cur := plan.Read(raw)
			if wire {
				cur = plan.CookieHeaders()
				if !cur.startLine([]byte(text + "\r\nNext: tea")) {
					t.Fatal("lost compact line plan")
				}
			}
			index.Reset()
			i := 0
			for cur.Next(&event, &index, false) {
				check("batch", i, event)
				i++
			}
			if i != len(want) {
				t.Fatalf("batch case %d: %d events", k, i)
			}
		}
		for cut := -1; cut <= len(raw); cut++ {
			var store CookieNameStore
			var space [128]byte
			store.Reset(space[:])
			reader := plan.Reader(&store)
			i := 0
			feed := func(chunk []byte, final bool) {
				for {
					n, ok := reader.Next(chunk, final, false, &event)
					chunk = chunk[n:]
					if !ok {
						if len(chunk) != 0 {
							t.Fatal("unconsumed bytes")
						}
						return
					}
					check("stream", i, event)
					i++
				}
			}
			if cut < 0 {
				for j := range raw {
					feed(raw[j:j+1], false)
				}
				feed(nil, true)
			} else {
				feed(raw[:cut], false)
				feed(raw[cut:], true)
			}
			if i != len(want) {
				t.Fatalf("stream case %d cut %d: %d events", k, cut, i)
			}
		}
	}
}

func TestCookieFragmentPrefixCommit(t *testing.T) {
	names, err := CompileTextPlan(TextSpec{Words: []Word{{ID: 1, Text: "tea", Match: WordExact, Class: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	forms, err := CompileASCIIClassifier([]string{"tea", "tea[ \t]", "tea[ \t]time", "t", "a*"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	const prefixes = 1<<1 | 1<<3 | 1<<4
	if _, err := CompileCookieNamesWithFragmentPlan(CookieSchema{}, names, CookieFragmentPlan{Forms: forms, First: 60, Prefixes: 1 << 5}); err == nil {
		t.Fatal("accepted unknown prefix class")
	}
	raw := []byte("tea; tea\t ;tea\ttime;tea time \r; tea 茶;tea\t\x00;tea\xff;Tea; tea =green;tea time=x;=tea; t; ; a;tea time  ;tea time  z;tea time \t ;t ; a aaa; teax;")
	var want []CookieEvent
	base, err := CompileCookieNames(CookieSchema{}, names)
	if err != nil {
		t.Fatal(err)
	}
	cur := base.Read(raw)
	var ev CookieEvent
	for cur.Next(&ev, nil, false) {
		if ev.Equal < 0 {
			b := raw[ev.Start:ev.End]
			mask := forms.Classify(b)
			for i := 0; i <= len(b); i++ {
				mask |= forms.Classify(b[:i]) & prefixes
			}
			ev.FragmentFacts = mask << 59
		}
		want = append(want, ev)
	}
	for _, split := range []string{"", "t", "e", " \t", "m", "tx", "a", ";="} {
		g, err := CompileCookieNamesWithFragmentPlan(CookieSchema{}, names, CookieFragmentPlan{Forms: forms, First: 60, Prefixes: prefixes, ContinueAfter: split})
		if err != nil {
			t.Fatal(err)
		}
		for cut := -2; cut <= len(raw); cut++ {
			i := 0
			check := func() {
				if i >= len(want) || ev != want[i] {
					t.Fatalf("cut %d event %d: wrong prefix, form or span", cut, i)
				}
				i++
			}
			if cut < 0 {
				c := g.Read(raw)
				if cut == -2 {
					c = g.CookieHeaders()
					if !c.startLine(append(append([]byte{}, raw...), '\r', '\n')) {
						t.Fatal("unavailable physical cursor")
					}
				}
				for c.Next(&ev, nil, false) {
					check()
				}
			} else {
				r := g.Reader(nil)
				for k, b := range [][]byte{raw[:cut], raw[cut:]} {
					for {
						used, ok := r.Next(b, k == 1, false, &ev)
						b = b[used:]
						if !ok {
							if len(b) > 0 {
								t.Fatal("unconsumed bytes")
							}
							break
						}
						check()
					}
				}
			}
			if i != len(want) {
				t.Fatalf("cut %d: event count %d", cut, i)
			}
		}
	}
	// A small last-byte classifier can have exponentially many distinct
	// prefix sets. Accumulate them without multiplying the head states.
	var expr []string
	for c := 'a'; c <= 'k'; c++ {
		expr = append(expr, ".*"+string(c))
	}
	many, err := CompileASCIIClassifier(expr, 64)
	if err != nil {
		t.Fatal(err)
	}
	const all = 1<<11 - 1
	g, err := CompileCookieNamesWithFragmentPlan(CookieSchema{}, names, CookieFragmentPlan{Forms: many, First: 1, Prefixes: all})
	if err != nil {
		t.Fatal(err)
	}
	c := g.Read([]byte("abcdefghijk; a; 茶"))
	for k, mask := range []uint64{all, 1, 0} {
		if !c.Next(&ev, nil, false) || ev.FragmentFacts != mask {
			t.Fatalf("event %d: combined prefix mask %d", k, ev.FragmentFacts)
		}
	}
}
