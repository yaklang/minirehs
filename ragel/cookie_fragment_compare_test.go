package ragel

import (
	"strings"
	"testing"
)

func cookieCompareFixture(t *testing.T) (*CookieGrammar, CookieFragmentComparison) {
	t.Helper()
	names, err := CompileTextPlan(TextSpec{Words: []Word{{ID: 1, Text: "note", Match: WordExact}}})
	if err != nil {
		t.Fatal(err)
	}
	primary, err := CompileASCIIClassifier([]string{"note ", "card ", "card [a-z]+", "[a-z]+"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	g, err := CompileCookieNamesWithFragmentPlan(CookieSchema{}, names, CookieFragmentPlan{
		Forms: primary, First: 3, Prefixes: 3, ContinueAfter: "n ",
	})
	if err != nil {
		t.Fatal(err)
	}
	const token = `[A-Za-z0-9_~-]+`
	const left = `[ \t]*` + token
	const middle = `[ \t]*:[ \t]*`
	right := left + middle + token
	f, err := CompileASCIIClassifier([]string{right + `!?`, left, right}, 128)
	if err != nil {
		t.Fatal(err)
	}
	return g, CookieFragmentComparison{After: 3, First: 62, Forms: f, MaxBytes: 512, Opaque: '~'}
}

func TestCookieFragmentComparedSpans(t *testing.T) {
	g, s := cookieCompareFixture(t)
	p, err := g.WithComparedFragmentSuffixes(s)
	if err != nil {
		t.Fatal(err)
	}
	const (
		unknown   = uint64(1) << 61
		equal     = unknown << 1
		different = unknown << 2
	)
	raw := []byte("note Tea:Tea!; note tea:Tea; note a:bb;note \t周 : 月 ; note 北:北; note ~~~:木 ;note tea:;note a:a=z; green=tea;note blue:blue! extra;note a:a  ;note b:b!\t\r\n")
	expected := []uint64{equal, different, different, different, equal, different, 0, 0, 0, 0, equal, equal}
	c := g.Read(raw)
	var e CookieEvent
	var batch, stream []CookieEvent
	for c.Next(&e, nil, false) {
		i := len(batch)
		if i >= len(expected) {
			t.Fatal("unexpected event")
		}
		if e.FragmentSpan != (CookieSpan{}) || e.FragmentFacts&(unknown|equal|different) != 0 {
			t.Fatal("source grammar mutated")
		}
		b := e
		b.FragmentFacts |= expected[i]
		batch = append(batch, b)
		if expected[i] != 0 {
			if i == 2 {
				e.FragmentFacts |= different
			} else {
				e.FragmentFacts |= unknown
			}
		}
		stream = append(stream, e)
	}
	if len(batch) != len(expected) {
		t.Fatal("wrong event count")
	}
	for _, general := range []bool{false, true} {
		r := p.Read(raw)
		for n, want := range batch {
			var ok bool
			if general {
				ok = r.general(&e, nil, false)
			} else {
				ok = r.Next(&e, nil, false)
			}
			if !ok || e != want {
				t.Fatalf("general %v event %d: changed facts", general, n)
			}
		}
	}
	// Reader intentionally retains no bytes. Equal widths alone do not
	// imply equality, even for a one-chunk call.
	cuts := func(cut int) {
		r := p.Reader(nil)
		n := 0
		feed := func(b []byte, final bool) {
			for {
				used, ok := r.Next(b, final, false, &e)
				b = b[used:]
				if !ok {
					return
				}
				if n >= len(stream) || e != stream[n] {
					t.Fatalf("cut %d event %d: streaming proof", cut, n)
				}
				n++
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
		if n != len(stream) {
			t.Fatal("reader lost an event")
		}
	}
	for i := -1; i <= len(raw); i++ {
		cuts(i)
	}
	for _, width := range []int{512, 513, 65537} {
		rest := strings.Repeat("z", (width-6)/2)
		b := []byte("note " + rest + ":" + rest + strings.Repeat("!", width%2))
		r := p.Read(b)
		want := unknown
		if width == 512 {
			want = equal
		}
		if !r.Next(&e, nil, false) || e.FragmentFacts&(unknown|different|equal) != want || e.FragmentSpan != (CookieSpan{}) {
			t.Fatalf("width %d", width)
		}
	}
	if alloc := testing.AllocsPerRun(25, func() {
		r := p.Read(raw)
		for r.Next(&e, nil, false) {
		}
	}); alloc != 0 {
		t.Fatalf("allocations %v", alloc)
	}
}

func TestCookieFragmentComparisonDeclarations(t *testing.T) {
	g, s := cookieCompareFixture(t)
	for i, edit := range []func(*CookieFragmentComparison){
		func(s *CookieFragmentComparison) { s.After = 4 }, // still has a live successor
		func(s *CookieFragmentComparison) { s.After = 30 },
		func(s *CookieFragmentComparison) { s.First = 63 },
		func(s *CookieFragmentComparison) { s.First = 4 },
		func(s *CookieFragmentComparison) { s.Forms = nil },
		func(s *CookieFragmentComparison) { s.MaxBytes = 0 },
		func(s *CookieFragmentComparison) { s.MaxBytes = 65536 },
		func(s *CookieFragmentComparison) { s.Forms, _ = CompileASCIIClassifier([]string{"a", "b", "b"}, 16) },
		func(s *CookieFragmentComparison) { s.Forms, _ = CompileASCIIClassifier([]string{"a", "b ", "c"}, 16) },
	} {
		x := s
		edit(&x)
		if _, err := g.WithComparedFragmentSuffixes(x); err == nil {
			t.Fatalf("accepted invalid comparison %d", i)
		}
	}
	// A malformed relationship never turns a subset into a proof.
	for i, parts := range [][]string{{"abc", "a|abc", "ab"}, {"abc", "a", "abcX"}, {"abc", "aX", "abc"}} {
		x := s
		x.Forms, _ = CompileASCIIClassifier(parts, 32)
		p, err := g.WithComparedFragmentSuffixes(x)
		if err != nil {
			t.Fatal(err)
		}
		c := p.Read([]byte("note abc"))
		var e CookieEvent
		if !c.Next(&e, nil, false) || !e.Has(62) || e.FragmentSpan != (CookieSpan{}) {
			t.Fatalf("capture %d not unknown", i)
		}
	}
}

func TestCookieStreamingComparison(t *testing.T) {
	g, s := cookieCompareFixture(t)
	ref, err := g.WithComparedFragmentSuffixes(s)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := g.WithStreamingFragmentComparison(s)
	if err != nil {
		t.Fatal(err)
	}
	s.MaxBytes++
	if _, e := g.WithStreamingFragmentComparison(s); e == nil {
		t.Fatal("accepted an unbounded register")
	}
	if ref.compact.tail.comparison.stream || !plan.compact.tail.comparison.stream {
		t.Fatal("mutated shared grammar")
	}
	lim := strings.Repeat("a", 253)
	src := []byte("note a:a;note A:a; note x:yy; note tea:tea!; note 北:北;note 月:水;note a:z=value;note a:;note a:b;note " + lim + ":" + lim + ";note " + lim + ":" + lim + "!;note red:red")
	var events []CookieEvent
	var e CookieEvent
	r := ref.Read(src)
	for r.Next(&e, nil, false) {
		events = append(events, e)
	}
	if len(events) != 12 || !events[0].Has(63) || !events[1].Has(64) || !events[9].Has(63) || !events[10].Has(62) {
		t.Fatal("comparison oracle", len(events))
	}
	q := plan.Read(src)
	for i, want := range events {
		if !q.Next(&e, nil, false) || e != want {
			t.Fatalf("batch event %d", i)
		}
	}
	check := func(cut int) {
		reader := plan.Reader(nil)
		n := 0
		push := func(part []byte, last bool) {
			for {
				used, ok := reader.Next(part, last, false, &e)
				part = part[used:]
				if !ok {
					break
				}
				if n >= len(events) || events[n] != e {
					t.Fatalf("cut %d event %d", cut, n)
				}
				if reader.proof != (cookieCheckpoint{}) {
					t.Fatal("comparison retained after commit")
				}
				n++
			}
		}
		if cut < 0 {
			var buf [1]byte
			for _, c := range src {
				buf[0] = c
				push(buf[:], false)
				buf[0] = 0
			}
			push(nil, true)
		} else {
			push(src[:cut], false)
			push(src[cut:], true)
		}
		if n != len(events) {
			t.Fatal("incomplete event set")
		}
	}
	for i := -1; i <= len(src); i++ {
		check(i)
	}
	if n := testing.AllocsPerRun(25, func() { check(7) }); n != 0 {
		t.Fatal("reader allocations", n)
	}
	if n := testing.AllocsPerRun(25, func() {
		r := plan.Read(src)
		for r.Next(&e, nil, false) {
		}
	}); n != 0 {
		t.Fatal("batch allocations", n)
	}
}
