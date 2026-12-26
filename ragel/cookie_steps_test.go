package ragel

import (
	"strings"
	"testing"
)

func TestCookieStepColumns(t *testing.T) {
	q, err := CompileASCIIClassifier([]string{
		"[a-zA-Z0-9_-]*", "[0-9]{1,12}", "blue(-sky)?", "[A-F0-9]+", "a.+",
	}, 96)
	if err != nil {
		t.Fatal(err)
	}
	s := compileCookieSteps(q)
	if s == nil {
		t.Fatal("missing composed transitions")
	}
	for a := range s.code {
		for b, id := range s.code[a] {
			if a <= ' ' || a == ';' || a == 127 || b <= ' ' || b == ';' || b == 127 {
				if id != 0 {
					t.Fatalf("special bytes %02x %02x have code %d", a, b, id)
				}
				continue
			}
			if id == 0 || id >= 128 {
				t.Fatalf("invalid code %d for %02x %02x", id, a, b)
			}
			for k := range q.next {
				if got, want := s.next[k][id], q.next[q.next[k][a]][b]; got != want {
					t.Fatalf("state %d on %02x %02x got %d want %d", k, a, b, got, want)
				}
			}
		}
	}
}

func TestCookieStepBudget(t *testing.T) {
	// A single literal with 144 distinct lower/upper pairs has more
	// composed columns than fit. Keep all transitions in the original DFA.
	var word strings.Builder
	for a := byte('a'); a < 'm'; a++ {
		for b := byte('A'); b < 'M'; b++ {
			word.WriteByte(a)
			word.WriteByte(b)
		}
	}
	q, err := CompileASCIIClassifier([]string{word.String()}, 512)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileCookiePlan(CookieSpec{Forms: q})
	if err != nil || p.steps != nil {
		t.Fatal("expected single-byte plan", err)
	}
	c := p.Read([]byte("k=" + word.String() + "; j=" + word.String() + "z"))
	var pair CookiePair
	for _, want := range []uint64{1, 0} {
		if !c.Next(&pair, nil) || !pair.Value.FormsKnown || pair.Value.Forms != want {
			t.Fatalf("fallback classification %v want %d", pair.Value, want)
		}
	}
}

func TestCookieStepsAndStreaming(t *testing.T) {
	g := compactCookieGrammar(t, true)
	if g.fields.steps == nil {
		t.Fatal("missing composed transitions")
	}
	// Both byte positions encounter boundaries, whitespace, rejection,
	// high bytes and NUL. Check every fact against the streaming reader.
	for _, text := range []string{
		"k=; k=a; k=AB; n=aZ09-_7; plain; cat=hidden; =x; k=\"a=b\"",
		"a=BC.123456789abc; b=ABCD\x00Z; c=ABC\x00Y; d=\xffX; e=x\xff",
		"a=ab cd; b=xyz\t ; c=ab\r\ncd; d=\x7f\x01; e=0123456789abcdef",
		"n=" + strings.Repeat("A", 32) + "; n=" + strings.Repeat("b", 33) + "; d=Z",
	} {
		raw := []byte(text)
		for cut := 0; cut <= len(raw); cut++ {
			checkCookieEquivalence(t, g, raw, [][]byte{raw[:cut], nil, raw[cut:]})
		}
	}
}

func TestCookieStepOddLimits(t *testing.T) {
	forms := cookieTestSchema(t).Fields.Forms
	raw := []byte("a=; b=A; c=AB; d=ABC; e=ABCD; f=AB.CD; g=ABC.D; h=ABCD123; i=ABCD1234")
	for _, limits := range [][2]int{{1, 0}, {0, 1}, {7, 3}, {5, 7}, {0, 0}} {
		spec := CookieSpec{Forms: forms, MaxValueBytes: limits[0], MaxFormBytes: limits[1]}
		g, err := CompileCookieSchema(CookieSchema{Fields: spec})
		if err != nil {
			t.Fatal(err)
		}
		if (g.fields.steps == nil) != (limits[0] == 1 || limits[1] == 1) {
			t.Fatalf("unexpected plan for limits %v", limits)
		}
		checkCookieEquivalence(t, g, raw, [][]byte{raw[:9], raw[9:25], raw[25:]})
	}
}

func TestCookieStepsWireBoundaries(t *testing.T) {
	h, gs := linePlans(t)
	g := gs[0]
	for _, n := range []int{1, 2, 3, 11, 12, 13, 31, 32, 33} {
		for _, end := range []string{";", ";k=1", " \t", "\tZ", "\x00", "\xff", "\n", "\r\n"} {
			compareCookieLine(t, h, g, []byte("Cookie: key="+strings.Repeat("a", n)+end+"\r\nNote: next\x00\r\n"))
		}
	}
	raw := []byte("id=ABC123abc; k=AA.234xyz; v=1234567890ABCD; lang=en\r\nNote: next")
	if n := testing.AllocsPerRun(100, func() {
		c := g.CookieHeaders()
		if !c.startLine(raw) {
			panic("missing header cursor")
		}
		var e CookieEvent
		for c.Next(&e, nil, false) {
		}
	}); n != 0 {
		t.Fatalf("wire cursor allocated %g times", n)
	}
}
