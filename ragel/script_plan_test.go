package ragel

import (
	"strings"
	"testing"
)

func sampleScriptPlan(t *testing.T, component bool) *ScriptPlan {
	t.Helper()
	names, err := CompileASCIIClassifier([]string{"(?i:series)", "(?i:month)"}, 48)
	if err != nil {
		t.Fatal(err)
	}
	spec := ScriptSpec{Component: component, Depth: 4, Words: names}
	spec.Surface['='], spec.Surface['('], spec.Surface['.'] = 1, 2, 4
	p, err := CompileScriptPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestScriptFieldCuts(t *testing.T) {
	p := sampleScriptPlan(t, false)
	const body = "item += series('plain\\'text', [day, 32]) /* month() */; total===17 // label."
	var out [40]ScriptToken
	r := p.Start(out[:])
	f := r.Feed([]byte(body), true)
	if f.Status != 0 || !f.Call || !f.Assignment || f.Count != 16 || f.Surface != 3 || f.Words != 3 || out[3].Mate != 11 || out[11].Mate != 3 || out[6].Mate != 10 || out[10].Mate != 6 ||
		out[4].Kind != ScriptQuotedToken || out[1].Kind != ScriptAppendToken || out[14].Kind != ScriptComparisonToken {
		t.Fatalf("projection=%+v tokens=%v", f, out[:f.Count])
	}
	for _, data := range []string{body, "word /*MONTH*/ 'SEriES' == a", "val => 'abc' !== \"xyz\"", "a/*/**/ && b>0", "two // first\n+ x", "1series.month_2", "[]", " ]", "((([[[[9]]]])))", "a='unfinished", "a=\"m\nv\"", "abc//", "/*", "value=`day\none`", "x /", "x { a: 3 ] ;", "abc\\def", "`tick\\`tick`"} {
		var expected [40]ScriptToken
		q := p.Start(expected[:])
		want := q.Feed([]byte(data), true)
		for at := 0; at <= len(data); at++ {
			var tokens [40]ScriptToken
			q = p.Start(tokens[:])
			f := q.Feed([]byte(data[:at]), false)
			if f.Status&Partial == 0 {
				t.Fatalf("premature commit %q cut %d", data, at)
			}
			got := q.Feed([]byte(data[at:]), true)
			if got != want || tokens != expected {
				t.Fatalf("%q cut %d got %+v want %+v", data, at, got, want)
			}
			if q.Feed(nil, true).Status != Invalid {
				t.Fatal("closed reader emitted stale tokens")
			}
		}
	}
}

func TestScriptRolesAndBudgets(t *testing.T) {
	p, component := sampleScriptPlan(t, false), sampleScriptPlan(t, true)
	for _, tc := range []struct {
		src    string
		size   int
		plan   *ScriptPlan
		status GrammarStatus
	}{
		{"<title/>", 12, p, Invalid}, {"<title/>", 12, component, 0}, {"</title>", 12, component, 0},
		{"((((1))))", 9, p, 0}, {"(((((1)))))", 11, p, Overflow}, {"x=month", 2, p, Overflow},
		{"x==", 2, p, 0}, {"x=\"abc", 5, p, Invalid}, {"x=[1)", 5, p, Invalid},
		{strings.Repeat("x", 65536), 1, p, Overflow},
	} {
		r := tc.plan.Start(make([]ScriptToken, tc.size))
		if f := r.Feed([]byte(tc.src), true); f.Status != tc.status {
			t.Fatalf("size=%d got %+v", len(tc.src), f)
		}
	}
	var buf [8]ScriptToken
	r := p.Start(buf[:])
	if f := r.Feed([]byte("x='series(5).' // month=2"), true); f.Surface != 1 || f.Call || !f.Assignment || f.Words != 3 || f.Count != 3 || f.Status != 0 {
		t.Fatal(f)
	}
	r = p.Start(buf[:])
	if f := r.Feed([]byte("series2+_month+month$"), true); f.Words != 0 {
		t.Fatal("partial word activated")
	}
	if _, err := CompileScriptPlan(ScriptSpec{Depth: 33}); err == nil {
		t.Fatal("depth out of bounds")
	}
}

func TestScriptProjectionStopsLocally(t *testing.T) {
	p := sampleScriptPlan(t, false)
	var out [8]ScriptToken
	raw := []byte("word \\ trailing series()")
	for cut := 0; cut <= len(raw); cut++ {
		s := p.Start(out[:])
		s.StopUnsupported = true
		s.Feed(raw[:cut], false)
		f := s.Feed(raw[cut:], true)
		if !f.Unsupported || f.Status&Invalid == 0 || s.Consumed() != 6 || f.Words != 0 {
			t.Fatalf("cut=%d consumed=%d facts=%+v", cut, s.Consumed(), f)
		}
	}
	s := p.Start(out[:])
	f := s.Feed(raw, true)
	if s.Consumed() != len(raw) || f.Words != 1 || !f.Unsupported || f.Status&Invalid == 0 {
		t.Fatal("raw observer lost independent evidence")
	}
	if n := testing.AllocsPerRun(100, func() {
		s := p.Start(out[:])
		s.Feed(raw, true)
	}); n != 0 {
		t.Fatalf("steady-state allocations: %g", n)
	}
}

// Raw names and structural tokens share identifier bytes, including when
// a name immediately follows digits. Inside a quote only the raw observer
// may accept a word. A rejected prefix stays rejected until the delimiter.
func TestScriptWordAndTokenBoundaries(t *testing.T) {
	words, err := CompileASCIIClassifier([]string{"(?i:tea)", "TEA", "Tea[0-9]+", "Book"}, 48)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileScriptPlan(ScriptSpec{Words: words, Depth: 3})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		text string
		bits uint64
	}{
		{"9TEA", 3}, {"Tea3", 4}, {"tea", 1}, {"Tea_", 0},
		{"unrelatedTEA", 0}, {"$Book", 0}, {"1Tea2_3", 0},
		{"name='Book'", 8}, {"item /* TEA */", 3}, {"_TEA + Book2", 0},
	} {
		var out [12]ScriptToken
		r := p.Start(out[:])
		for i := 0; i < len(tc.text); i++ {
			if r.Feed([]byte(tc.text[i:i+1]), false).Status&Partial == 0 {
				t.Fatalf("early commit at byte %d", i)
			}
		}
		got := r.Feed(nil, true)
		if got.Status != 0 || got.Words != tc.bits || r.Consumed() != len(tc.text) {
			t.Fatalf("input %q facts %+v", tc.text, got)
		}
		if tc.text == "9TEA" && (got.Count != 2 ||
			out[0] != (ScriptToken{Kind: ScriptNumberToken, End: 1}) ||
			out[1] != (ScriptToken{Kind: ScriptIdentifierToken, Start: 1, End: 4})) {
			t.Fatalf("numeric prefix changed spans: %+v", out[:got.Count])
		}
	}
}
