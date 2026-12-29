package ragel

import (
	"strings"
	"testing"
)

func TestLanguageStartAndOrderedBoundary(t *testing.T) {
	spec := LanguageSpec{Forms: []string{"ab", "ab", "z"}, AtStart: 1, MaxStates: 40, Orders: []FormOrder{{First: 2, Last: 4, FirstThrough: 3}}}
	p, err := CompileLanguages(spec)
	if err != nil {
		t.Fatal(err)
	}
	var r languageCursor
	for _, tc := range []struct {
		s                   string
		hits, last, ordered uint64
	}{
		{"abz", 7, 4, 1}, {"zab", 6, 2, 0}, {"aabz", 6, 4, 1}, {"aaabz", 6, 4, 0}, {"\xffabz", 6, 4, 1}, {"ab", 3, 3, 0}, {"zz", 4, 4, 0}, {"abz", 7, 4, 1},
	} {
		r.reset(p)
		for i := range []byte(tc.s) {
			r.push(tc.s[i])
		}
		r.finish()
		f, ok := r.facts(0, len(tc.s))
		if !ok || f.Forms != tc.hits || f.FinalForms != tc.last || f.Ordered != tc.ordered {
			t.Errorf("%q forms=%x terminal=%x pairs=%x", tc.s, f.Forms, f.FinalForms, f.Ordered)
		}
	}
	for _, bad := range []LanguageSpec{
		{Forms: spec.Forms, AtStart: 8, MaxStates: 40},
		{Forms: spec.Forms, AtStart: 2, WordStart: 2, MaxStates: 40},
		{Forms: []string{"x?"}, AtStart: 1, MaxStates: 12},
		{Forms: []string{"xy", "xy"}, AtStart: 1, MaxStates: 3},
		{Forms: spec.Forms, Orders: []FormOrder{{First: 1, Last: 2, FirstThrough: -1}}, MaxStates: 40},
	} {
		if _, err := CompileLanguages(bad); err == nil {
			t.Fatal("invalid anchor, predecessor or split budget accepted")
		}
	}
}

func TestBoundedDecodePlusDecision(t *testing.T) {
	_, prog, opts, _ := newActionProbe(t, 4096)
	opts.MaxDecodeBytes = 2048
	a, e := CompileFlowActions(prog, FlowActionSpec{Options: opts, MaxBytes: 4096})
	if e != nil {
		t.Fatal(e)
	}
	p := columnTestPlan(t, a)
	var c FlowCursor
	for _, pair := range []struct {
		prefix, suffix string
		width          int
		convert        bool
	}{
		{"%41+", " ", 1300, false}, {"+", "%41", 1300, true}, {"%41+", " ", 2048, true},
		{"%41+", " ", 2047, false}, {"+", "%41", 2046, false}, {"+", "%41", 2045, true},
		{"%41+", "", 800, true}, {"+", "%41 ", 1500, false}, {"a+", "bc", 580, false},
	} {
		text := pair.prefix + strings.Repeat("m", pair.width-len(pair.prefix)) + pair.suffix
		for _, stride := range []int{1, 255, 512, 2048, 4096} {
			var s pairedWitness
			if e := c.Reset(p, 0, 0, &s); e != nil {
				t.Fatal(e)
			}
			for i := 0; i < len(text); i += stride {
				src := []byte(text[i:min(i+stride, len(text))])
				if n, e := c.Feed(src, false); e != nil || n != len(src) {
					t.Fatal(n, e)
				}
				clear(src)
			}
			if _, e := c.Feed(nil, true); e != nil {
				t.Fatal(e)
			}
			if s.invalid || s.at != 1 || s.main.QueryPlusDecoded != pair.convert {
				t.Fatalf("case=%+v stride=%d plus=%t calls=%d", pair, stride, s.main.QueryPlusDecoded, s.at)
			}
		}
	}
}

func TestIntervalBudgetIsLocal(t *testing.T) {
	var rules partitionActionsPlan
	rules.escapes['~'] = true
	r := intervalReader{limits: &rules}
	for n := 84; n <= 87; n++ {
		d := flowDecodePolicy{probe: 512, target: 86}
		for i := 1; i <= 700; i++ {
			b := byte('a')
			if i <= n || i > 512 {
				b = '~'
			}
			d.put(&r, b, i)
			if i < 512 && d.ready(i, 900) {
				t.Fatal("premature decision")
			}
		}
		if (d.limit(900) == 512) != (n >= 86) {
			t.Fatalf("prefix events=%d budget=%d", n, d.limit(900))
		}
	}
}
