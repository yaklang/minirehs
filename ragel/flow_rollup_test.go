package ragel

import (
	"strings"
	"testing"
)

type rollupProbe struct {
	raw, derived          Rollup
	aliases, views, start int
	invalid               bool
}

func (x *rollupProbe) CommitField(o FlowOutput) {
	f := o.Facts()
	r, ok := o.Rollup(RawView)
	if !ok {
		if f.Role != 0 {
			x.invalid = true
		}
		return
	}
	x.views++
	x.raw = r
	x.start = o.SharedPrefix()
	if o.Alias() {
		x.aliases++
	}
	x.derived, ok = o.Rollup(f.Derived.View)
	if !ok || x.derived.Width != f.Derived.Bytes || x.raw.Width != f.Raw.Bytes {
		x.invalid = true
	}
	if _, ok = o.Rollup(JSONView); ok {
		x.invalid = true
	}
}

func TestFlowRollupForkSharesOnlyUnchangedPrefix(t *testing.T) {
	s := testRollupSpec(16)
	s.Symbols['!'] = RollupSymbol{}
	plan, err := CompileRollup(s)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileFlow(FlowSchema{
		Grammar:  Schema{Grammar: Grammar{Triggers: []Trigger{{InRole(1), ProjectPercent}}}},
		Bindings: []FlowBinding{{Part: FlowCookieValue, Role: 1, Rollup: plan}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var c FlowCursor
	var x rollupProbe
	ref := func(s string) Rollup {
		var r RollupReader
		r.Reset(plan)
		for i := 0; i < len(s); i++ {
			r.Put(s[i])
		}
		return r.Finish()
	}
	for _, tc := range []struct {
		wire, decoded string
		shared        int
		alias         bool
	}{
		{"", "", 0, true}, {"blue", "blue", 4, true}, {"92%30%31", "9201", 2, false},
		{"x!yyyy%2f", "x!yyyy/", 6, false}, {"%61bc", "abc", 0, false},
		{strings.Repeat("a", 63) + "%61", strings.Repeat("a", 64), 63, false},
		{strings.Repeat("b", 65), strings.Repeat("b", 65), 65, true},
		{"xyz", "xyz", 3, true},
	} {
		data := []byte("color=" + tc.wire)
		raw, d := ref(tc.wire), ref(tc.decoded)
		run := func() {
			x = rollupProbe{}
			if err := c.Reset(p, FlowCookie, 11, &x); err != nil {
				t.Fatal(err)
			}
			for i := range data {
				if _, err := c.Feed(data[i:i+1], i+1 == len(data)); err != nil {
					t.Fatal(err)
				}
			}
			if x.invalid || x.views != 1 || x.aliases != 0 != tc.alias || x.start != tc.shared || x.raw != raw || x.derived != d {
				t.Fatalf("width %d prefix %d views %d invalid %t", len(tc.wire), x.start, x.views, x.invalid)
			}
		}
		if n := testing.AllocsPerRun(80, run); n != 0 {
			t.Fatal("allocations", n)
		}
	}
}
