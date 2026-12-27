package ragel

import (
	"strings"
	"testing"
)

type terminalProbe struct {
	raw, alternate TerminalFacts
	available      bool
}

func (x *terminalProbe) CommitField(o FlowOutput) {
	x.raw, x.available = o.Terminal(RawView)
	x.alternate, _ = o.Terminal(PercentView)
}

func TestFlowTerminalEquivalentToUnframed(t *testing.T) {
	p := testFlowPlan(t)
	a := testRollupSpec(16)
	a.Symbols[0] = RollupSymbol{}
	roll, err := CompileRollup(a)
	if err != nil {
		t.Fatal(err)
	}
	var spec WordSpec
	spec.Stride = 3
	spec.Code['a'] = 1
	spec.Code['b'] = 2
	spec.Tags['a'] = 1
	spec.Tags['b'] = 2
	w, err := CompileWordPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	p.fields[FlowContent].word = w
	p.fields[FlowContent].rollup = roll
	if _, ok := p.ProjectTerminal(FlowHeaderName, nil); ok {
		t.Fatal("absent subscription")
	}
	var r FlowCursor
	var x terminalProbe
	for _, tc := range [][2]string{{"", ""}, {"a", "a"}, {"baab", "baab"}, {"b%61ab", "baab"}, {"%30", "0"}, {"ab\x00,foo", "ab\x00,foo"}, {strings.Repeat("a", 90), strings.Repeat("a", 90)}} {
		raw, alt := []byte(tc[0]), []byte(tc[1])
		if err := r.Reset(p, FlowPayload, 17, &x); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Feed(raw, true); err != nil {
			t.Fatal(err)
		}
		check := func() {
			v1, a := p.ProjectTerminal(FlowContent, raw)
			v2, b := p.ProjectTerminal(FlowContent, alt)
			if !a || !b || !x.available || x.raw != v1 || x.alternate != v2 {
				t.Fatal("inconsistent terminal facts", len(raw))
			}
		}
		if n := testing.AllocsPerRun(200, check); n != 0 {
			t.Fatal("allocations", n)
		}
	}
}
