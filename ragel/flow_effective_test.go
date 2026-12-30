package ragel

import "testing"

type effectiveReceipt struct {
	actionWitness
	span, whole [2]int
	valid       bool
	view        GrammarView
}

func (r *effectiveReceipt) CommitField(o FlowOutput) {
	r.actionWitness.CommitField(o)
	r.view = o.ActionView()
	n := o.ActionSpelling().Width
	start, end, ok := o.ActionRawSpan(1, 2)
	x, y, whole := o.ActionRawSpan(0, n)
	_, _, bad := o.ActionRawSpan(0, n+1)
	_, _, empty := o.ActionRawSpan(0, 0)
	r.span, r.whole, r.valid = [2]int{start, end}, [2]int{x, y}, ok && whole && !bad && !empty
}

func TestEffectiveColumn(t *testing.T) {
	base, _, _, green := newActionProbe(t, 2048)
	a := base.fields[FlowContent].actions
	for _, tc := range []struct {
		mode         Projection
		raw          string
		view         GrammarView
		edges, width int
		green        bool
	}{
		{ProjectPercent, "green", RawView, 1, 5, true},
		{ProjectPercent, "g%72een", PercentView, 3, 5, true},
		{ProjectPercent, "gr%65en", PercentView, 1, 5, true},
		{ProjectForm, "g+green", FormView, 1, 7, true},
		{ProjectJSON, "g\\u0072een", JSONView, 6, 5, true},
		{ProjectJSON, "g\\u03bbz", JSONView, 6, 4, false},
		{ProjectJSON, "g\\ud83d\\udc9az", JSONView, 12, 6, false},
	} {
		plan, err := fixtureFlow(FlowSchema{
			Grammar:  Schema{Grammar: Grammar{Triggers: []Trigger{{InRole(1), tc.mode}}}},
			Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Effective: true, Actions: a}},
		})
		if err != nil {
			t.Fatal(err)
		}
		var c FlowCursor
		for n := 1; n <= len(tc.raw); n++ {
			dst := effectiveReceipt{actionWitness: actionWitness{green: green}}
			if err := c.Reset(plan, entryPlain, 31, &dst); err != nil {
				t.Fatal(err)
			}
			for at := 0; at < len(tc.raw); at += n {
				b := []byte(tc.raw[at:min(at+n, len(tc.raw))])
				if m, err := c.Feed(b, at+n >= len(tc.raw)); m != len(b) || err != nil {
					t.Fatal(m, err)
				}
				clear(b)
			}
			if !dst.valid || dst.view != tc.view || dst.span != [2]int{32, 32 + tc.edges} || dst.whole != [2]int{31, 31 + len(tc.raw)} ||
				dst.at != 1 || dst.raw != tc.green || dst.status != 0 || dst.statistic.BytesTotal != tc.width || c.Stats().ActionStarts != 1 || c.Stats().ActionBytes != tc.width {
				t.Fatalf("case=%+v step=%d valid=%t view=%v span=%v whole=%v width=%d flag=%t actions=%+v", tc, n, dst.valid, dst.view, dst.span, dst.whole, dst.statistic.BytesTotal, dst.raw, c.Stats())
			}
		}
	}
}
func TestEffectiveTransformFailure(t *testing.T) {
	base, _, _, flag := newActionProbe(t, 64)
	spec := FlowSchema{Grammar: Schema{Grammar: Grammar{Triggers: []Trigger{{InRole(1), ProjectPercent}}}},
		Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Effective: true}}}
	if _, err := fixtureFlow(spec); err == nil {
		t.Fatal("accepted an undefined subscriber")
	}
	spec.Bindings[0].Actions = base.fields[FlowContent].actions
	p, err := fixtureFlow(spec)
	if err != nil {
		t.Fatal(err)
	}
	var c FlowCursor
	for _, s := range []string{"g%7", "g%zz", "green"} {
		out := effectiveReceipt{actionWitness: actionWitness{green: flag}}
		if err := c.Reset(p, entryPlain, 0, &out); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Feed([]byte(s), true); err != nil {
			t.Fatal(err)
		}
		if s == "green" {
			if !out.valid || out.status != 0 || !out.raw {
				t.Fatal("field contamination")
			}
		} else if out.status&Invalid == 0 || out.valid || out.raw {
			t.Fatalf("invalid state=%d valid=%v", out.status, out.valid)
		}
	}
}
