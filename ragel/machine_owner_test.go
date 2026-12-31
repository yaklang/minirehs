package ragel

import "testing"

func TestMachineOwnerIsPathLocal(t *testing.T) {
	p := MustCompileMachine(MachineSpec{Start: "a", States: States{
		"a": {On("(", "", Flush(), Enter(1, "a", "err")), On("[", "", Flush(), Enter(2, "a", "err")),
			On(")", "", Flush(), Leave(1, "err")), On("]", "", Flush(), Leave(2, "err")), Otherwise("", Take(1)), AtEnd(Flush())},
		"err": {Otherwise(""), AtEnd()},
	}})
	const text = "[(a[(b)]c)[(d)]]"
	want := []Scope{{ID: 2, Parent: 1, Depth: 2, Tag: 1}, {ID: 4, Parent: 3, Owner: 2, Depth: 4, Tag: 1},
		{ID: 2, Parent: 1, Depth: 2, Tag: 1}, {ID: 6, Parent: 5, Depth: 3, Tag: 1}}
	var c MachineCursor
	for i := 0; i <= len(text); i++ {
		at := 0
		if err := c.Reset(p, 0, func(f MachineField) {
			if at >= len(want) || f.Scope != want[at] {
				t.Fatalf("split=%d field=%d scope=%+v", i, at, f.Scope)
			}
			at++
		}); err != nil {
			t.Fatal(err)
		}
		if _, e := c.Feed([]byte(text[:i]), false); e != nil {
			t.Fatal(e)
		}
		if _, e := c.Feed([]byte(text[i:]), true); e != nil || at != len(want) || c.Status() != 0 {
			t.Fatalf("split %d count %d status=%v err=%v", i, at, c.Status(), e)
		}
	}
}

type keySeriesProbe struct{ values []SpellingFacts }

func (d *keySeriesProbe) CommitField(o FlowOutput) {
	if o.Identity().Part == 2 {
		d.values = append(d.values, o.SeriesSpelling())
	}
}
func TestMachineScopedSeriesSelectsCommittedKey(t *testing.T) {
	p := MustCompileMachine(MachineSpec{Start: "p", States: States{
		"p":   {On("[", "k", Enter(1, "p", "err")), Otherwise("err"), AtEnd()},
		"k":   {On(":", "v", Emit(1)), Otherwise("", Take(1))},
		"v":   {On("]", "", Emit(2), Leave(1, "err")), Otherwise("", Take(2))},
		"err": {Otherwise(""), AtEnd()},
	}})
	series := func(expr string) *SeriesPlan {
		a, e := CompileASCIIClassifier([]string{expr}, 32)
		if e != nil {
			t.Fatal(e)
		}
		q, e := CompileSpelling("", nil)
		if e != nil {
			t.Fatal(e)
		}
		q, e = q.WithAdditionalForms(a)
		if e != nil {
			t.Fatal(e)
		}
		x, e := CompileSeries(SeriesRule{Kind: SeriesSpelling, ID: 1, Spelling: q})
		if e != nil {
			t.Fatal(e)
		}
		return x
	}
	ports := []FlowPort{{Part: 1, Role: 1, ScopedBy: 1, Series: series("left")}, {Part: 2, Role: 2, ScopedBy: 1, Series: series("v"), SelectSeries: 1}}
	s := FlowSchema{Sources: []FlowSource{{Plan: p, Bindings: ports}}, Bindings: []FlowBinding{{Part: 1, Role: 1}, {Part: 2, Role: 2}}}
	flow, e := CompileFlow(s)
	if e != nil {
		t.Fatal(e)
	}
	ports[1].ScopedBy = 0
	if _, e := CompileFlow(s); e == nil {
		t.Fatal("unscoped selector compiled")
	}
	const text = "[left:v][right:v][left:x]"
	var c FlowCursor
	for i := 0; i <= len(text); i++ {
		var d keySeriesProbe
		if e := c.Reset(flow, 0, 0, &d); e != nil {
			t.Fatal(e)
		}
		if _, e := c.Feed([]byte(text[:i]), false); e != nil {
			t.Fatal(e)
		}
		if _, e := c.Feed([]byte(text[i:]), true); e != nil {
			t.Fatal(e)
		}
		v := d.values
		if len(v) != 3 || !v[0].Present || v[0].Forms != 1 || v[1].Present || !v[2].Present || v[2].Forms != 0 {
			t.Fatalf("cut %d: %+v", i, v)
		}
	}
}
