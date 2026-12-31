package ragel

import (
	"reflect"
	"testing"
)

type pathResultTest struct {
	layout   PathFacts
	segments []PathSegment
	rows     [][4]int
	bad      bool
}

func (x *pathResultTest) CommitField(o FlowOutput) {
	if item, ok := o.PathOperand(); ok {
		f := o.Facts()
		id := o.Identity()
		if id.Part != 2 || id.Parent != 0 || id.Ordinal != len(x.rows) || f.Raw.Bytes != f.RawEnd-f.RawStart {
			x.bad = true
		}
		x.rows = append(x.rows, [4]int{item.Index, f.RawStart, f.RawEnd, int(f.Derived.Transform)})
		return
	}
	h, _, n, ok := o.PathLayout()
	if !ok {
		x.bad = true
		return
	}
	x.layout = h
	for i := 0; i < n; i++ {
		e, ok := o.PathElement(i)
		if !ok {
			x.bad = true
		}
		x.segments = append(x.segments, e)
	}
}

func TestPathColumnsJoinedAndIndependent(t *testing.T) {
	sr, err := CompileSeries(SeriesRule{ID: 1, Kind: SeriesReference, Path: samplePathSchema(t)})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileSchema(Schema{})
	if err != nil {
		t.Fatal(err)
	}
	p, err = p.WithView(PercentView)
	if err != nil {
		t.Fatal(err)
	}
	config := PathColumns{Part: 2, Role: 3, Grammar: p, Join: true, Tail: 1}
	source := FlowSource{Kind: 1, Plan: MustCompileMachine(MachineSpec{Start: "v", States: States{"v": {Otherwise("", Take(1)), AtEnd(Emit(1))}}}), Bindings: []FlowPort{{Role: 1, Part: 1, Series: sr, Segments: &config}}}
	spec := FlowSchema{Bindings: []FlowBinding{{Part: 1, Role: 1}, {Part: 2, Role: 2}}, Sources: []FlowSource{source}}
	a, err := CompileFlow(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.MaxFields = 2
	b, err := CompileFlow(spec)
	if err != nil {
		t.Fatal(err)
	}
	config.Grammar = nil
	if _, e := CompileFlow(spec); e == nil {
		t.Fatal("missing component grammar accepted")
	}
	var c FlowCursor
	for _, tc := range []struct {
		text string
		rows [][4]int
	}{
		{"/ab//cd/ef", [][4]int{{0, 21, 23, 0}, {2, 25, 27, 0}, {3, 28, 30, 0}}},
		{"/catalog/list/a/", [][4]int{{0, 21, 36, 0}}},
		{"x://host/a/%2F", [][4]int{{0, 29, 30, 0}, {1, 31, 34, 0}}},
		{"/", nil},
		{"/a/%2/b", [][4]int{{0, 21, 22, 0}, {1, 23, 25, int(Invalid | Recovered)}, {2, 26, 27, 0}}},
	} {
		var ref pathResultTest
		for cut := -1; cut <= len(tc.text)+1; cut++ {
			plan := a
			if cut > len(tc.text) {
				plan = b
			}
			var out pathResultTest
			if e := c.Reset(plan, 1, 20, &out); e != nil {
				t.Fatal(e)
			}
			if cut >= 0 {
				if e := c.ObservePathColumns(&out); e != nil {
					t.Fatal(e)
				}
				if c.ObservePathColumns(&out) == nil {
					t.Fatal("second subscription accepted")
				}
			}
			data := []byte(tc.text)
			n := max(0, min(len(data), cut))
			if got, e := c.Feed(data[:n], false); got != n || e != nil {
				t.Fatal(got, e)
			}
			clear(data[:n])
			if got, e := c.Feed(data[n:], true); got != len(data)-n || e != nil {
				t.Fatal(got, e)
			}
			st := c.Stats()
			if cut < 0 {
				ref = out
				if out.bad || len(out.rows) != 0 || st.PathFields != 0 || st.PathBytes != 0 {
					t.Fatalf("unsubscribed %q", tc.text)
				}
				continue
			}
			want := tc.rows
			if plan == b {
				want = want[:min(2, len(want))]
			}
			total := 0
			for _, v := range want {
				total += v[2] - v[1]
			}
			if out.bad || out.layout != ref.layout || !reflect.DeepEqual(out.segments, ref.segments) || !reflect.DeepEqual(out.rows, want) || st.PathBytes != total || st.PathFields != len(want) || st.PathDropped != len(tc.rows)-len(want) {
				t.Fatalf("%q at %d rows %v want %v bad %v bytes=%d drops=%d", tc.text, cut, out.rows, want, out.bad, st.PathBytes, st.PathDropped)
			}
		}
	}
}
