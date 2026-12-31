package ragel

import "testing"

type seriesTestSink struct {
	count  int
	result SeriesFacts
}

func (x *seriesTestSink) CommitField(o FlowOutput) { x.count++; o.CopySeries(&x.result) }
func TestSeriesCursorAndLimits(t *testing.T) {
	words, e := CompileExactWords([]string{"void"})
	if e != nil {
		t.Fatal(e)
	}
	p, e := CompileSpelling("n:", nil)
	if e != nil {
		t.Fatal(e)
	}
	var c FlowCursor
	for _, tc := range []struct {
		mode   SeriesKind
		input  string
		atoms  int
		status GrammarStatus
		check  func(SeriesFacts) bool
	}{
		{SeriesEndpoints, "192.0.2.1, 0300.0.2.1, void", 3, 0, func(x SeriesFacts) bool {
			return x.Atoms[0].Address == x.Atoms[1].Address && !x.Atoms[0].Alternate && x.Atoms[1].Alternate && x.Atoms[2].Placeholder
		}},
		{SeriesEndpoints, "[2001:db8::1]:123, ０。０。０。１", 2, 0, func(x SeriesFacts) bool {
			return x.Atoms[0].V6 && x.Atoms[0].Port == 123 && x.Atoms[1].Alternate && x.Atoms[1].V4
		}},
		{SeriesEndpoints, "%31%32%37.0.0.1, 0x7F000001", 2, 0, func(x SeriesFacts) bool { return x.Atoms[0].Address == x.Atoms[1].Address && x.Atoms[0].Decoded }},
		{SeriesEndpoints, "[::1, broken,,%2", 4, Invalid | Recovered, nil},
		{SeriesNumbers, "1,2,3,4,5,6,7,8,9,0,1,2,3,4,5,6,7", 16, Overflow, nil},
		{SeriesNumbers, "42, 042", 2, 0, func(x SeriesFacts) bool { return !x.Conflict && x.Atoms[1].Number == 42 }},
		{SeriesNumbers, "18446744073709551616", 1, Invalid | Recovered, nil},
		{SeriesAuthority, "example.test:123", 1, 0, func(x SeriesFacts) bool { return x.Name.Present() && x.Service == 123 }},
		{SeriesReference, "test://Example.test:123/route", 1, 0, func(x SeriesFacts) bool {
			return x.Absolute && x.Name.Present() && x.Resource.Present() && x.Service == 123
		}},
	} {
		r := SeriesRule{ID: 1, Kind: tc.mode, Separators: ",", Trim: " \t", Percent: true, WideDigits: true, Placeholder: true, Words: words, Spelling: p}
		spec, err := CompileSeries(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, e := CompileSeries(r, r); e == nil {
			t.Fatal("duplicate rules")
		}
		source := FlowSource{Kind: 1, Plan: MustCompileMachine(MachineSpec{Start: "v", States: States{"v": {Otherwise("", Take(1)), AtEnd(Emit(1))}}}), Bindings: []FlowPort{{Role: 1, Part: 1, Series: spec}}}
		plan, err := CompileFlow(FlowSchema{Bindings: []FlowBinding{{Part: 1, Role: 1}}, Sources: []FlowSource{source}})
		if err != nil {
			t.Fatal(err)
		}
		var saved SeriesFacts
		for step := 1; step <= len(tc.input); step++ {
			var sub seriesTestSink
			if e := c.Reset(plan, 1, 72, &sub); e != nil {
				t.Fatal(e)
			}
			for i := 0; i < len(tc.input); i += step {
				end := min(i+step, len(tc.input))
				if n, e := c.Feed([]byte(tc.input[i:end]), end == len(tc.input)); n != end-i || e != nil {
					t.Fatal(n, e)
				}
			}
			x := sub.result
			if sub.count != 1 || c.Stats().SeriesBytes != len(tc.input) || x.Count != tc.atoms || x.Status != tc.status || x.Key != p.ReadString(tc.input) || tc.check != nil && !tc.check(x) {
				t.Fatalf("%q step=%d count=%d width=%d status=%d first=%+v", tc.input, step, x.Count, x.Width, x.Status, x.Atoms[0])
			}
			if step > 1 && x != saved {
				t.Fatal("chunk dependence")
			}
			saved = x
		}
	}
}
