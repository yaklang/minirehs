package ragel

import "testing"

func TestEnvelopeColumnOrderingAndIsolation(t *testing.T) {
	_, prog, _, green := newActionProbe(t, 8)
	action, err := CompileFlowActions(prog, FlowActionSpec{MaxBytes: 8, Options: StreamOptions{SkipLegacyMaterialize: true}})
	if err != nil {
		t.Fatal(err)
	}
	layout, err := CompileResponsePlan(ResponseSpec{SampleBytes: 8})
	if err != nil {
		t.Fatal(err)
	}
	roll, err := CompileRollup(testRollupSpec(8))
	if err != nil {
		t.Fatal(err)
	}
	m := MustCompileMachine(MachineSpec{Start: "head", States: States{
		"head": {On(":", "row", BeginEnvelope()), Otherwise("")},
		"row":  {On(";", "", Flush()), On("!", "", ReportField(Invalid|Recovered), Emit(2)), Otherwise("", Take(2)), AtEnd(Flush())},
	}, Envelope: &EnvelopeSpec{Role: 1, Rollup: roll}})
	schema := FlowSchema{Sources: []FlowSource{{Plan: m, Bindings: []FlowPort{{Role: 2, Part: FlowContent}}, Envelope: EnvelopeBinding{Actions: action, Layout: layout}}}, Bindings: []FlowBinding{{Part: FlowContent, Role: 1}}}
	plan, err := CompileFlow(schema)
	if err != nil {
		t.Fatal(err)
	}
	schema.Sources[0].Envelope.KeyLimit = 9999999
	if _, err := CompileFlow(schema); err == nil {
		t.Fatal("accepted an unbounded key table")
	}
	var c FlowCursor
	for _, tc := range []struct {
		source    string
		yes       bool
		status    GrammarStatus
		malformed int
	}{
		{"x:green;y", true, 0, 0}, {"x:", false, 0, 0}, {"x:00Green;z", true, Truncated, 0}, {"x:aaaaaaagreen", false, Truncated, 0}, {"x:gr;een", false, 0, 0}, {"x:az!b", false, 0, 1},
	} {
		for i := 0; i <= len(tc.source); i++ {
			var got fieldBoundarySink
			if err := c.Reset(plan, 0, 8, &got); err != nil {
				t.Fatal(err)
			}
			if _, ok := c.EnvelopeColumn(); ok {
				t.Fatal("stale result")
			}
			data := []byte(tc.source)
			if _, err := c.Feed(data[:i], false); err != nil {
				t.Fatal(err)
			}
			clear(data[:i])
			if _, ok := c.EnvelopeColumn(); ok {
				t.Fatal("unfinished interval committed")
			}
			if _, err := c.Feed(data[i:], true); err != nil {
				t.Fatal(err)
			}
			clear(data)
			v, ok := c.EnvelopeColumn()
			n := len(tc.source) - 2
			if !ok || v.Status != tc.status || v.Actions.Flag(TrackRaw, green) != tc.yes || v.Bytes != n || v.Start != 10 || v.End != 10+n || v.Sampled != min(n, 8) || v.Layout.End != min(n, 8) || got.count != tc.malformed || got.contaminated {
				t.Fatalf("n=%d split=%d length=%d start=%d end=%d status=%d witnesses=%t boundary=%+v", n, i, v.Bytes, v.Start, v.End, v.Status, v.Actions.Flag(TrackRaw, green), got)
			}
		}
	}
}

type fieldBoundarySink struct {
	count        int
	contaminated bool
}

func (f *fieldBoundarySink) CommitField(o FlowOutput) {
	id := o.Identity()
	if id.Boundary != 0 {
		f.count++
		f.contaminated = id.Ordinal != 0 || id.Boundary != Invalid|Recovered
	}
}
