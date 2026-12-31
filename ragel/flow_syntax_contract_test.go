package ragel

import "testing"

type syntaxReceipt struct {
	syntax  SyntaxFacts
	want    bool
	summary *SyntaxSummary
	field   *SyntaxSummary
	w       int
	n       int
}

func (x *syntaxReceipt) CommitField(o FlowOutput) {
	x.n++
	x.want = o.BoundSyntax(&x.syntax, nil, nil)
	x.summary = x.syntax.Raw.Summary.Copy()
	x.field = x.syntax.Field.Summary.Copy()
	x.w = o.ActionSpelling().Width
}
func TestFlowSyntaxPhysicalAndEffective(t *testing.T) {
	base, _, _, _ := newActionProbe(t, 2048)
	bound, e := fixtureFlow(FlowSchema{
		Grammar:  Schema{Grammar: Grammar{Triggers: []Trigger{{InRole(1), ProjectPercent}}}},
		Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Effective: true, RetainSource: true, Actions: base.fields[FlowContent].actions}},
	})
	if e != nil {
		t.Fatal(e)
	}
	b := SyntaxBinding{FlowContent, SyntaxOptions{Languages: SyntaxAll, Field: FieldPercent, FieldProfile: true}}
	p, e := bound.WithSyntax(b)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := bound.WithSyntax(b, b); e == nil {
		t.Fatal("conflicting declaration")
	}
	var c FlowCursor
	var got syntaxReceipt
	for _, item := range []struct {
		in     string
		n      int
		source *FlowPlan
	}{
		{"g%72een", 5, p}, {"g%72een", 5, bound}, {"green", 5, p}, {"g%72een%", 8, p}, {"green", 5, bound},
	} {
		for step := 1; step <= len(item.in); step++ {
			got.n = 0
			if e := c.Reset(item.source, entryPlain, 0, &got); e != nil {
				t.Fatal(e)
			}
			for i := 0; i < len(item.in); i += step {
				end := min(i+step, len(item.in))
				if _, e := c.Feed([]byte(item.in[i:end]), end == len(item.in)); e != nil {
					t.Fatal(e)
				}
			}
			if got.n != 1 || got.w != item.n || got.want != (item.source == p) || (got.summary != nil) != got.want {
				t.Fatalf("delivery: %s %d/%d w=%d present=%t raw=%t", item.in, step, got.n, got.w, got.want, got.summary != nil)
			}
			if got.want && int(got.summary.Bytes) != len(item.in) {
				t.Fatalf("width %d", got.summary.Bytes)
			}
			if got.want && len(item.in) != item.n && (got.field == nil || int(got.field.Bytes) != item.n) {
				t.Fatal("logical projection displaced source")
			}
		}
	}
}

type originalReceipt struct {
	n, original, primary, requests int
	recovered                      bool
}

func (d *originalReceipt) SkipFieldActions(FlowOutput) bool { d.requests++; return false }
func (d *originalReceipt) CommitField(o FlowOutput) {
	d.n++
	d.recovered = o.RecoveredSource()
	if a, ok := o.OriginalActions(); ok {
		d.original = a.Statistics().BytesTotal
	}
	if a, ok := o.Actions(); ok {
		d.primary = a.Statistics().BytesTotal
	}
}

func TestFlowOriginalSpellingIsDistinctOnlyAfterDivergence(t *testing.T) {
	base, _, _, _ := newActionProbe(t, 2048)
	var c FlowCursor
	if _, ok := (FlowOutput{}).OriginalActions(); ok {
		t.Fatal("stale result")
	}
	for _, publish := range []bool{false, true} {
		spec := FlowSchema{Grammar: Schema{Grammar: Grammar{Triggers: []Trigger{{InRole(1), ProjectPercent}}}},
			Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Actions: base.fields[FlowContent].actions, Effective: true, RetainSource: true, OriginalActions: publish}}}
		p, e := fixtureFlow(spec)
		if e != nil {
			t.Fatal(e)
		}
		for _, tc := range []struct {
			wire      string
			effective int
			recovered bool
		}{
			{"g%72een", 5, false}, {"green", 5, false}, {"g%72een%", 8, true}, {"blue%2", 6, true}, {"untouched", 9, false},
		} {
			for step := 1; step <= len(tc.wire); step++ {
				var d originalReceipt
				if err := c.Reset(p, entryPlain, 10, &d); err != nil {
					t.Fatal(err)
				}
				for i := 0; i < len(tc.wire); i += step {
					end := min(i+step, len(tc.wire))
					if n, err := c.Feed([]byte(tc.wire[i:end]), end == len(tc.wire)); err != nil || n != end-i {
						t.Fatal(n, err)
					}
				}
				wantStarts, wantBytes, wantOriginal := 1, tc.effective, 0
				if publish {
					wantOriginal = len(tc.wire)
					if tc.effective != wantOriginal {
						wantStarts++
						wantBytes += wantOriginal
						if d.requests != 0 {
							t.Fatal("a model-only elision cannot discard physical spelling")
						}
					}
				}
				a := c.Stats()
				if d.n != 1 || d.recovered != tc.recovered || d.primary != tc.effective || d.original != wantOriginal || a.ActionStarts != wantStarts || a.ActionBytes != wantBytes {
					t.Fatalf("publish=%t step=%d input=%q original=%d effective=%d recovered=%v starts=%d bytes=%d", publish, step, tc.wire, d.original, d.primary, d.recovered, a.ActionStarts, a.ActionBytes)
				}
			}
		}
	}
}
