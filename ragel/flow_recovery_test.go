package ragel

import "testing"

type spellingReceipt struct {
	effectiveReceipt
	recovered bool
	transform GrammarStatus
}

func (d *spellingReceipt) CommitField(out FlowOutput) {
	d.effectiveReceipt.CommitField(out)
	d.recovered = out.RecoveredSource()
	d.transform = out.Facts().Derived.Transform
}

func TestFlowSpellingRecovery(t *testing.T) {
	base, _, _, green := newActionProbe(t, 2048)
	var c FlowCursor
	for _, kind := range []Projection{ProjectPercent, ProjectForm} {
		p, e := fixtureFlow(FlowSchema{Grammar: Schema{Grammar: Grammar{Triggers: []Trigger{{InRole(1), kind}}}},
			Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Effective: true, RetainSource: true, Actions: base.fields[FlowContent].actions}}})
		if e != nil {
			t.Fatal(e)
		}
		for _, tc := range []struct {
			text  string
			bad   bool
			width int
		}{
			{"g%72een%", true, 8}, {"g%72een", false, 5}, {"a%2", true, 3}, {"g%00%2z", true, 7}, {"fresh", false, 5}, {"z+%20%f", true, 7},
		} {
			for step := 1; step <= len(tc.text); step++ {
				var d spellingReceipt
				d.green = green
				if err := c.Reset(p, entryPlain, 31, &d); err != nil {
					t.Fatal(err)
				}
				for i := 0; i < len(tc.text); i += step {
					end := min(i+step, len(tc.text))
					if n, err := c.Feed([]byte(tc.text[i:end]), end == len(tc.text)); n != end-i || err != nil {
						t.Fatal(n, err)
					}
				}
				stats := c.Stats()
				if d.at != 1 || !d.valid || d.recovered != tc.bad || d.status != 0 || d.statistic.BytesTotal != tc.width || (d.transform != 0) != tc.bad || d.whole != [2]int{31, 31 + len(tc.text)} ||
					tc.bad && (d.view != RawView || d.span != [2]int{32, 33} || stats.RecoveryForks != 1 || stats.RecoverySymbols <= 0 || stats.RecoverySymbols > len(tc.text) || stats.RecoveredFields != 1) ||
					!tc.bad && stats.RecoveredFields != 0 || stats.ActionStarts != 1 || stats.ActionBytes != tc.width {
					t.Fatalf("%q kind=%d step=%d raw=%d transform=%v width=%d recovery=%v valid=%v whole=%v starts=%d", tc.text, kind, step, d.view, d.transform, d.statistic.BytesTotal, d.recovered, d.valid, d.whole, stats.ActionStarts)
				}
			}
		}
	}
}
