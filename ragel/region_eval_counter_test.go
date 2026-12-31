//go:build minirehs_observe

package ragel

import "testing"

func TestRegionEvalEntryCounter(t *testing.T) {
	var p *PercentPlan
	before := RegionEvalEntries()
	invoke := p.EvalOn
	viaClosure := func() { invoke(RegionOutput{}, nil) }
	viaClosure()
	if RegionEvalEntries() != before+1 {
		t.Fatal("lost evaluation behind a method value")
	}
}
