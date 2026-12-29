package ragel

import (
	"regexp"
	"testing"
)

func TestSharedSearchOutputs(t *testing.T) {
	b := NewBuilder()
	spec := []SearchFlag{
		{b.ObservationFlag(), "aba"},
		{b.ObservationFlag(), "ba+"},
		{b.ObservationFlag(), "[a-z]+[0-9]{2}"},
		{b.ObservationFlag(), "(?i:Tea)"},
	}
	if err := b.ObserveSearch("parts", spec, 64); err != nil {
		t.Fatal(err)
	}
	if len(b.parallelDFAs) != 1 {
		t.Fatal("independent dispatch")
	}
	p, e := b.Compile()
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	for _, q := range []*Program{p, p.PureGoView()} {
		plan, e := CompileFlowActions(q, FlowActionSpec{MaxBytes: 1024, Lookahead: 2})
		if e != nil {
			t.Fatal(e)
		}
		var a flowActionReader
		for _, s := range []string{"ababaAa", "x94TEA", "b", "a\xbbba", "ab\xffa", " tea ", "t", "7xba34aba", "zz", "", "aba"} {
			a.reset(plan)
			for i := range len(s) {
				a.put(s[i])
			}
			a.close(false, len(s))
			f := FlowActions{&a}
			facts := f.Results()
			for _, v := range spec {
				want := regexp.MustCompile(v.Pattern).MatchString(s)
				if facts.Flag(TrackRaw, v.Flag) != want {
					t.Errorf("symbol stream %q pattern %q wanted %v", s, v.Pattern, want)
				}
			}
		}
		if a.lane != nil {
			a.lane.Close()
		}
	}
}

func TestSearchBudgetFailureAtomic(t *testing.T) {
	b := NewBuilder()
	id := b.ObservationFlag()
	for _, s := range []string{"", "a*", "^a", "[a-z]{10}", "("} {
		if err := b.ObserveSearch("bad", []SearchFlag{{id, s}}, 3); err == nil || len(b.parallelDFAs) != 0 {
			t.Fatalf("invalid or over budget %q: %v", s, err)
		}
	}
}
