package ragel

import (
	"bytes"
	"math"
	"testing"
)

type actionWitness struct {
	raw, decoded bool
	statistic    StreamStats
	status       GrammarStatus
	at           int
	green        FlagID
}

func (s *actionWitness) CommitField(o FlowOutput) {
	x, ok := o.Actions()
	if !ok {
		return
	}
	s.at++
	s.status = x.Status()
	a := x.Results()
	s.raw, s.decoded = a.Flag(TrackRaw, s.green), a.Flag(TrackDecoded, s.green)
	s.statistic = x.Statistics()
}

func newActionProbe(t *testing.T, maxBytes int) (*FlowPlan, *Program, StreamOptions, FlagID) {
	t.Helper()
	b := NewBuilder()
	green := b.Flag("green")
	b.RuleFlag(green, b.LitI("green"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	var roles [256]uint8
	for i := range roles {
		roles[i] = uint8(i % 6)
	}
	opts := StreamOptions{CollectMorphology: true, RoleLUT: &roles, EnableSketch12: true, EnableInlineDecode: true, EnableWindowEntropy: true, EnableBase64Peek: true, SkipLegacyMaterialize: true}
	a, err := CompileFlowActions(p, FlowActionSpec{Options: opts, MaxBytes: maxBytes, Lookahead: 8})
	if err != nil {
		t.Fatal(err)
	}
	m := MustCompileMachine(MachineSpec{Start: "a", States: States{"a": {Otherwise("", Take(1)), AtEnd(Emit(1))}}})
	f, err := CompileFlow(FlowSchema{Sources: []FlowSource{{Plan: m, Bindings: []FlowPort{{Role: 1, Part: FlowContent}}}}, Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Actions: a}}})
	if err != nil {
		t.Fatal(err)
	}
	return f, p, opts, green
}

func TestFlowActionsContinuation(t *testing.T) {
	plan, p, opts, green := newActionProbe(t, 4096)
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	var r FlowCursor
	for _, n := range []int{1, 4, 5, 12, 22, 23, 24, 47, 48, 49, 65, 66, 91, 127, 128, 255, 256, 511, 512, 513, 555, 912, 1025, 2048, 4096} {
		src := bytes.Repeat([]byte("lilac 24\n@red/%67reeN=bluE \t cool! "), n/32+2)[:n]
		if n >= 24 {
			copy(src[n/3:], "gREen")
		}
		if _, err := p.ScanStream(src, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		want := sc.Stats
		for _, step := range []int{1, 8, 63, n + 1} {
			s := actionWitness{green: green}
			if err := r.Reset(plan, 0, 7, &s); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < n; i += step {
				v := bytes.Clone(src[i:min(n, i+step)])
				if used, err := r.Feed(v, false); err != nil || used != len(v) {
					t.Fatal(err, used)
				}
				clear(v)
			}
			if s.at != 0 {
				t.Fatal("premature commitment")
			}
			if _, err := r.Feed(nil, true); err != nil {
				t.Fatal(err)
			}
			if s.at != 1 || s.status != 0 || r.Stats().ActionBytes != n || r.Stats().ActionStarts != 1 || r.Stats().ActionDropped != 0 {
				t.Fatalf("n=%d step=%d %d %+v", n, step, s.at, r.Stats())
			}
			st := &s.statistic
			a := sc.Actions()
			if s.raw != a.Flag(TrackRaw, green) || s.decoded != a.Flag(TrackDecoded, green) {
				t.Errorf("n=%d step=%d flags %t %t", n, step, s.raw, s.decoded)
			}
			if st.BytesTotal != n || st.RawByteMask != want.RawByteMask || st.Freq != want.Freq || st.HeadRoles != want.HeadRoles || st.TailRoles != want.TailRoles || st.Trans != want.Trans || st.RawSketch12 != want.RawSketch12 || st.NormSketch12 != want.NormSketch12 || st.HasDecoded != want.HasDecoded || st.NormLen != want.NormLen || st.HasWinEntropy != want.HasWinEntropy || math.Float64bits(st.MinWinEntropy) != math.Float64bits(want.MinWinEntropy) || math.Float64bits(st.MaxWinEntropy) != math.Float64bits(want.MaxWinEntropy) {
				t.Fatalf("n=%d step=%d width=%d freq=%v head=%v tail=%v trans=%v raw=%v norm=%v decoded=%d/%d entropy=%v %v,%v / %v,%v", n, step, st.BytesTotal, st.Freq == want.Freq, st.HeadRoles == want.HeadRoles, st.TailRoles == want.TailRoles, st.Trans == want.Trans, st.RawSketch12 == want.RawSketch12, st.NormSketch12 == want.NormSketch12, st.NormLen, want.NormLen, st.HasWinEntropy, st.MinWinEntropy, st.MaxWinEntropy, want.MinWinEntropy, want.MaxWinEntropy)
			}
		}
	}
}
func TestFlowActionsIsolation(t *testing.T) {
	plan, _, _, green := newActionProbe(t, 12)
	var r FlowCursor
	for _, input := range []string{"green", "green and yellow", "grey", "green yellow", "%67reen", "grey"} {
		got := actionWitness{green: green}
		if err := r.Reset(plan, 0, 0, &got); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Feed([]byte(input), true); err != nil {
			t.Fatal(err)
		}
		if len(input) > 12 {
			if got.status&Overflow == 0 || got.statistic.BytesTotal != 0 || got.raw || r.Stats().ActionDropped != len(input)-12 {
				t.Fatal("partial action was promoted")
			}
		} else if got.at != 1 || got.status != 0 || got.raw != bytes.Contains([]byte(input), []byte("green")) || got.decoded != (input == "%67reen") {
			t.Fatalf("bad reset %d raw=%v decoded=%v", len(input), got.raw, got.decoded)
		}
	}
}

func TestFlowActionsCopyStatisticsIsolation(t *testing.T) {
	r := &flowActionReader{plan: &FlowActionPlan{}, lane: &Scratch{}}
	a := FlowActions{r}
	r.lane.Stats.BytesTotal = 5
	r.lane.Stats.Freq[97] = 5
	var dst StreamStats
	if !a.CopyStatistics(&dst) || dst.BytesTotal != 5 || dst.Freq[97] != 5 || a.CopyStatistics(nil) {
		t.Fatal("committed statistics")
	}
	dst.Freq[97] = 4
	if a.Statistics().Freq[97] != 5 {
		t.Fatal("output aliases the live lane")
	}
	r.lane.Stats.BytesTotal = 2
	if dst.BytesTotal != 5 {
		t.Fatal("reuse changed earlier statistics")
	}
	for _, s := range []FlowActions{{}, {&flowActionReader{plan: r.plan}}, {&flowActionReader{plan: r.plan, lane: r.lane, status: Overflow}}, {&flowActionReader{plan: r.plan, lane: r.lane, partitioned: true}}} {
		dst.BytesTotal = 1
		dst.Freq[97] = 2
		if s.CopyStatistics(&dst) || dst.BytesTotal != 0 || dst.Freq[97] != 0 {
			t.Fatal("stale statistics retained for unavailable column")
		}
	}
}
