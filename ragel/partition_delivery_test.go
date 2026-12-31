package ragel

import (
	"bytes"
	"slices"
	"testing"
)

type partitionCheck struct {
	t      *testing.T
	src    []byte
	keys   *GramStridePlan
	want   []Partition
	calls  int
	syntax bool
}

func (s *partitionCheck) OpenPartitions(h PartitionOverview) {
	if h.Count != len(s.want) {
		s.t.Fatalf("layout count %d, want %d", h.Count, len(s.want))
	}
}
func (s *partitionCheck) BeginInterval(i int, v Partition) ContextFlag {
	if i != s.calls || v != s.want[i] {
		s.t.Fatal("late or duplicated interval", i, v)
	}
	return 0
}
func (s *partitionCheck) ObservePartition(e IntervalDelivery) WindowRequest {
	s.t.Helper()
	if e.Index != s.calls || e.Span != s.want[e.Index] {
		s.t.Fatal("identity changed during delivery")
	}
	var syntax SyntaxFacts
	if e.Parent.ReadSyntax(&syntax) != s.syntax {
		s.t.Fatal("incorrect syntax subscription")
	}
	part := s.src[e.Span.Start:e.Span.End]
	if e.Parent.Statistics().BytesTotal != len(part) {
		s.t.Fatal("unmeasured bytes")
	}
	x, y := make([]uint16, s.keys.Capacity()), make([]uint16, s.keys.Capacity())
	n, ok := e.CopyKeys(x)
	m, status := s.keys.Project(part, y)
	if !ok || status != 0 || n != m || !slices.Equal(x[:n], y[:m]) {
		s.t.Fatal("key delivery differs", n, m)
	}
	if n > 0 {
		if _, ok := e.CopyKeys(x[:n-1]); ok {
			s.t.Fatal("short buffer accepted")
		}
	}
	return WindowRequest{}
}
func (s *partitionCheck) CommitPartition(e IntervalDelivery, w LocalWindow) {
	if w.Selected || e.Index != s.calls {
		s.t.Fatal("unexpected local window or duplicate")
	}
	s.calls++
}

func partitionProbePlan(t *testing.T) *PartitionDeliveryPlan {
	t.Helper()
	_, prog, opts, _ := newActionProbe(t, 256)
	parts, err := CompilePartitions(PartitionSpec{Short: 12, Target: 32, WideTarget: 48, WideAfter: 64, MaxParts: 12, MinRun: 3, ParagraphMin: 16, Surface: SurfaceSpec{Syntax: true}})
	if err != nil {
		t.Fatal(err)
	}
	index := PartitionActionsSpec{ShortLimit: 8, LongLimit: 16}
	base, err := CompileFlowActions(prog, FlowActionSpec{Views: ShortPrefix, Options: opts, MaxBytes: 256, Lookahead: 8, Partitions: parts, Intervals: &index})
	if err != nil {
		t.Fatal(err)
	}
	layout, err := parts.Layout(nil, 0, 0, index)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := CompileGramStride(GramStrideSpec{Min: 2, Max: 4, PrefixBytes: 8, PrefixStep: 2, TailStarts: 8, BucketBits: 10})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := CompilePartitionDelivery(layout, base, keys, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = CompilePartitionDelivery(layout, base, nil, 1); err == nil {
		t.Fatal("missing key contract")
	}
	return plan
}
func TestPartitionDeliveryPhysicalIntervals(t *testing.T) {
	plan := partitionProbePlan(t)
	layout, keys := plan.layout, plan.keys
	var r PartitionDelivery
	for i, raw := range [][]byte{
		bytes.Repeat([]byte("text\t%20*\x80\n\n"), 30), bytes.Repeat([]byte("ab "), 1800), []byte("plain"),
		bytes.Repeat([]byte("ab "), 1000), []byte("a\n"), nil, bytes.Repeat([]byte("9876"), 87),
	} {
		dst := partitionCheck{t: t, src: raw, keys: keys, want: layout.Append(raw, 0, nil).Intervals(), syntax: i%2 == 0}
		var config SyntaxOptions
		if dst.syntax {
			config.Languages = SyntaxAll
		}
		orig := bytes.Clone(raw)
		w, err := r.Deliver(plan, raw, config, &dst)
		if err != nil || !bytes.Equal(orig, raw) {
			t.Fatal("input changed", err)
		}
		if len(raw) > 4096 || len(dst.want) > 12 {
			if w.Status&Overflow == 0 || w.Intervals != 0 || dst.calls != 0 {
				t.Fatal("overflow masquerades as a complete interval", w)
			}
		} else if w.Status != 0 || w.Boundaries != len(raw) || w.Bytes != len(raw) || w.Intervals != len(dst.want) || dst.calls != len(dst.want) || w.Windows != 0 {
			t.Fatal("uncommitted or excessive work", i, w, len(dst.want))
		}
		again := dst
		again.calls = 0
		calls := 0
		same, err := r.DeliverWithSubscriber(plan, raw, config, &again, func(chunk []byte) {
			if calls != again.calls || calls >= len(dst.want) {
				t.Fatal("early or excess subscriber")
			}
			span := dst.want[calls]
			if cap(chunk) != len(chunk) || !bytes.Equal(raw[span.Start:span.End], chunk) {
				t.Fatal("subscriber crossed boundary")
			}
			calls++
		})
		if err != nil || same != w || calls != dst.calls || again.calls != dst.calls {
			t.Fatal("subscription changed delivery", i, err, calls, again.calls, dst.calls)
		}
		if r.busy || r.parent.raw != nil || r.lane.raw != nil {
			t.Fatal("borrow survived delivery")
		}
	}
}
