package ragel

import (
	"bytes"
	"reflect"
	"testing"
)

type stageWitness struct {
	order            string
	status           GrammarStatus
	pos, length      int
	want             ActionViews
	stop, repeatTail bool
	invalid          bool
}

func (w *stageWitness) ColumnFold() ActionFold { return w }
func (w *stageWitness) OpenColumn(h ActionColumn) bool {
	w.order += "o"
	w.invalid = w.invalid || h.Alternate || h.Parent.Partitions().Count() != 3 || h.Field.Identity().Part != FlowContent
	return true
}
func (w *stageWitness) EnterInterval(i int, p Partition) IntervalMode {
	w.order += "i"
	if i != w.pos || p.Start != w.length {
		w.invalid = true
	}
	w.pos++
	w.length = p.End
	return IntervalMode{}
}
func (w *stageWitness) ObserveInterval(f IntervalFacts) ActionDemand {
	if w.want&ShortTail != 0 {
		if f.Tail.Status() != 0 || w.repeatTail {
			w.order += "t"
			return ActionDemand{Cuts: ShortTail}
		}
		if f.Offset != 24 || f.Tail.Statistics().BytesTotal != 8 {
			w.invalid = true
		}
	}
	w.order += "v"
	return ActionDemand{Cuts: w.want &^ ShortTail}
}
func (w *stageWitness) CommitInterval(f IntervalFacts) bool {
	w.order += "c"
	if f.Parent.Statistics().BytesTotal != 32 || f.Short.Statistics().BytesTotal != 8 || f.Long.Statistics().BytesTotal != 16 {
		w.invalid = true
	}
	return !w.stop
}
func (w *stageWitness) CloseColumn(s GrammarStatus) { w.order += "x"; w.status = s }
func (w *stageWitness) CommitField(o FlowOutput)    { w.order += "f" }

func TestFlowScheduleDemand(t *testing.T) {
	_, p, o, _ := newActionProbe(t, 256)
	parts, err := CompilePartitions(PartitionSpec{Statement: 'h', Target: 32, WideTarget: 32, WideAfter: 64, Short: 18, MaxParts: 8, ParagraphMin: 8, MinRun: 2, Surface: SurfaceSpec{Syntax: true}})
	if err != nil {
		t.Fatal(err)
	}
	sub := FlowActionSpec{MaxBytes: 256, Options: o, Lookahead: 8, Partitions: parts, Intervals: &PartitionActionsSpec{ShortLimit: 8, LongLimit: 16}}
	for _, bad := range []ActionViews{LocalAnchor, LocalPrefix, 1 << 7} {
		sub.Views = bad
		if _, err := CompileFlowActions(p, sub); err == nil {
			t.Fatal("incomplete view admitted", bad)
		}
	}
	both := ShortPrefix | LongPrefix
	sub.Views = both | ShortTail
	act, err := CompileFlowActions(p, sub)
	if err != nil {
		t.Fatal(err)
	}
	machine := MustCompileMachine(MachineSpec{Start: "a", States: States{"a": {Otherwise("", Take(1)), AtEnd(Emit(1))}}})
	plan, err := CompileFlow(FlowSchema{Sources: []FlowSource{{Plan: machine, Bindings: []FlowPort{{Role: 1, Part: FlowContent}}}}, Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Actions: act}}})
	if err != nil {
		t.Fatal(err)
	}
	var cur FlowCursor
	raw := bytes.Repeat([]byte("abcdefgh"), 12)
	feed := func(sink FlowSink, stride int) FlowStats {
		t.Helper()
		if err := cur.Reset(plan, 0, 11, sink); err != nil {
			t.Fatal(err)
		}
		for at := 0; at < len(raw); at += stride {
			b := bytes.Clone(raw[at:min(at+stride, len(raw))])
			n, err := cur.Feed(b, at+len(b) == len(raw))
			if err != nil || n != len(b) {
				t.Fatal(n, err)
			}
			clear(b)
		}
		return cur.Stats()
	}
	for _, stride := range []int{1, 2, 7, 31, 32, 96} {
		w := stageWitness{want: both | ShortTail}
		s := feed(&w, stride)
		if w.invalid || w.order != "oitvcitvcitvcxf" || w.status != 0 || s.IntervalStarts != 3 || s.IntervalBytes != 96 || s.ActionStarts != 0 || s.Columns != 1 || s.TailDeliveries != 3 || s.PrefixDeliveries != 6 || s.LocalStarts != 9 || s.LocalBytes != 96 {
			t.Fatalf("stride %d: %+v %+v", stride, w, s)
		}
		w = stageWitness{want: both, stop: true}
		if s = feed(&w, stride); w.invalid || w.order != "oivcxf" || w.status != 0 || s.IntervalStarts != 1 || s.LocalStarts != 2 || s.TailDeliveries != 0 {
			t.Fatal(w, s)
		}
		w = stageWitness{want: ShortTail, repeatTail: true}
		if s = feed(&w, stride); w.order != "oittxf" || w.status != Invalid || s.LocalStarts != 1 || s.TailDeliveries != 1 {
			t.Fatal(w, s)
		}
		if s = feed(&actionWitness{}, stride); s.Columns != 0 || s.IntervalStarts != 0 || s.LocalStarts != 0 {
			t.Fatal("unsubscribed reducer ran", s)
		}
	}
}

func TestFlowResultsCannotInitiateRange(t *testing.T) {
	for _, v := range []any{FlowActions{}, FlowOutput{}, ActionFacts{}, IntervalFacts{}} {
		for _, name := range []string{"SelectWindow", "NextPartition", "NextPartitionWithLimit", "PartitionPrefix", "PartitionTail"} {
			if _, ok := reflect.PointerTo(reflect.TypeOf(v)).MethodByName(name); ok {
				t.Errorf("%T still exports %s", v, name)
			}
		}
	}
}
