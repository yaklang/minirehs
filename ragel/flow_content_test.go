package ragel

import (
	"bytes"
	"testing"
)

type recordedColumn struct {
	observed, alternate, same, measured, shared bool
	source, selected                            StreamStats
	raw                                         [256]uint32
	output                                      ScalarSnapshot
}

func (r *recordedColumn) CommitField(o FlowOutput) {
	a, ok := o.Actions()
	if !ok {
		return
	}
	r.selected = a.Statistics()
	b, ok := o.SourceActions()
	r.observed = ok
	if !ok {
		return
	}
	r.same = a.state == b.state
	r.source = b.Statistics()
	_, r.measured = b.ContentStats()
	r.measured = r.measured && b.ContentHistogram(TrackRaw, &r.raw)
	r.output = b.Results().Scalars().Freeze()
	c, alt := o.MinimumSource()
	r.alternate = alt
	r.shared = alt && c.state == b.state
}
func TestFlowContentBranch(t *testing.T) {
	_, prog, opts, green := newActionProbe(t, 256)
	runs, err := CompileRuns(RunSpec{Trigger: 12, Keep: 3, MaxGaps: 128, MaxView: 4096})
	if err != nil {
		t.Fatal(err)
	}
	parts, err := CompilePartitions(PartitionSpec{Short: 205, Target: 216, WideTarget: 240, WideAfter: 220, MaxParts: 32, MinRun: 3, ParagraphMin: 16})
	if err != nil {
		t.Fatal(err)
	}
	origin, err := CompileFlowActions(prog, FlowActionSpec{Options: opts, MaxBytes: 256, Lookahead: 8, Partitions: parts, Intervals: &PartitionActionsSpec{ShortLimit: 16, LongLimit: 32}, Selection: &ActionSelectionSpec{Runs: runs, Minimum: 128, MaxPending: 4096}})
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("green %67+abc "), 24)
	copy(data[50:], bytes.Repeat([]byte("s"), 17))
	var cursor FlowCursor
	var retained ScalarSnapshot
	for _, first := range []bool{true, false} {
		a := origin
		if first {
			a, err = a.WithContent()
			if err != nil {
				t.Fatal(err)
			}
		}
		a, err = a.WithMinimumSource()
		if err != nil {
			t.Fatal(err)
		}
		if !first {
			a, err = a.WithContent()
			if err != nil {
				t.Fatal(err)
			}
		}
		p := columnTestPlan(t, a)
		for _, width := range []int{127, 128, 129, 168, 127} {
			for _, step := range []int{1, 9, 32, 168} {
				var f recordedColumn
				if e := cursor.Reset(p, 0, 13, &f); e != nil {
					t.Fatal(e)
				}
				for i := 0; i < width; i += step {
					frag := bytes.Clone(data[i:min(i+step, width)])
					if n, e := cursor.Feed(frag, false); e != nil || n != len(frag) {
						t.Fatal(n, e)
					}
					clear(frag)
				}
				if _, e := cursor.Feed(nil, true); e != nil {
					t.Fatal(e)
				}
				if !f.observed || !f.measured || f.source.BytesTotal != width || f.same != (width < 128) || f.alternate != (width == 128) || f.shared != f.alternate {
					t.Fatalf("width %d step %d source %d same %t alt %t shared %t", width, step, f.source.BytesTotal, f.same, f.alternate, f.shared)
				}
				if f.raw['s'] != 17 || f.raw['g'] == 0 {
					t.Fatal("wrong source frequencies")
				}
				stats := cursor.Stats()
				if width <= 128 && stats.SourceStarts != 0 || width > 128 && (stats.SourceStarts != 1 || stats.SourceBytes != width) {
					t.Fatal(width, stats)
				}
				if width == 128 && stats.ActionStarts != 2 {
					t.Fatal("duplicated alternate source", stats)
				}
				retained = f.output
			}
		}
	}
	var absent recordedColumn
	if e := cursor.Reset(columnTestPlan(t, origin), 0, 0, &absent); e != nil {
		t.Fatal(e)
	}
	if _, e := cursor.Feed([]byte("plain"), true); e != nil || absent.observed {
		t.Fatal(e, absent.observed)
	}
	values := retained.Scalars()
	if !values.Flag(TrackRaw, green) || !values.AnyFlag(green) {
		t.Fatal("released scalar storage")
	}
}

func TestScalarSnapshotTrackIsolation(t *testing.T) {
	var r, d trackRuntime
	r.flags[0] = 4
	d.flags[0] = 8
	d.regs[4] = 86
	d.slots[7] = 19
	var src ActionFacts
	src.tracks[TrackRaw], src.tracks[TrackDecoded] = &r, &d
	snapshot := src.Scalars().Freeze()
	r, d = trackRuntime{}, trackRuntime{}
	a := snapshot.Scalars()
	if !a.Available(TrackRaw) || !a.Available(TrackDecoded) || a.Available(TrackBase64) || a.Available(99) ||
		!a.Flag(TrackRaw, 2) || a.Flag(TrackRaw, 3) || !a.VisibleFlag(true, 3) || a.VisibleFlag(false, 3) || !a.AnyFlag(3) ||
		a.Register(TrackDecoded, 4) != 86 || a.Slot(TrackDecoded, 7) != 19 || a.Register(TrackBase64, 4) != 0 || a.Slot(99, 7) != 0 {
		t.Fatal("track drift")
	}
}
