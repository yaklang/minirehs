package ragel

import (
	"bytes"
	"math/rand/v2"
	"reflect"
	"testing"
)

// A fresh closed column can start in the native kernel even when a
// continuation of the same length would stay in Go. The subscriber
// must see identical counters and flags, including after lane reuse.
func TestFlowShortColumnBackendAndReuse(t *testing.T) {
	_, prog, opts, green := newActionProbe(t, 256)
	part, err := CompilePartitions(PartitionSpec{Short: 16, Target: 32, WideTarget: 64, WideAfter: 160, MaxParts: 256, MinRun: 3, ParagraphMin: 16})
	if err != nil {
		t.Fatal(err)
	}
	spec := FlowActionSpec{Options: opts, MaxBytes: 256, Lookahead: 8, Partitions: part, Intervals: &PartitionActionsSpec{ShortLimit: 16, LongLimit: 32}}
	var plans [2]*FlowActionPlan
	for i := range plans {
		if i == 1 {
			spec.Options.MinC99Bytes = 1 << 20
		}
		plans[i], err = CompileFlowActions(prog, spec)
		if err != nil {
			t.Fatal(err)
		}
	}
	var readers [2]flowActionReader
	defer func() {
		for i := range readers {
			if readers[i].lane != nil {
				readers[i].lane.Close()
			}
		}
	}()
	rng := rand.New(rand.NewPCG(21, 44))
	seeds := [][]byte{[]byte("green"), []byte("%67reen"), []byte("A+B"), []byte{0, 0xff, 0x80, 0x20, 9}, []byte("gReEn+%")}
	for trial := 0; trial < 1024; trial++ {
		n := 1 + trial%25
		buf := bytes.Repeat(seeds[(trial/25)%len(seeds)], n)[:n]
		if trial >= 125 {
			for i := range buf {
				if rng.IntN(3) == 0 {
					buf[i] = byte(rng.Uint32())
				}
			}
		}
		var want StreamStats
		var flags [3]bool
		for i, p := range plans {
			a := &readers[i]
			a.reset(p)
			for _, b := range buf {
				a.put(b)
			}
			if !a.deferred {
				t.Fatal("column was not closed on field commit")
			}
			a.finishParts(SurfaceFacts{})
			a.materialize(nil)
			if i == 0 && prog.hasC99Fast() && n >= 5 && !a.state.useC99 {
				t.Fatalf("eligible fresh column stayed out of native dispatch for n=%d", n)
			}
			if i == 1 && a.state.useC99 {
				t.Fatal("ignored MinC99Bytes")
			}
			a.close(false, n)
			facts := FlowActions{a}
			if facts.Status() != 0 {
				t.Fatalf("trial %d status %v", trial, facts.Status())
			}
			got := facts.Statistics()
			cells := facts.Results()
			f := [3]bool{cells.Flag(TrackRaw, green), cells.Flag(TrackDecoded, green), cells.Flag(TrackBase64, green)}
			if i == 0 {
				want, flags = got, f
				continue
			}
			if f != flags {
				t.Fatalf("trial %d flags %v vs %v", trial, flags, f)
			}
			if !reflect.DeepEqual(got, want) {
				x, y := reflect.ValueOf(want), reflect.ValueOf(got)
				for j := 0; j < x.NumField(); j++ {
					if x.Field(j).CanInterface() && !reflect.DeepEqual(x.Field(j).Interface(), y.Field(j).Interface()) {
						t.Fatalf("trial %d len %d statistics differ at %s", trial, n, x.Type().Field(j).Name)
					}
				}
				t.Fatalf("trial %d private statistical state differs", trial)
			}
		}
	}
}
