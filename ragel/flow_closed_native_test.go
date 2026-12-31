package ragel

import (
	"bytes"
	"math"
	"reflect"
	"strings"
	"testing"
)

// Check the observed order, including machines that end without taking
// a step. A callback on the first symbol yields without advancing.
func TestClosedNativeActionFrontier(t *testing.T) {
	b := NewBuilder()
	order := b.Slot("seen")
	add := func(name string, id int32) SubMachineID {
		return b.RegisterTrackState(name, true, func() TrackState { return &regionEndObserver{order, id} })
	}
	add("first", 1)
	short := add("short", 2)
	b.OnMatch(b.Lit("!"), func(c *ActionCtx) {
		c.SetSlot(order, c.Slot(order)*10+7)
	})
	b.InMachine(MachineMain, func(m *MachineBuilder) {
		m.OnEOF(func(c *ActionCtx) { c.SetSlot(order, c.Slot(order)*10+3) })
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	parts, err := CompilePartitions(PartitionSpec{Short: 16, Target: 64, WideTarget: 128, WideAfter: 160, MaxParts: 256, MinRun: 3, ParagraphMin: 16})
	if err != nil {
		t.Fatal(err)
	}
	var roles [256]uint8
	for i := range roles {
		roles[i] = uint8(i % 6)
	}
	o := StreamOptions{CollectMorphology: true, RoleLUT: &roles, EnableSketch12: true, EnableInlineDecode: true, EnableWindowEntropy: true, EnableBase64Peek: true, EnableSyntaxWindow: true, MaxDecodeBytes: 512, CollectChainPositions: true}
	cfg := FlowActionSpec{Options: o, MaxBytes: 8192, Lookahead: 8, HistogramEntropy: true, Partitions: parts, Intervals: &PartitionActionsSpec{ShortLimit: 16, LongLimit: 32}, Through: ActionLimit{Width: 64, Mask: 1 << short}}
	plan, err := CompileFlowActions(p, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if p.hasC99Fast() && !plan.closedNative {
		t.Fatal("closed subscription did not compile")
	}
	ordinary := *plan
	ordinary.closedNative = false
	cfg.Options.MinC99Bytes = 1 << 20
	goPlan, err := CompileFlowActions(p, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var fields [3]flowActionReader
	defer func() {
		for i := range fields {
			if sc := fields[i].lane; sc != nil {
				sc.Close()
			}
		}
	}()
	cases := []string{"!blue", "!", "a", "blue!", "a!b%32++ c", "!A%21+B", "abc%21+%61+", " \\a \\b \\c \\d & \"\" ", "Ab\v\f\t\r\nZ", "!\xff\x00\x80\t\n\n", "bGltZSBhbmQgZ3JlZW4gdGVh", "test=1; !", "repeat", "!blue"}
	for _, n := range []int{15, 16, 23, 24, 47, 48, 49, 64, 65, 127, 128, 511, 512, 513, 1025, 4095, 4096, 4097, 5, 4} {
		cases = append(cases, "!"+strings.Repeat("Xb+%42x\t", n/8+1)[:n-2]+"!")
	}
	for i, s := range cases {
		var want StreamStats
		var slots [3]int32
		var mode ContextFlag
		if i%3 == 0 {
			mode = CtxMarkdownFence
		}
		for j, plan := range []*FlowActionPlan{&ordinary, plan, goPlan} {
			a := &fields[j]
			a.resetContext(plan, mode)
			for k := 0; k < len(s); k++ {
				a.put(s[k])
			}
			a.finishParts(SurfaceFacts{})
			a.materialize(nil)
			if use := j == 1 && p.hasC99Fast() && len(s) >= 5; a.state.closedNative != use {
				t.Fatalf("field %d lane %d direct=%t, want %t", i, j, a.state.closedNative, use)
			}
			a.close(false, len(s))
			if a.status != 0 || a.cursor != len(s) {
				t.Fatalf("field %d lane %d cursor or status", i, j)
			}
			sc := a.lane
			acts := sc.Actions()
			got := [3]int32{acts.Slot(TrackRaw, order), acts.Slot(TrackDecoded, order), acts.Slot(TrackBase64, order)}
			if i == 0 && got[0] != 7123 {
				t.Fatalf("raw order %v", got)
			}
			if j == 0 {
				want = sc.Stats
				slots = got
				continue
			}
			ref := fields[0].lane
			if got != slots || sc.rawTrack.ctx != ref.rawTrack.ctx || !reflect.DeepEqual(sc.Stats, want) ||
				!bytes.Equal(sc.NormBytes(), ref.NormBytes()) || !bytes.Equal(sc.B64Bytes(), ref.B64Bytes()) ||
				sc.hasRawEntropy != ref.hasRawEntropy || math.Float64bits(sc.cachedRawEntropy) != math.Float64bits(ref.cachedRawEntropy) {
				t.Fatalf("field %d length %d lane %d slots %v/%v stats match %t", i, len(s), j, got, slots, reflect.DeepEqual(sc.Stats, want))
			}
			for k := 0; k < sc.Stats.NormLen; k++ {
				lo, hi := sc.NormRawRange(k, k+1)
				x, y := ref.NormRawRange(k, k+1)
				if lo != x || hi != y {
					t.Fatalf("field %d lane %d origin %d", i, j, k)
				}
			}
		}
	}
}
