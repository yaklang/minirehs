package ragel

import (
	"strings"
	"testing"
)

func TestProjectedListColumnConsumesTerminalSkippedValues(t *testing.T) {
	_, prog, opt, green := newActionProbe(t, 512)
	action, err := CompileFlowActions(prog, FlowActionSpec{Options: opt, MaxBytes: 512})
	if err != nil {
		t.Fatal(err)
	}
	g, err := CompileSchema(Schema{Surface: &SurfaceSpec{CheckUTF8: true}})
	if err != nil {
		t.Fatal(err)
	}
	lp := contractList(t, contractNamedSchema())
	plan, err := CompileListColumn(ListColumnSpec{Pair: g, Kind: 1, Part: FlowContent, Role: 12, Actions: action})
	if err != nil {
		t.Fatal(err)
	}
	grammar := makeFusedColumn(t, 0, 512, 64).program(1)
	selected, err := grammar.WithTerminalSelection(12, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !lp.fields.plainTail || selected.selection.inactive == nil {
		t.Fatal("missing span eligibility")
	}
	parts := ListComponents{Key: FieldProgram{Role: 11, Plan: g}, Value: FieldProgram{Role: 12, Plan: selected}, TrimTail: true}
	const base = 47
	big := strings.Repeat("z", 73)
	v1 := "yy" + big + "green"
	v2 := "yellow" + big
	raw := "a@" + v1 + " |Key@" + v2 + "|bare|b@green|c@|z@xxxyyyy"
	want := []string{v1, "Key@" + v2, "", "green", "", "xxxyyyy"}
	var dst ListProjection
	var join FormJoin
	var val FormOperand
	var col ListColumn
	bind := func() error { return dst.SubscribeColumn(plan, &col, &join, &val, nil) }
	if bind() == nil {
		t.Fatal("subscription without a list")
	}
	for _, step := range []int{1, 2, 3, 13, 64, 73, len(raw)} {
		r := lp.Reader(nil)
		if err := r.Project(parts, base, &dst, nil); err != nil {
			t.Fatal(err)
		}
		if err := bind(); err != nil {
			t.Fatal(err)
		}
		if bind() == nil {
			t.Fatal("duplicate subscription accepted")
		}
		pos, i := 0, 0
		for pos < len(raw) {
			stop := min(pos+step, len(raw))
			part := []byte(raw[pos:stop])
			var e ListEvent
			n, ok := r.Next(part, stop == len(raw), false, &e)
			if n <= 0 || n > len(part) {
				t.Fatalf("progress %d", n)
			}
			clear(part)
			pos += n
			if !ok {
				continue
			}
			if i >= len(want) {
				t.Fatal("extra row")
			}
			w := want[i]
			o, ready := col.Output()
			if ready != (w != "") {
				t.Fatalf("step %d row %d: ready=%v", step, i, ready)
			}
			if ready {
				f := o.Facts()
				if o.Identity().Ordinal != i || f.RawStart != base+e.End-len(w) || f.RawEnd != base+e.End || f.Raw.Bytes != len(w) || f.Role != 12 {
					t.Fatalf("step %d row %d: [%d,%d) ordinal %d", step, i, f.RawStart, f.RawEnd, o.Identity().Ordinal)
				}
				seen := actionWitness{green: green}
				seen.CommitField(o)
				if seen.at != 1 || seen.raw != strings.Contains(w, "green") {
					t.Fatalf("step %d row %d: action delivery %d match %t", step, i, seen.at, seen.raw)
				}
			}
			i++
		}
		if i != len(want) || val.Stats().Shared != len(v1+"greenxxxyyyy") || val.Stats().Transformed != 0 {
			t.Fatalf("step %d count %d shared=%d", step, i, val.Stats().Shared)
		}
	}
}
