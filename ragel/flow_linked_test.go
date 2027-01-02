package ragel

import (
	"reflect"
	"strings"
	"testing"
)

type tailProofTrace struct {
	facts []FieldFacts
	items []ListEvent
	ids   []FlowIdentity
}

func (x *tailProofTrace) CommitField(o FlowOutput) {
	x.ids = append(x.ids, o.Identity())
	x.facts = append(x.facts, o.Facts())
	if it, ok := o.Item(); ok {
		x.items = append(x.items, it)
	}
}

func TestFlowLinkedTailEquivalence(t *testing.T) {
	schema := contractListSchema()
	forms := contractForms(t, "[a-z]+", "[a-z]+[.][a-z]+", "[0-9]+")
	schema.Fields.NameContains = []string{"solo"}
	schema.Fields.Forms, schema.Fields.MaxValueBytes, schema.Fields.MaxFormBytes = forms, 64, 64
	win, err := CompileFieldWindows(FieldWindow{0, 7, forms, 8}, FieldWindow{34, 4, forms, 16})
	if err != nil {
		t.Fatal(err)
	}
	list, err := contractList(t, schema).WithValueWindows(win)
	if err != nil {
		t.Fatal(err)
	}
	list, err = list.WithValueContains(1<<40, "blue", "green")
	if err != nil {
		t.Fatal(err)
	}
	machine := MustCompileMachine(MachineSpec{Start: "key", States: States{
		"key":   {On("@", "value", Link(1)), On("|", "key", Flush()), Otherwise("", Take(1)), AtEnd(Flush())},
		"value": {On("|", "key", Emit(2)), Otherwise("", Take(2)), AtEnd(Emit(2))},
	}})
	p, err := CompileFlow(FlowSchema{Sources: []FlowSource{{Kind: 1, Plan: machine, Bindings: []FlowPort{{Role: 1, Part: 1, Next: 2, List: list}, {Role: 2, Part: 2}}}}, Bindings: []FlowBinding{{Part: 1, Role: 1}, {Part: 2, Role: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	if p.sources[1].linkedTail == nil {
		t.Fatal("no specialization")
	}
	scalar := *p
	source := *p.sources[1]
	source.kernelCache = nil
	source.linkedTail = nil
	scalar.sources = append([]*flowSource(nil), p.sources...)
	scalar.sources[1] = &source
	var a, b FlowCursor
	var left, right tailProofTrace
	for _, n := range []int{0, 1, 2, 6, 7, 8, 12, 33, 34, 35, 62, 63, 64, 65, 70, 160} {
		for _, tail := range []string{"blue", "green", "\t ", "", "\"", "@22", "\x00", "\xff", "語", "B.c", "%41", "  x\t"} {
			raw := []byte("k@" + strings.Repeat("a", n) + tail + "|k@\"v\"|k@|solo@123|ab@x@@|@free|bare")
			for _, step := range []int{1, 13, 500} {
				left, right = tailProofTrace{}, tailProofTrace{}
				if a.Reset(p, 1, 17, &left) != nil || b.Reset(&scalar, 1, 17, &right) != nil {
					t.Fatal("reset")
				}
				for pos := 0; pos < len(raw); {
					end := min(pos+step, len(raw))
					z, er := a.Feed(raw[pos:end], end == len(raw))
					y, ex := b.Feed(raw[pos:end], end == len(raw))
					if y != z || z != end-pos || er != ex || a.Stats() != b.Stats() || a.Status() != b.Status() {
						t.Fatalf("tail stream %d/%d/%d", n, step, end)
					}
					pos = end
				}
				if len(left.items) == 0 || !reflect.DeepEqual(left, right) {
					t.Fatalf("tail width=%d chunk=%d", n, step)
				}
			}
		}
	}
}
