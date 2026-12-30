package ragel

import (
	"reflect"
	"strings"
	"testing"
)

// The independently declared list reader is the oracle for committed
// membership. A generator may split the same field on every byte.
func TestFlowKeyProjectionOwnership(t *testing.T) {
	schema := contractListSchema()
	schema.Fields.NameContains = []string{"alpha", "shape"}
	g := contractList(t, schema)
	machine := MustCompileMachine(MachineSpec{Start: "head", States: States{
		"head": {On("@", "item", Link(1)), On("|", "head", Flush()), Otherwise("", Take(1)), AtEnd(Flush())},
		"item": {On("|", "head", Emit(2)), Otherwise("", Take(2)), AtEnd(Emit(2))},
	}})
	var cur FlowCursor
	var got tailProofTrace
	compile := func(size int) *FlowPlan {
		p, err := CompileFlow(FlowSchema{Sources: []FlowSource{{Kind: 1, Plan: machine, MaxNameBytes: size, Bindings: []FlowPort{{Role: 1, Part: 1, Next: 2, List: g}, {Role: 2, Part: 2}}}}, Bindings: []FlowBinding{{Part: 1, Role: 1}, {Part: 2, Role: 2}}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	play := func(p *FlowPlan, in []byte, step int) {
		got = tailProofTrace{}
		if err := cur.Reset(p, 1, 0, &got); err != nil {
			t.Fatal(err)
		}
		for pos := 0; pos < len(in); {
			end := min(len(in), pos+step)
			n, err := cur.Feed(in[pos:end], end == len(in))
			if err != nil || n != end-pos {
				t.Fatalf("position %d width %d err %v", pos, n, err)
			}
			pos = end
		}
		if !cur.Done() {
			t.Fatal("not finished")
		}
	}
	p := compile(1024)
	for _, input := range []string{"alpha@one|beta@two|alpha@three", "alpha@|shape@a@b|alpha@x", "word|w@1|w@2|Shape@", "A@x|a@y|B@%20one|A@z", "shape .id@2|alpha@a\t |aB@9", strings.Repeat("Z", 65) + "@long|x@t|" + strings.Repeat("Z", 65) + "@short", "p\x00q@a|p\x00q@b|z@w", "word@x|free|x@|z@tail", "shape@%7b%22l%22%7d|aa@bbb|last@x"} {
		raw := []byte(input)
		var ledger ListNameStore
		ledger.Reset(make([]byte, 1024))
		ref := g.Reader(&ledger)
		var want []ListEvent
		for pos := 0; pos < len(raw); {
			var item ListEvent
			n, ok := ref.Next(raw[pos:], true, false, &item)
			if n <= 0 {
				t.Fatal("list stalled")
			}
			if ok {
				want = append(want, item)
			}
			pos += n
		}
		for _, width := range []int{len(input), 1, 2, 3, 8, 31, 64} {
			play(p, raw, width)
			if !reflect.DeepEqual(got.items, want) {
				t.Fatalf("item mismatch size=%d width=%d", len(input), width)
			}
		}
	}
	for _, size := range []int{4, 5, 6, 9, 10, 11, 16, 32} {
		small := compile(size)
		data := []byte("alpha@x|beta@y|alpha@z|gamma@a|beta@b")
		for _, width := range []int{1, 7, len(data)} {
			play(small, data, width)
			if len(got.items) != 5 || got.items[0].Duplicate || got.items[2].Duplicate != (size >= 5) || got.items[4].Duplicate != (size == 4 || size >= 9) {
				t.Fatalf("ledger capacity=%d width=%d", size, width)
			}
			play(small, []byte("alpha@next"), width)
			if len(got.items) != 1 || got.items[0].Duplicate {
				t.Fatal("stale ledger")
			}
		}
	}
}
