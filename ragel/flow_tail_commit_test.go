package ragel

import (
	"reflect"
	"strings"
	"testing"
)

func TestListTailLoopProof(t *testing.T) {
	words, err := CompileExactIDs([]string{"one", "two"}, []uint16{11, 12})
	if err != nil {
		t.Fatal(err)
	}
	g, err := contractList(t, contractListSchema()).WithValueDictionary(words)
	if err != nil {
		t.Fatal(err)
	}
	build := func(except string) *FlowPlan {
		edges := []Edge{On("|", "k", Emit(2))}
		if except != "" {
			edges = append(edges, On(except, "q", Take(2)))
		}
		edges = append(edges, Otherwise("", Take(2)), AtEnd(Emit(2)))
		m := MustCompileMachine(MachineSpec{Start: "k", States: States{
			"k": {On("@", "v", Link(1)), On("|", "", Flush()), Otherwise("", Take(1)), AtEnd(Flush())},
			"v": edges,
			"q": {On("|", "k", Emit(2)), Otherwise("v", Take(2)), AtEnd(Emit(2))},
		}})
		p, err := CompileFlow(FlowSchema{Sources: []FlowSource{{Kind: 3, Plan: m, Bindings: []FlowPort{{Role: 1, Next: 2, List: g, Part: 4}, {Role: 2, Part: 5}}}}, Bindings: []FlowBinding{{Part: 4}, {Part: 5}}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, sep := range []string{"", " \t\r\n", "\"", "\" \t\r\n"} {
		p := build(sep)
		machine := p.sources[3].plan
		var proof bool
		for i := range machine.edges {
			proof = proof || machine.edges[i].touchTail
		}
		if proof != (len(sep) == 5) {
			t.Fatalf("exception set %q: proof %t", sep, proof)
		}
		var cur FlowCursor
		data := []byte("a@one|b@TWO|a@two|c@one1234|d@one|x@" + strings.Repeat("a2_", 112) + "  |q@\"abc\"|x@a|a@z")
		run := func(step int) tailProofTrace {
			var z tailProofTrace
			if err := cur.Reset(p, 3, 5, &z); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < len(data); i += step {
				end := min(i+step, len(data))
				if n, err := cur.Feed(data[i:end], end == len(data)); err != nil || n != end-i {
					t.Fatal(n, err)
				}
			}
			return z
		}
		ref := run(1)
		if len(ref.items) != 9 || !ref.items[2].Duplicate || ref.items[0].ValueID != 11 {
			t.Fatalf("invalid reference %d", len(ref.items))
		}
		for _, n := range []int{2, 5, 11, 64, 65, 86, len(data)} {
			if !reflect.DeepEqual(run(n), ref) {
				t.Fatalf("exception set %q at chunk %d", sep, n)
			}
		}
	}
}
