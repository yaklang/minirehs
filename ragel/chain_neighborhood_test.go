package ragel

import (
	"strings"
	"testing"
)

func TestNeighborhoodCommit(t *testing.T) {
	b := NewBuilder()
	id := b.Chain("word", 0, Step(Alt(b.Lit("xy"), b.Lit("mxy"))))
	plan, err := CompileNeighborhood(NeighborhoodSpec{Tracks: TrackMaskRaw | TrackMaskDecoded, MinWidth: 2,
		Before:   []NeighborhoodClass{{"ba", 2, true}, {"b", 1, false}},
		After:    []NeighborhoodClass{{"ab", 2, true}, {"a", 1, false}, {"a+b", 5, false}},
		Leading:  []NeighborhoodClass{{"m", 1, false}},
		Trailing: []NeighborhoodClass{{"yx", 2, false}},
		First:    []NeighborhoodClass{{"a", 1, false}}, Last: []NeighborhoodClass{{"b", 1, false}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = b.ObserveNeighborhood(id, plan); err != nil {
		t.Fatal(err)
	}
	if err = b.ObserveNeighborhood(id, plan); err != nil {
		t.Fatal(err)
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, q := range []*Program{p, p.PureGoView()} {
		w, err := q.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		for _, r := range []struct {
			s    string
			tr   TrackKind
			want NeighborhoodFacts
			ok   bool
		}{
			{"abxyab", 0, NeighborhoodFacts{Before: 3, After: 7, Trailing: 1, First: 1, Last: 1}, true},
			{"mxyab", 0, NeighborhoodFacts{Leading: 1, After: 7, Trailing: 1, Last: 1}, true},
			{"a%62mxy%61b", 1, NeighborhoodFacts{Before: 3, After: 7, Leading: 1, Trailing: 1, First: 1, Last: 1}, true},
			{"abxyabc", 0, NeighborhoodFacts{Before: 3, After: 6, Trailing: 1, First: 1}, true},
			{"abxyxyab", 0, NeighborhoodFacts{}, false}, {"ab", 0, NeighborhoodFacts{}, false},
			{"xy", 0, NeighborhoodFacts{Trailing: 1}, true}, {"aabxyab", 0, NeighborhoodFacts{Before: 2, After: 7, First: 1, Last: 1, Trailing: 1}, true},
			{"abxyaaaaab", 0, NeighborhoodFacts{Before: 3, After: 2, First: 1, Last: 1, Trailing: 1}, true},
			{strings.Repeat("-", 512) + "abmxyab", 0, NeighborhoodFacts{Before: 2, After: 7, Leading: 1, Trailing: 1, Last: 1}, true},
		} {
			for _, active := range []bool{true, false} {
				raw := []byte(r.s)
				if _, e := q.ScanStream(raw, 0, StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 2048, CollectChainPositions: active}, w); e != nil {
					t.Fatal(e)
				}
				a := w.Actions()
				clear(raw)
				clear(w.NormBytes())
				got, ok := a.Neighborhood(r.tr, id, plan)
				if ok != (active && r.ok) || ok && got != r.want {
					t.Fatalf("width %d channel %d enabled %v got %+v %v want %+v %v", len(r.s), r.tr, active, got, ok, r.want, r.ok)
				}
			}
		}
	}
}
