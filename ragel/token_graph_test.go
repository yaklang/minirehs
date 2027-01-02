package ragel

import (
	"strings"
	"testing"
)

func TestTokenGraphCommit(t *testing.T) {
	c, err := CompileASCIIClassifier([]string{"[a-z]+", "red|blue", "[0-9]+"}, 40)
	if err != nil {
		t.Fatal(err)
	}
	w, err := CompileLexemePlan("abcdefghijklmnopqrstuvwxyz0123456789", c)
	if err != nil {
		t.Fatal(err)
	}
	spec := TokenGraphSpec{Lexemes: w, Space: " ", MaxBytes: 96, MaxWord: 5, Nodes: []TokenNode{
		{Name: "name", Edges: []TokenEdge{{Any: 1, Except: 2, To: "key"}}},
		{Name: "key", Result: 1, Edges: []TokenEdge{{On: ",", To: "name"}, {On: ":", To: "value", Mark: true}}},
		{Name: "value", Edges: []TokenEdge{{Any: 2 | 4, To: "done"}}},
		{Name: "done", Result: 2},
	}}
	g, e := CompileTokenGraph(spec)
	if e != nil {
		t.Fatal(e)
	}
	spec.Nodes[1].Edges[1].On = ";"
	b := NewBuilder()
	token := b.Reg("record")
	n := b.ObservationReg("width")
	if e = b.OnTokenPrefix("rows", g, PrefixTrimSOI, TrackMaskRaw|TrackMaskDecoded, true, token, &n, "row "); e != nil {
		t.Fatal(e)
	}
	p, e := b.Compile()
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	for _, q := range []*Program{p, p.PureGoView()} {
		sc, e := q.NewScratch()
		if e != nil {
			t.Fatal(e)
		}
		defer sc.Close()
		for _, v := range []struct {
			s       string
			track   TrackKind
			code, n int32
		}{
			{"row abc:42", TrackRaw, 2, 2}, {"row abc", TrackRaw, 1, 0}, {"row red", TrackRaw, 0, 0}, {"row blue:2", TrackRaw, 0, 0},
			{"\tRoW a, b, c: blue  ", TrackRaw, 2, 7}, {"row abc;", TrackRaw, 0, 0}, {"row abc 5", TrackRaw, 0, 0}, {"row abcdef", TrackRaw, 0, 0},
			{"row abc:5 x", TrackRaw, 0, 0}, {"row abc:", TrackRaw, 0, 0}, {"row abc, ", TrackRaw, 0, 0},
			{"row%20abc:23", TrackDecoded, 2, 2}, {"row%20abc:%32%33", TrackDecoded, 2, 0}, {"row%20abc%3a23", TrackDecoded, 2, 0},
			{"row%20abc:blue", TrackDecoded, 2, 4}, {"row abcdef:1", TrackRaw, 0, 0}, {"row a:" + strings.Repeat(" ", 89) + "2", TrackRaw, 2, 90},
			{"row a:" + strings.Repeat(" ", 90) + "2", TrackRaw, 0, 0}, {"row abc:23", TrackRaw, 2, 2},
		} {
			raw := []byte(v.s)
			if _, e := q.ScanStream(raw, 0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true, MaxDecodeBytes: 512}, sc); e != nil {
				t.Fatal(e)
			}
			a := sc.Actions()
			clear(raw)
			clear(sc.NormBytes())
			if x, k := a.Register(v.track, token), a.Register(v.track, n); x != v.code || k != v.n {
				t.Errorf("track %d length %d got %d/%d want %d/%d", v.track, len(v.s), x, k, v.code, v.n)
			}
		}
	}
}

func TestTokenGraphCompileFailures(t *testing.T) {
	c, _ := CompileASCIIClassifier([]string{"a+", "b+"}, 10)
	w, _ := CompileLexemePlan("ab", c)
	spec := TokenGraphSpec{Lexemes: w, Space: " ", MaxBytes: 12, MaxWord: 6, Nodes: []TokenNode{{Name: "start", Result: 5}}}
	for _, edge := range []TokenEdge{{On: "a", To: "start"}, {On: " ", To: "start"}, {Any: 1, To: "other"}, {On: ".", Any: 1, To: "start"}, {To: "start"}, {Any: 2, To: "start", Mark: true}, {On: "=", Except: 2, To: "start"}} {
		spec.Nodes[0].Edges = []TokenEdge{edge}
		if _, e := CompileTokenGraph(spec); e == nil {
			t.Fatalf("accepted invalid transition %+v", edge)
		}
	}
	if _, err := CompileTokenGraph(TokenGraphSpec{}); err == nil {
		t.Fatal("missing start state")
	}
}
