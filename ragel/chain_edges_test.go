package ragel

import (
	"strings"
	"testing"
)

func TestChainEdgeSubscription(t *testing.T) {
	b := NewBuilder()
	a := b.Chain("last", 0, Step(Alt(b.Lit("k.k"), b.Lit("zz"))))
	c := b.Chain("pair", 0, Step(b.Lit("go")), Gap(12), Step(b.Lit("k.k")))
	spec := ChainEdgeSpec{Tracks: TrackMaskRaw | TrackMaskDecoded, Suffix: []string{"km", ".", "k"}, Before: "xy", After: "xy"}
	plan, err := CompileChainEdges(spec)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := CompileChainEdges(spec)
	spec.Suffix[0] = "!"
	for _, id := range []ChainID{a, c, a} {
		if err := b.ObserveChainEdges(id, plan); err != nil {
			t.Fatal(err)
		}
	}
	if b.ObserveChainEdges(a, other) == nil || b.ObserveChainEdges(203, nil) == nil {
		t.Fatal("accepted incompatible subscription")
	}
	p, e := b.Compile()
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	for _, q := range []*Program{p, p.PureGoView()} {
		w, e := q.NewScratch()
		if e != nil {
			t.Fatal(e)
		}
		defer w.Close()
		for _, n := range []int{0, 24, 65, 255, 512, 2047, 8192} {
			for _, in := range []string{"goxk.ky", "gok.k", "gok.kx", "gok.ky....k.k", "k.kx....zz", "zzx", "xy", "go%78k.ky", "go%78k.k%79", "go%78k.k", "go%78k.kz", "gok.k" + strings.Repeat("~", 128) + "x"} {
				s := strings.Repeat("-", n) + in
				src := []byte(s)
				if _, e = q.ScanStream(src, 0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true, MaxDecodeBytes: 16384}, w); e != nil {
					t.Fatal(e)
				}
				decoded := string(w.NormBytes())
				clear(src)
				clear(w.NormBytes())
				f := w.Actions()
				for _, tr := range []TrackKind{TrackRaw, TrackDecoded} {
					v := s
					if tr == TrackDecoded {
						v = decoded
					}
					for _, id := range []ChainID{a, c} {
						_, end := f.UnfencedSpan(tr, id)
						r, ok := f.ChainEdges(tr, id, plan)
						if _, wrong := f.ChainEdges(tr, id, other); wrong {
							t.Fatal("unbound plan")
						}
						if ok != (f.Chain(tr, id).Unfenced != 0) {
							t.Fatalf("width %d track %d edge availability", len(s), tr)
						}
						if !ok {
							continue
						}
						i := int(end)
						valid := i >= 3 && i <= len(v) && v[i-3:i] == "k.k"
						want := ChainEdgeFacts{Suffix: valid, Before: valid && i > 3 && strings.ContainsRune("xy", rune(v[i-4])), After: valid && i < len(v) && strings.ContainsRune("xy", rune(v[i]))}
						if r != want {
							t.Fatalf("width %d track %d chain %d end %d have %+v want %+v", len(s), tr, id, end, r, want)
						}
					}
				}
			}
		}
	}
}

func TestChainEdgeLimits(t *testing.T) {
	for _, q := range []ChainEdgeSpec{{}, {Tracks: TrackMaskRaw, Suffix: []string{""}}, {Tracks: TrackMaskAll, Suffix: make([]string, 17)}, {Tracks: 32, Suffix: []string{"z"}}} {
		if _, e := CompileChainEdges(q); e == nil {
			t.Fatal("invalid class")
		}
	}
}
