package ragel

import (
	"bytes"
	"testing"
)

func TestStreamAnchorsShareAndIsolate(t *testing.T) {
	any := TrackMaskRaw | TrackMaskDecoded
	spec := []Anchor{
		{Text: "mi", Bit: 0, Mode: PrefixSOI, FoldASCII: true},
		{Text: "Mint ", Bit: 1, Mode: PrefixTrimSOI, FoldASCII: true},
		{Text: "Mint", Bit: 2, Mode: PrefixTrimSOI},
		{Text: "milk", Bit: 0, Mode: PrefixSOI, FoldASCII: true},
	}
	p, e := CompileAnchors(any, spec...)
	if e != nil {
		t.Fatal(e)
	}
	spec[0].Text = "MI"
	alias, e := CompileAnchors(any, spec[2], spec[0], spec[1], spec[3], spec[0])
	if e != nil {
		t.Fatal(e)
	}
	raw, e := CompileAnchors(TrackMaskRaw, Anchor{Text: "%2", Bit: 1, FoldASCII: true})
	if e != nil {
		t.Fatal(e)
	}
	dec, e := CompileAnchors(TrackMaskDecoded, Anchor{Text: "mint", Bit: 2, FoldASCII: true})
	if e != nil {
		t.Fatal(e)
	}
	other, _ := CompileAnchors(any, Anchor{Text: "x"})
	m, e := CompileLiteralMask([]LiteralBit{{Bit: 3, Text: "ice"}})
	if e != nil {
		t.Fatal(e)
	}
	f, e := CompileFollowing([]Following{{Trigger: "**", Expression: "[0-9]", Bit: 1}}, 8)
	if e != nil {
		t.Fatal(e)
	}
	b := NewBuilder()
	b.ObserveMasks(m)
	if e = b.ObserveFollowing(f); e != nil {
		t.Fatal(e)
	}
	for _, q := range []*AnchorPlan{p, raw, dec, p, alias} {
		if e = b.ObserveAnchors(q); e != nil {
			t.Fatal(e)
		}
	}
	if b.numFlags != 64 || len(b.anchors) != 4 || b.anchors[0].shift != 6 || b.anchors[3].shift != 6 {
		t.Fatal("passive facts not shared")
	}
	zero, err := p.CompileHead(PrefixSOI)
	if err != nil {
		t.Fatal(err)
	}
	trimmed, err := p.CompileHead(PrefixTrimSOI)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = raw.CompileHead(PrefixTrimSOI); err == nil {
		t.Fatal("missing mode")
	}
	ordinary := b.Flag("separate")
	if ordinary != 64 {
		t.Fatal(ordinary)
	}
	prog, e := b.Compile()
	if e != nil {
		t.Fatal(e)
	}
	defer prog.Close()
	for _, pr := range []*Program{prog, prog.PureGoView()} {
		sc, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for i := 0; i < 4; i++ {
			for _, s := range []string{"mint ", "MiNt", "Mint ice**9", "  Mint ice", " Mint", "milk", "%20MiNt ice**3", "%4dint ice", "%2A%2A4", "zzz", "MI%6et ice", "Mint\t", "mi", "m", "ice", "**5", " mint tea", "  "} {
				in := []byte(s)
				if _, err = pr.ScanStream(in, 0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); err != nil {
					t.Fatal(err)
				}
				for k, view := range [][]byte{in, sc.NormBytes()} {
					if len(view) == 0 {
						continue
					}
					tr := TrackKind(k)
					x := sc.ProjectLiterals(tr, len(view))
					trim := bytes.TrimLeft(view, " \n\r\t\v\f")
					fold := bytes.ToLower(view)
					want := uint64(0)
					if bytes.HasPrefix(fold, []byte("mi")) {
						want |= 1
					}
					if bytes.HasPrefix(bytes.ToLower(trim), []byte("mint ")) {
						want |= 2
					}
					if bytes.HasPrefix(trim, []byte("Mint")) {
						want |= 4
					}
					if zero.Read(view)|trimmed.Read(trim) != want {
						t.Fatal("anchor head")
					}
					for _, q := range []*AnchorPlan{p, alias} {
						if v, ok := x.Anchors(q); !ok || v != want {
							t.Fatalf("input %q track %d got %v/%d want %d", s, k, ok, v, want)
						}
						if _, ok := x.FoldedOnly().Anchors(q); ok {
							t.Fatal("accepted case-dependent plan on folded view")
						}
					}
					r, rk := x.Anchors(raw)
					d, dk := x.FoldedOnly().Anchors(dec)
					if rk != (k == 0) || dk != (k == 1) || (r == 2) != (rk && bytes.HasPrefix(view, []byte("%2"))) || (d == 4) != (dk && bytes.HasPrefix(fold, []byte("mint"))) {
						t.Fatalf("wrong track on %q kind %d", s, k)
					}
					a, ok := x.Mask(m)
					if !ok || (a[0] == 8) != bytes.Contains(fold, []byte("ice")) {
						t.Fatal("word collision")
					}
					u, ok := x.Following(f)
					if !ok || (u == 2) != bytes.Contains(view, []byte("*")) {
						t.Fatal("following collision")
					}
					if _, ok = x.Anchors(other); ok {
						t.Fatal("unbound plan")
					}
					if got := pr.DecisionFlags(x.track.flags); got != ([FlagWords]uint64{}) {
						t.Fatal("decision bit set by passive observer")
					}
				}
			}
		}
	}
}
func TestAnchorPlanValidation(t *testing.T) {
	for _, q := range []Anchor{{}, {Text: "a", Bit: 64}, {Text: "x", Mode: 2}, {Text: " x", Mode: PrefixTrimSOI}} {
		if _, err := CompileAnchors(TrackMaskAll, q); err == nil {
			t.Fatal("invalid anchor")
		}
	}
	for _, k := range []TrackMask{0, 16} {
		if _, err := CompileAnchors(k, Anchor{Text: "ok"}); err == nil {
			t.Fatal("invalid tracks")
		}
	}
	b := NewBuilder()
	if b.ObserveAnchors(nil) == nil {
		t.Fatal("uninitialized plan")
	}
	b.numFlags = MaxFlags
	p, _ := CompileAnchors(TrackMaskAll, Anchor{Text: "ok", Bit: 63})
	if b.ObserveAnchors(p) == nil || len(b.anchors) != 0 {
		t.Fatal("out of budget")
	}
}
