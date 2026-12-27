package ragel

import (
	"bytes"
	"testing"
)

func sampleOctets(t *testing.T) *OctetPlan {
	d, e := CompileEscapePlan(EscapeOptions{Hex8: "xX", Hex16: "uU", ByteOnly: true, KeepUnknown: true, Codes: []EscapeCode{{Code: '\\', Value: '\\'}}})
	if e != nil {
		t.Fatal(e)
	}
	m, e := CompileLiteralMask([]LiteralBit{{0, "blue"}, {1, "red"}, {2, "abc"}})
	if e != nil {
		t.Fatal(e)
	}
	o, e := CompileOctetPlan(OctetSpec{Decoder: d, Window: 8, Terms: m, Repeat: "\\", Head: []OctetClass{{0, "Bb", 4}, {1, "lL", 8}}})
	if e != nil {
		t.Fatal(e)
	}
	return o
}

func TestOctetSubscription(t *testing.T) {
	p := sampleOctets(t)
	data := []byte("b\\x4cuE\\u0041bC+Red")
	for i := 0; i <= 20; i++ {
		var c OctetCursor
		if !c.Subscribe(p) {
			t.Fatal("no subscription")
		}
		if _, ok := c.Facts(p); ok {
			t.Fatal("no input yet")
		}
		var dst [32]byte
		out, ok := c.Prefix(p.decoder, dst[:i], data)
		if !ok {
			t.Fatal("read")
		}
		if _, known := c.Facts(p); known != (len(out) >= p.window) {
			t.Fatal("incomplete", i)
		}
		for _, n := range []int{8, 29, 6, 8, 32} {
			c.Prefix(p.decoder, dst[:n], data)
			f, ok := c.Facts(p)
			if !ok || f.Bits[0] != 5 || f.Width != 8 || f.Input != 16 || f.Head != 12 || !f.Clipped || f.Repeat {
				t.Fatalf("short facts lost after %d -> %d, %+v", i, n, f)
			}
		}
		if r, w := c.Progress(); r != len(data) || w != 11 {
			t.Fatal("not a continuation", r, w)
		}
	}
	var c OctetCursor
	c.Prefix(p.decoder, make([]byte, 12), data)
	if c.Subscribe(p) {
		t.Fatal("late re-read")
	}
}

func TestRegionOctets(t *testing.T) {
	p := sampleOctets(t)
	b := NewBuilder()
	b.ObserveLiterals(LiteralBit{0, "blue"})
	b.ObserveOctets(p, OctetGate{Min: 3, Max: 60, Required: "\\", Alternatives: []string{"bl", "red"}, ExcludeFirst: "."})
	prog, e := b.Compile()
	if e != nil {
		t.Fatal(e)
	}
	defer prog.Close()
	for _, pr := range []*Program{prog, prog.PureGoView()} {
		r, e := pr.NewRegionScanner()
		if e != nil {
			t.Fatal(e)
		}
		data := []byte("bL\\\\x75e.abcdef")
		var shared *octetDelivery
		ref := func(o RegionOutput) {
			x := o.Literals(TrackRaw)
			f, n, ok := x.Octets(p)
			if !ok {
				t.Fatal("missing projection", o.Index())
			}
			if o.Index() == 4 || o.Index() == 5 {
				if n != 0 {
					t.Fatal("inactive", o.Index())
				}
				return
			}
			if n != 2 || f.Bits[0] != 1 || !f.Clipped || f.Head != 12 {
				t.Fatalf("bad second view %d %+v", n, f)
			}
			if o.Index() == 1 {
				shared = x.track.octets
			}
			if o.Index() == 2 && shared != x.track.octets {
				t.Fatal("did not share physical result")
			}
		}
		err := r.Begin(0, StreamOptions{CollectMorphology: true, EnableInlineDecode: true}, RegionLimits{}, func(i int, raw []byte, sc *Scratch) {
			if i > 2 {
				return
			}
			var c OctetCursor
			var dst [30]byte
			if !sc.ContinueOctets(TrackRaw, p, 1, len(raw), &c, dst[:]) {
				t.Fatal("handoff")
			}
			before, _ := c.Progress()
			v, ok := c.Prefix(p.decoder, dst[:], raw)
			if !ok || before != 9 || !bytes.Equal(v, []byte("bL\\x75e.abcdef")) {
				t.Fatal("prefix", before, len(v))
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		if r.SelectOutputs(ref) != nil || !r.ReuseEqualRegions() {
			t.Fatal("receiver")
		}
		for i, v := range [][]byte{data, data, append([]byte("  "), data...), []byte("plain"), []byte(".bL\\ue")} {
			if err = r.OutputNext(RegionIdentity{}, false); err != nil {
				t.Fatal(err)
			}
			if _, err = r.Push(i+1, v); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = r.Finish(); err != nil {
			t.Fatal(err)
		}
		if shared == nil || shared.layers != 0 || shared.next != nil || shared.retained || !bytes.Equal(shared.storage, make([]byte, len(shared.storage))) {
			t.Fatal("retained octets")
		}
		r.Close()
	}
}
