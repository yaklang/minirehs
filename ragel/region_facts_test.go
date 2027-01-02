package ragel

import (
	"slices"
	"testing"
)

func TestRegionDemandRouting(t *testing.T) {
	b := NewBuilder()
	b.ObserveLiterals(LiteralBit{0, "mint"})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, prog := range []*Program{p, p.PureGoView()} {
		r, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		src := []byte("mi%6Et")
		var got []int
		fn := func(o RegionOutput) RegionDemand {
			got = append(got, o.Index())
			facts := o.Facts()
			raw, ok := facts.Profile(TrackRaw)
			if !ok || raw.Width != 6 || !raw.UTF8 || raw.Digits != 1 || raw.Mask[0]&(1<<'%') == 0 {
				t.Fatal("raw counters", raw)
			}
			dec, ok := facts.Profile(TrackDecoded)
			if !ok || dec.Width != 4 || dec.Letters != 4 || !dec.UTF8 || dec.Mask[0]&(1<<'%') != 0 {
				t.Fatal("derived counters", dec)
			}
			if _, ok := facts.Profile(TrackBase64); ok {
				t.Fatal("unrequested stats")
			}
			if x, ok := facts.Transforms(); !ok || !x.Decoded || x.PercentSigns != 1 || x.URLBytes != 3 {
				t.Fatal("decoding status", x)
			}
			acts := o.Actions()
			if both, lost, gained, ok := acts.CategoryDelta(TrackRaw, TrackDecoded); !ok || both > both+lost+gained {
				t.Fatal("category delta")
			}
			if o.Index()%2 == 1 {
				return RegionResolved
			}
			return RegionPending
		}
		for _, mode := range []string{"plain", "shared", "arena"} {
			got = got[:0]
			if r.ResolveOutputs(fn) == nil {
				t.Fatal("not started")
			}
			err = r.Begin(0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, RegionLimits{MaxRegions: 4}, func(i int, _ []byte, _ *Scratch) {
				if i == 1 || i == 4 {
					t.Fatal("resolved or exclusive field reached raw callback")
				}
				got = append(got, -i)
			})
			if err != nil || r.ResolveOutputs(nil) == nil || r.ResolveOutputs(fn) != nil || r.ResolveOutputs(fn) == nil {
				t.Fatal("resolver binding")
			}
			if mode == "shared" && !r.ReuseEqualRegions() {
				t.Fatal("share")
			}
			if mode == "arena" && !r.EnableArena() {
				t.Fatal("arena")
			}
			for i := 1; i <= 5; i++ {
				if i != 3 && r.OutputNext(RegionIdentity{RawStart: 8 * i}, i == 4) != nil {
					t.Fatal("routing")
				}
				if ok, err := r.Push(i, src); err != nil || ok != (i <= 4) {
					t.Fatal("budget", i, err)
				}
			}
			if _, err := r.Finish(); err != nil || !slices.Equal(got, []int{1, 2, -2, -3, 4}) {
				t.Fatalf("%s route %v %v", mode, got, err)
			}
		}
	}
}

func TestRegionRemappedClasses(t *testing.T) {
	c, err := CompileASCIIClassifier([]string{"a", "apple", "apple|tea"}, 25)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.WithOutputs(1, 2); err == nil {
		t.Fatal("incomplete")
	}
	terms := []uint64{1 << 48, 1, 3}
	q, err := c.WithOutputs(terms...)
	if err != nil {
		t.Fatal(err)
	}
	clear(terms)
	if c.Classify([]byte("apple")) != 6 || q.Classify([]byte("apple")) != 3 || q.Classify([]byte("tea")) != 3 || q.Classify([]byte("toast")) != 0 {
		t.Fatal("class mapping")
	}
	p, err := CompileFieldWindows(FieldWindow{Width: 5, Classifier: q})
	if err != nil {
		t.Fatal(err)
	}
	if p.Classify([]byte("apples")) != 1<<48|3 {
		t.Fatal("prefix mapping")
	}
}
