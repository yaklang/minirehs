package ragel

import (
	"bytes"
	"testing"
)

func TestRegionSketchOutput(t *testing.T) {
	b := NewBuilder()
	b.RegisterTrackState("spectrum", true, func() TrackState { return NewSketchBuffer12(768) })
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	data := [][]byte{[]byte("short"), []byte("a%42cd"), []byte("abcd%20efgh"), []byte("end")}
	for _, width := range []int{128, 129, 256, 257, 503, 504, 505, 767, 768, 769, 3063, 3064, 3065} {
		for j := 0; j < 2; j++ {
			x := bytes.Repeat([]byte("aB01klMz"), (width+7)/8)[:width]
			if j != 0 {
				copy(x[1:], "%41")
			}
			data = append(data, x)
		}
	}
	for _, prog := range []*Program{p, p.PureGoView()} {
		opt := StreamOptions{EnableSketch12: true, EnableInlineDecode: true, CollectMorphology: true}
		plan, err := prog.CompileRegionPlan(opt)
		if err != nil {
			t.Fatal(err)
		}
		r, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		type saved struct {
			v    KeptSketch12
			want [12]float32
		}
		var later []saved
		var seen, raw, dec int
		receive := func(o RegionOutput) {
			seen++
			src := data[o.Index()]
			norm := bytes.ReplaceAll(bytes.ReplaceAll(bytes.ReplaceAll(src, []byte("%20"), []byte(" ")), []byte("%42"), []byte("B")), []byte("%41"), []byte("A"))
			decoded := len(norm) != len(src)
			var want [12]float32
			var a sketchAccum
			a.pushSlice(norm)
			a.finish(&want)
			var st StreamStats
			if o.Statistics().Read(&st) == nil {
				t.Fatal("stats")
			}
			d := o.DeferredSketch()
			got := st.RawSketch12
			if decoded {
				got = st.NormSketch12
			}
			if d.Write(&got, decoded) {
				if decoded {
					dec++
				} else {
					raw++
				}
				if len(norm) != d.Width() || d.Write(&got, !decoded) {
					t.Fatal("view")
				}
				var v KeptSketch12
				if vout := d.Keep(&v); vout != (d.Width() <= 504 && d.Packed() || d.Width() <= 128) {
					t.Fatal("capacity")
				} else if vout {
					later = append(later, saved{v, want})
				}
			}
			if got != want {
				t.Fatalf("width=%d decoded=%t deferred=%d", len(src), decoded, d.Width())
			}
		}
		if err := r.BeginOutputs(0, plan, RegionLimits{}, receive); err != nil {
			t.Fatal(err)
		}
		for i, x := range data {
			if err := r.OutputNext(RegionIdentity{Role: 1}, true); err != nil {
				t.Fatal(err)
			}
			if ok, err := r.Push(i, x); err != nil || !ok {
				t.Fatalf("push %d: %v", i, err)
			}
		}
		if _, err := r.Finish(); err != nil || seen != len(data) || dec == 0 || raw == 0 || len(later) == 0 {
			t.Fatalf("seen %d raw %d decoded %d retained %d err %v", seen, raw, dec, len(later), err)
		}
		for i := range later {
			var got [12]float32
			if !later[i].v.Write(&got) || got != later[i].want {
				t.Fatal("retention")
			}
		}
	}
}
