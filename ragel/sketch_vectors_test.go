package ragel

import "testing"

// Exercise every byte value in each lane, unaligned loads, the scalar tail,
// and preservation of rolling history across multiple C calls.
func TestSketchVectorBoundaries(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("paper"), b.LitI("paper"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	opts := StreamOptions{EnableSketch12: true, CollectMorphology: true}
	buf := make([]byte, 2*6144+32)
	for off := 0; off < 16; off++ {
		for i := range buf {
			buf[i] = byte(i * 97)
		}
		for _, base := range []int{64, 256, 4080, 6128, 6144, 12288} {
			for tail := 0; tail < 16; tail++ {
				data := buf[off : off+base+tail]
				var ref sketchAccum
				for _, c := range data {
					ref.push(c)
				}
				var want [12]float32
				ref.finish(&want)
				if _, err := p.ScanStream(data, 0, opts, sc); err != nil {
					t.Fatal(err)
				}
				if got := sc.Stats.RawSketch12; got != want {
					t.Fatalf("offset=%d n=%d got %v, want %v", off, len(data), got, want)
				}
			}
		}
	}
}
