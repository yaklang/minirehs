package ragel_test

import (
	"bytes"
	"math"
	"math/rand"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestSketchBitsAcrossBackends(t *testing.T) {
	b := ragel.NewBuilder()
	b.RuleFlag(b.Flag("marker"), b.Lit("marker"))
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	for _, p := range []*ragel.Program{prog, prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		rng := rand.New(rand.NewSource(17))
		opts := ragel.StreamOptions{EnableSketch12: true, EnableInlineDecode: true}
		var buf [2048]byte
		for n := 0; n < len(buf); n++ {
			input := buf[:n]
			rng.Read(input)
			if n >= 4 && n%2 == 0 {
				copy(input, "%20")
			}
			if _, err := p.ScanStream(input, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			check := func(track string, src []byte, got [12]float32) {
				want := refNgramSketch12(src)
				for i, x := range want {
					if math.Float32bits(x) != math.Float32bits(got[i]) {
						t.Fatalf("C99=%t %s n=%d gram=%d got=%g want=%g", p.HasC99Kernel(), track, n, i, got[i], x)
					}
				}
			}
			check("raw", input, sc.Stats.RawSketch12)
			if sc.Stats.HasDecoded {
				check("decoded", sc.NormBytes(), sc.Stats.NormSketch12)
			}
		}
	}
}

// Both grams of repeated 'r' contribute with the same sign in bucket 3.
// Beyond this bound float32 additions can round at each step. The short
// tail makes that rounding visible even after L2 normalization.
func TestSketchLongAccumulation(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-megabyte sketch")
	}
	b := ragel.NewBuilder()
	b.RuleFlag(b.Flag("marker"), b.Lit("marker"))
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
	const bound = (1 << 24) / 7
	raw := bytes.Repeat([]byte("r"), bound+32768)
	copy(raw[len(raw)-256:], bytes.Repeat([]byte("blue"), 64))
	for _, n := range []int{bound, bound + 8, len(raw)} {
		if _, err := p.ScanStream(raw[:n], 0, ragel.StreamOptions{EnableSketch12: true}, sc); err != nil {
			t.Fatal(err)
		}
		for i, want := range refNgramSketch12(raw[:n]) {
			if got := sc.Stats.RawSketch12[i]; math.Float32bits(got) != math.Float32bits(want) {
				t.Fatalf("length %d bucket %d got %g want %g", n, i, got, want)
			}
		}
	}
}
