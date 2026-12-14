package ragel_test

import (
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
