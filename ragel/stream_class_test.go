package ragel

import (
	"regexp"
	"testing"

	"github.com/yaklang/minirehs"
)

func TestFoldedClassPositions(t *testing.T) {
	// Each negation contains multiple small ranges with case partners
	// elsewhere in the same class. Re-expansion used to exceed 512 positions.
	const pattern = `[^a-z0-9_]unit[^a-z0-9_]`
	gp, _, ok := compileGlushkovPattern(pattern, minirehs.FlagCaseless, 0)
	if !ok || gp.nword > 2 {
		t.Fatalf("folded class exploded: ok=%v npos=%d", ok, gp.npos)
	}
	b := NewBuilder()
	match := b.Flag("whole")
	b.RuleFlag(match, b.Re(pattern, minirehs.FlagCaseless))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	re := regexp.MustCompile("(?i)" + pattern)
	for _, engine := range []*Program{p, p.PureGoView()} {
		s, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		for _, r := range []rune{'0', 'a', 'G', 'Z', '_', ' ', '\u007f', '\u0080', 'ß', 'ſ', 'Σ', 'K', '语', '😀', '\U0010ffff'} {
			for _, input := range []string{string(r) + "uNiT.", "!unit" + string(r)} {
				if _, err := engine.ScanStream([]byte(input), 0, StreamOptions{}, s); err != nil {
					t.Fatal(err)
				}
				if got, want := s.HasFlag(match), re.MatchString(input); got != want {
					t.Fatalf("%q got %v, want %v", input, got, want)
				}
			}
		}
	}
}
