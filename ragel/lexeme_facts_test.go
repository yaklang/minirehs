package ragel

import (
	"hash/fnv"
	"strings"
	"testing"
)

func labelPlan(t *testing.T) *LexemePlan {
	t.Helper()
	c, err := CompileASCIIClassifier([]string{"(?i:tea)", "Tea", "Tea_12", "Book|Leaf"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileLexemePlan("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_", c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLexemeFactsSplit(t *testing.T) {
	p := labelPlan(t)
	for _, tc := range []struct {
		s       string
		shape   LexemeShape
		classes uint64
	}{
		{"Tea", LexemeUpper | LexemeLower, 3},
		{"TEA", LexemeUpper, 1},
		{"tea", LexemeLower, 1},
		{"Tea_12", LexemeUpper | LexemeLower | LexemeDigit | LexemeUnderscore, 4},
		{"_", LexemeUnderscore, 0},
		{"003", LexemeDigit, 0},
		{"teaTree", LexemeLower | LexemeUpper, 0},
	} {
		b := []byte(tc.s + ":extra")
		raw, fold := fnv.New64a(), fnv.New64a()
		raw.Write([]byte(tc.s))
		fold.Write([]byte(strings.ToLower(tc.s)))
		one := p.StartFacts()
		for _, c := range []byte(tc.s) {
			if !p.Accepts(c) {
				t.Fatal(c)
			}
			one.PushASCII(c)
		}
		if one.Shape != tc.shape || one.Match.Classes() != tc.classes || one.RawHash != raw.Sum64() || one.FoldHash != fold.Sum64() {
			t.Fatalf("%q %+v, classes %d", tc.s, one, one.Match.Classes())
		}
		for split := 0; split <= len(tc.s); split++ {
			pair := p.StartFacts()
			if pair.Extend(b[:split]) != split || pair.Extend(b[split:]) != len(tc.s)-split || pair != one {
				t.Fatalf("split %d for %q changed continuation", split, tc.s)
			}
		}
	}
}

func TestLexemeFactsIndependentSpelling(t *testing.T) {
	p := labelPlan(t)
	prefix := p.StartFacts()
	prefix.Extend([]byte("Te"))
	for _, r := range []rune{' ', '茶', -1, 128} {
		alt := prefix.Match
		alt.Advance(r)
		alt.Advance('a')
		if alt.Classes() != 0 {
			t.Fatal("matched across a separator")
		}
	}
	prefix.PushASCII('a')
	if prefix.Match.Classes() != 3 {
		t.Fatal("a comparison modified the original")
	}
}
