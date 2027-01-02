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

// Exercise all byte values, including a valid NUL and rejected letters.
// Derive the expected spelling without using the plan's classification table.
func TestLexemeSpellingAlphabet(t *testing.T) {
	const alphabet = "\x00Tea_12Z!a"
	p, err := CompileLexemePlan(alphabet, labelPlan(t).class)
	if err != nil {
		t.Fatal(err)
	}
	q, err := CompileLexemeProjection(p, 3)
	if err != nil {
		t.Fatal(err)
	}
	var storage LexemeBuffer
	for i := 0; i < 256; i++ {
		c, fold := byte(i), byte(i)
		var shape LexemeShape
		switch {
		case 'A' <= c && c <= 'Z':
			shape, fold = LexemeUpper, c+32
		case 'a' <= c && c <= 'z':
			shape = LexemeLower
		case '0' <= c && c <= '9':
			shape = LexemeDigit
		case c == '_':
			shape = LexemeUnderscore
		}
		accepted := strings.IndexByte(alphabet, c) >= 0
		x := p.StartFacts()
		if p.Accepts(c) != accepted || x.PushASCII(c) != fold || x.Shape != shape ||
			x.RawHash != (lexemeOffset64^uint64(c))*lexemePrime64 ||
			x.FoldHash != (lexemeOffset64^uint64(fold))*lexemePrime64 {
			t.Fatalf("incorrect byte facts at %d", i)
		}
		src := []byte{c, 'T', 'e', 'a', '_', '1', '2', ' '}
		x = p.StartFacts()
		n := x.Extend(src)
		field := q.Begin(src, 37, RunIndex{}, &storage, nil)
		size, classes, h := field.Word(37)
		if !accepted {
			if size != 0 || n != 0 || x != p.StartFacts() || field.HasSpans() {
				t.Fatalf("crossed separator %d", i)
			}
			continue
		}
		cur := field.Cursor(src, 37)
		var y LexemeFacts
		raw, folded, fingerprint := fnv.New64a(), fnv.New64a(), fnv.New32a()
		raw.Write(src[:7])
		folded.Write([]byte{fold, 't', 'e', 'a', '_', '1', '2'})
		fingerprint.Write(src[:7])
		if n != 7 || size != 7 || cur.Word(&y, 37, 37, 7) != 7 || x != y ||
			classes != p.class.Classify(src[:7]) || y.Match.Classes() != classes ||
			raw.Sum64() != y.RawHash || folded.Sum64() != y.FoldHash || h != fingerprint.Sum32() {
			t.Fatalf("incorrect continuation at %d", i)
		}
	}
}
