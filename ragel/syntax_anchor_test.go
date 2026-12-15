package ragel

import "testing"

func TestSQLWordAnchors(t *testing.T) {
	for _, dict := range [...]map[uint64]byte{sqlWords, sqlRoles, sqlDefinitions} {
		for k := range dict {
			if !sqlWordAnchor(k) {
				t.Fatalf("unreachable SQL entry %x", k)
			}
		}
	}
	for _, name := range []string{"if", "temporary", "table", "temp", "view", "full", "natural", "using", "over", "within", "filter", "ignore", "respect", "collate"} {
		if !sqlWordAnchor(wordKey(name)) {
			t.Fatalf("unreachable contextual word %q", name)
		}
	}
	var misses, collisions int
	for i := uint64(1); i <= 2048; i++ {
		k := lexWord | lexNumber | i // opaque identifiers cannot match keywords
		tok := syntaxToken{key: k, from: 5, to: 18}
		if sqlWordAnchor(k) {
			collisions++
		} else {
			misses++
		}
		var direct, full SyntaxState
		direct.sql.step(&direct, tok)
		full.sql.keyword(&full, tok, tok.folded())
		if direct.syntaxProgress != full.syntaxProgress {
			t.Fatalf("identifier %d changed the event stream", i)
		}
	}
	if misses == 0 || collisions == 0 {
		t.Fatal("expected direct operands and conservative collisions")
	}
}

func TestCSSUnanchoredTokensPreservePrefix(t *testing.T) {
	keys := []uint64{wordKey("tone"), lexWord | lexNumber, lexWord | lexIdentifier}
	for k := uint64(0); k < 256; k++ {
		if !styleAnchor(k) {
			keys = append(keys, k)
		}
	}
	for _, key := range keys {
		for _, start := range []uint32{0, 5, 6} {
			var a, b SyntaxState
			if start != 0 {
				a.css.step(&a, syntaxToken{key: wordKey("color"), to: 5})
				b.css = a.css
			}
			// An active top-level selector uses the full parser. On a
			// non-anchor the state changes must be the same either way.
			b.css.active = true
			token := syntaxToken{key: key, from: start, to: start + 1}
			a.css.step(&a, token)
			b.css.step(&b, token)
			b.css.active = false
			if a.syntaxProgress != b.syntaxProgress {
				t.Fatalf("prefix differs at %d for key %x", start, key)
			}
		}
	}
}
