package ragel

import "testing"

func TestGrammarShapeTransitions(t *testing.T) {
	for i := 0; i < 256; i++ {
		for j := 0; j < 256; j++ {
			var oracle ViewFacts
			var prev byte
			var atoms int
			var bounds uint32
			for n, b := range [2]byte{byte(i), byte(j)} {
				got := shapeStep[prev&31][b]
				prev = observeGrammarByte(&oracle, b, n, grammarIdent(b), prev)
				atoms += int(got.add)
				bounds |= got.bound
				if prev != got.kind || atoms != oracle.Atoms || bounds != oracle.Boundaries {
					t.Fatalf("transition %02x %02x step %d", i, j, n)
				}
			}
		}
	}
}
