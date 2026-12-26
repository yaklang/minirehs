package morpheme

import (
	"strings"
	"testing"
)

func TestControlDelimitedPredicate(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DeclaredOnly = true
	cfg.Mode = ModeQuery
	w := NewWorkspace()
	for _, op := range []string{"AND", "OR"} {
		for _, gap := range []string{"%81", "%85", "%9d"} {
			s := []byte("6" + gap + op + gap + "9-2=7--")
			for cut := 0; cut <= len(s); cut++ {
				w.Reset(cfg)
				w.FeedChunk(s[:cut])
				w.FeedChunk(s[cut:])
				w.InsertTransportBoundary()
				w.Finish()
				g, ok := w.ControlDelimitedPredicate()
				if !ok || g.Binding.OperandTruth != TruthConstantTrue || g.Binding.OperatorGap&BoundControlChar == 0 || g.Binding.OperandGap&BoundControlChar == 0 || int(g.Head.RawEnd) != len(s)-2 || w.Status&StatusInvalidEncoding == 0 || w.DeclaredTransportOnly() {
					t.Fatalf("gap=%q, split=%d, status=%v, ok=%t", gap, cut, w.Status, ok)
				}
				if a := w.DerivedAtoms()[1]; a.Kind != AtomInvalidEncoding || a.RawStart != 1 || a.RawEnd != 4 {
					t.Fatal("lost invalid atom", a)
				}
			}
		}
	}
	for _, s := range []string{"a%85OR%85b--", "6%85OR%859=9", "6%85OR%209=9--", "6%85OR%859=%FF9--", "6%FFOR%FF9=9--", "6%C2%85OR%C2%859=9--", "6%85OR%859=9--%85", "price%85OR%85stock", "6%85OR%859=9--" + strings.Repeat("z", 200)} {
		w.Scan([]byte(s), cfg)
		if _, ok := w.ControlDelimitedPredicate(); ok {
			t.Errorf("ambiguous alternative should abstain: %q", s)
		}
	}
	w.Reset(cfg)
	w.FeedChunk([]byte("6%85OR"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("%859=9--"))
	w.Finish()
	if _, ok := w.ControlDelimitedPredicate(); ok {
		t.Error("mixed fields")
	}
}
