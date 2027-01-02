package morpheme

import (
	"fmt"
	"strings"
	"testing"
)

func TestStatementTailScope(t *testing.T) {
	w := NewWorkspace()
	cfg := DefaultConfig()
	cfg.DeclaredOnly = true
	const body = "width=7; UPDATE items SET field='blue' WHERE code=23--"
	for i := 0; i <= len(body); i++ {
		w.Reset(cfg)
		w.FeedChunk([]byte(body[:i]))
		w.FeedChunk([]byte(body[i:]))
		w.InsertTransportBoundary()
		w.Finish()
		s := w.EffectiveStatementTail()
		if s == nil || !s.Filtered || !s.Named || !s.HeadIs("update") || !s.ModifierIs("set") || !s.FilterIs("where") || s.RawStart != 0 || int(s.RawEnd) != len(body) {
			t.Fatalf("lost final clause at chunk %d", i)
		}
	}
	for _, src := range []string{
		"7; UPDATE items SET field=1 WHERE code=--", "7; UPDATE items SET field=1--",
		"7; UPDATE items SET field='a' WHERE code=2--\nmore",
		"caption 7; DROP TABLE items--", "7; DROP TABLE items",
		"7; DROP TABLE items extra--", "7; DROP TABLE--",
		"7; UPDATE items SET field=1 WHERE 2=3--",
		"7; DROP\nTABLE items--", "7; DROP TABLE items--\n7",
	} {
		w.Scan([]byte(src), cfg)
		if w.EffectiveStatementTail() != nil {
			t.Errorf("unbound %q", src)
		}
	}
	for _, i := range []int{6, 8, 16, 24, 39} {
		w.Reset(cfg)
		w.FeedChunk([]byte(body[:i]))
		w.InsertTransportBoundary()
		w.FeedChunk([]byte(body[i:]))
		w.Finish()
		if w.EffectiveStatementTail() != nil {
			t.Errorf("joined two fields at %d", i)
		}
	}
}

func TestStatementTailRingWrap(t *testing.T) {
	w := NewWorkspace()
	var prefix strings.Builder
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&prefix, "entry%d=%d;", i, i)
	}
	s := prefix.String() + "count=14; DROP TABLE records--"
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte(s))
	w.InsertTransportBoundary()
	w.Finish()
	v := w.EffectiveStatementTail()
	if v == nil || v.Filtered || !v.Named || !v.HeadIs("drop") || !v.ModifierIs("table") || v.HeadIs("dro") || int(v.RawStart) != prefix.Len() || int(v.RawEnd) != len(s) {
		t.Fatal("tail names or bounds lost on wrapping")
	}
	w.Scan([]byte(strings.Repeat("x", len(s))), DefaultConfig())
	if w.EffectiveStatementTail() != nil {
		t.Fatal("stale suffix after reset")
	}
}
