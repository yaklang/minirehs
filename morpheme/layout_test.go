package morpheme

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestLayoutSpelling(t *testing.T) {
	w := NewWorkspace()
	for _, mode := range []InputMode{ModePayload, ModeForm, ModeJSON, ModeQuery} {
		cfg := DefaultConfig()
		cfg.Mode, cfg.DeclaredOnly = mode, mode != ModePayload
		s := "  Size = 25M\r\n<label key=\"A_b\" path=\"item.ext\" />\n"
		switch mode {
		case ModeForm, ModeQuery:
			s = url.QueryEscape(s)
		case ModeJSON:
			b, _ := json.Marshal(s)
			s = string(b[1 : len(b)-1])
		}
		input := []byte(s)
		for j := 0; j <= len(s); j++ {
			w.Reset(cfg)
			w.ObserveColumns()
			w.ObserveLayout()
			w.FeedChunk(input[:j])
			w.FeedChunk(input[j:])
			if cfg.DeclaredOnly {
				w.InsertTransportBoundary()
			}
			w.Finish()
			r := w.CompleteLayout()
			if r.Len() != 13 || !r.Is(0, "Size") || !r.Word(0) || r.Is(-1, "") || r.Is(0, "size") || r.Word(1) ||
				!r.PositiveInteger(2) || !r.Joined(3) || r.Joined(4) || !r.NewLine(4) || r.NewLine(5) ||
				!r.QuotedWord(8, "") || !r.QuotedWord(11, ".ext") || r.QuotedWord(11, "") || r.QuotedWord(11, "item.ext") || !r.Is(12, "/>") {
				t.Fatalf("mode %d cut %d, status %v, layout %d, terms %+v", mode, j, w.Status, r.Len(), w.EffectiveAtomsForCheck())
			}
			if j > 0 && j < len(s) {
				w.Reset(cfg)
				w.ObserveLayout()
				w.FeedChunk(input[:j])
				w.InsertTransportBoundary()
				w.FeedChunk(input[j:])
				w.Finish()
				if w.CompleteLayout().Len() != 0 {
					t.Fatal("crossed fields")
				}
			}
		}
	}
}

func TestLayoutCoverage(t *testing.T) {
	w := NewWorkspace()
	for _, s := range []string{"a\rb", "a\x00", "a\r", "a\xff", "a/**/b", "a /* note */", "x \"unfinished", "~~~\nx\n~~~", strings.Repeat("q ", MaxRetainedAtoms+2)} {
		w.Reset(DefaultConfig())
		w.ObserveLayout()
		w.FeedChunk([]byte(s))
		w.Finish()
		if w.CompleteLayout().Len() != 0 {
			t.Errorf("admitted %q", s)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("v"))
	w.ObserveLayout()
	w.Finish()
	if w.CompleteLayout().Len() != 0 {
		t.Error("late observation")
	}
}
