package morpheme

import (
	"net/url"
	"testing"
)

func TestCompleteRoot(t *testing.T) {
	w := NewWorkspace()
	for _, x := range []struct {
		body, suffix string
		kind         CompositeKind
	}{
		{"worker.next(1)", "", CompFunctionCall},
		{"worker.next(1)", ";", CompFunctionCall},
		{"worker.next(build(1))", ";", CompFunctionCall},
		{"<panel title=\"notes\">", "", CompElementStart},
		{"<panel title=\"notes\">", "</panel>", CompElementStart},
	} {
		for _, mode := range []InputMode{ModePayload, ModeQuery} {
			cfg := DefaultConfig()
			cfg.Mode, cfg.DeclaredOnly = mode, mode == ModeQuery
			body, suffix := x.body, x.suffix
			if cfg.DeclaredOnly {
				body, suffix = url.QueryEscape(body), url.QueryEscape(suffix)
			}
			raw := []byte(body + suffix)
			for i := 0; i <= len(raw); i++ {
				w.Reset(cfg)
				w.FeedChunk(raw[:i])
				w.FeedChunk(raw[i:])
				if cfg.DeclaredOnly {
					w.InsertTransportBoundary()
				}
				w.Finish()
				if c, ok := w.CompleteRoot(); !ok || c.Kind != x.kind || c.RawStart != 0 || int(c.RawEnd) != len(body) {
					t.Fatalf("mode %d split %d on %q got %v %d [%d,%d)", mode, i, x.body, ok, c.Kind, c.RawStart, c.RawEnd)
				}
			}
		}
	}
}

func TestCompleteRootCannotBorrow(t *testing.T) {
	w := NewWorkspace()
	for _, text := range []string{
		"next(1); done(2)", "next(1", "next(1);;", "note: next(1)", "next(1) suffix",
		"next(1) + done(2)", "next(1)\x00", "next(1) // note", "next(1,)", "next(,1)", "next(1,,2)", "next((1)",
		"<panel title='note'></other>", "<panel></panel><panel></panel>", "<panel>text</panel>",
		"<panel> </panel>", "before <panel>", "<panel", "panel>", "```\nnext(1)\n```",
	} {
		w.Scan([]byte(text), DefaultConfig())
		if _, ok := w.CompleteRoot(); ok {
			t.Errorf("unowned or partial root for %q", text)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("first(1)"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("second(2)"))
	w.Finish()
	if _, ok := w.CompleteRoot(); ok {
		t.Error("crossed transport boundary")
	}
}
