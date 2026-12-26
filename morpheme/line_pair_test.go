package morpheme

import (
	"net/url"
	"testing"
)

func TestEscapedLinePair(t *testing.T) {
	const line = "alpha%0D%0Abeta:%20gamma%0d%0a"
	w := NewWorkspace()
	for _, tc := range []struct {
		mode  InputMode
		s     string
		outer bool
	}{
		{ModePayload, line, false}, {ModeJSON, line, false}, {ModeHTTPField, line, false},
		{ModeQuery, url.QueryEscape(line), false}, {ModeForm, url.QueryEscape(line), false},
		{ModeQuery, line, true}, {ModeForm, line, true},
	} {
		cfg := DefaultConfig()
		cfg.Mode, cfg.DeclaredOnly = tc.mode, tc.mode != ModePayload
		feed := func() {
			w.Reset(cfg)
			w.ObserveEscapedLinePair()
			for j := 0; j < len(tc.s); j++ {
				w.FeedChunk([]byte(tc.s[j : j+1]))
			}
			if cfg.DeclaredOnly {
				w.InsertTransportBoundary()
			}
			w.Finish()
		}
		feed()
		p := w.CompleteEscapedLinePair()
		if p == nil || !p.First.WordIs(0, "alpha") || !p.Second.WordIs(0, "beta") || !p.Second.WordIs(2, "gamma") ||
			p.Second.Punct(1) != ':' || p.Second.Joined(2) || p.BreakStart != 5 || p.BreakEnd <= p.BreakStart ||
			int(p.RawEnd) != len(tc.s) || !p.Terminated || p.Outer != tc.outer {
			t.Errorf("mode %d, outer %v, status %v, found %t", tc.mode, tc.outer, w.Status, p != nil)
		}
		if _, ok := w.CompleteEscapedBinding(); ok {
			t.Error("pair exposed an assignment")
		}
		if n := testing.AllocsPerRun(10, feed); n != 0 {
			t.Errorf("steady-state %v allocations", n)
		}
	}
}

func TestEscapedLinePairBoundaries(t *testing.T) {
	w := NewWorkspace()
	cfg := DefaultConfig()
	for _, text := range []string{
		"alpha\r\nbeta", "alpha%0Abeta", "alpha%0Dbeta", "alpha%0D\nbeta",
		"alpha%250D%250Abeta", "alpha%0D%0A", "alpha%0D%0Abeta%0d%0agamma",
		"alpha%0D%0A%0D%0Abeta", "alpha%0D%0A beta", "alpha%0D%0Abeta%0D",
		"alpha%0D%0Abeta%", "alpha%0D%0Abeta%00", "alpha%0D%0Abeta%20", "%0d%0abeta",
	} {
		w.Reset(cfg)
		w.ObserveEscapedLinePair()
		w.FeedChunk([]byte(text))
		w.Finish()
		if p := w.CompleteEscapedLinePair(); p != nil {
			t.Errorf("bad record %q", text)
		}
	}
	const v = "alpha%0d%0abeta"
	for cut := 0; cut < len(v); cut++ {
		w.Reset(cfg)
		w.ObserveEscapedLinePair()
		w.FeedChunk([]byte(v[:cut]))
		w.InsertTransportBoundary()
		w.FeedChunk([]byte(v[cut:]))
		w.Finish()
		if w.CompleteEscapedLinePair() != nil {
			t.Errorf("cross-field pair at %d", cut)
		}
	}
	cfg.Budget.MaxDecodeBytes = 3
	w.Reset(cfg)
	w.ObserveEscapedLinePair()
	w.FeedChunk([]byte(v))
	w.Finish()
	if !w.Status.HasOverflow() || !w.Status.IsIncomplete() || w.CompleteEscapedLinePair() != nil {
		t.Error("decode limit silently accepted")
	}
}

func TestLinePairDeclaredOrigins(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Mode, cfg.DeclaredOnly = ModeJSON, true
	w := NewWorkspace()
	for _, tc := range []struct {
		value string
		gap   string
	}{
		{"read\\r\\n\\u0000Key-Id: note", "\\u0000"},
		{"read\\r\\nKey-\u200bId: note", "\u200b"},
		{"read\\r\\nKey-\\u200bId: note", "\\u200b"},
	} {
		for cut := 0; cut <= len(tc.value); cut++ {
			w.Reset(cfg)
			w.ObserveEscapedLinePair()
			w.FeedChunk([]byte(tc.value[:cut]))
			w.FeedChunk([]byte(tc.value[cut:]))
			w.InsertTransportBoundary()
			w.Finish()
			p := w.CompleteEscapedLinePair()
			if p == nil || !p.Outer || p.BreakTransform != TransformJSONEscape || p.BreakStart != 4 || p.BreakEnd != 8 ||
				p.RawEnd != uint32(len(tc.value)) || p.InterruptedEnd <= p.InterruptedStart ||
				tc.value[p.InterruptedStart:p.InterruptedEnd] != tc.gap || !p.Second.WordIs(0, "key") || !p.Second.WordIs(2, "id") {
				t.Errorf("cut %d with gap %q was not bound, status %d", cut, tc.gap, w.Status)
				break
			}
		}
	}
	for _, value := range []string{
		"read\\r%0AKey-Id: note", "read%0D\\nKey-Id: note", "read%0D%0AKey-Id: note\\r\\n",
		"read\\r\\n\\u0000Key-\\u0000Id: note", "read\\r\\nKey-\\bId: note", "read\\r\\nKey-Id: note\u200b",
		"read\\r\\n\\u0000Key-Id: note\\nmore", "read\\r\\nKey-Id:\\u0000", "read\\\\r\\\\nKey-Id: note",
	} {
		w.Reset(cfg)
		w.ObserveEscapedLinePair()
		w.FeedChunk([]byte(value))
		w.InsertTransportBoundary()
		w.Finish()
		if p := w.CompleteEscapedLinePair(); p != nil {
			t.Errorf("accepted ambiguous pair %q", value)
		}
	}
}
