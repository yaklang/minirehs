package morpheme

import (
	"net/url"
	"testing"
)

func TestPropertyList(t *testing.T) {
	w := NewWorkspace()
	one := "view.panel.title"
	src := one + "=%{key}x&view.panel.color=.blue;view.panel.other=folder/entry"
	for _, mode := range []InputMode{ModePayload, ModeQuery, ModeForm, ModeJSON} {
		s := src
		if mode == ModeForm || mode == ModeQuery {
			s = url.QueryEscape(src)
		}
		in := []byte(s)
		cfg := DefaultConfig()
		cfg.Mode = mode
		cfg.DeclaredOnly = mode != ModePayload
		for cut := 0; cut <= len(in); cut++ {
			w.Reset(cfg)
			w.ObserveLayout()
			w.FeedChunk(in[:cut])
			w.FeedChunk(in[cut:])
			w.InsertTransportBoundary()
			w.Finish()
			p := w.CompleteLayout().CompletePropertyList()
			a, b, v := p.Span()
			if a != 0 || int(b) != len(in) || p.Common() != 2 || !p.StartsWith("view", "panel") || p.StartsWith("View") || p.StartsWith("view", "panel", "title") || !p.IsFormatted() || (v != ViewRaw) != (s != src) {
				t.Fatalf("mode %d cut %d common=%d", mode, cut, p.Common())
			}
		}
	}
	for _, s := range []string{one, one + "=x", one + "=x&" + one + "=b", one + "=&view.panel.b=x", src + "&", src + "x bad", src + ";x", src + ";t.panel.b=x", src + "&view.panel.b=%20", src + "&view.panel.b=%{name", src + "&view.panel.b=..", src + "#note", src + "\n", src + "&view..b=a"} {
		w.Reset(DefaultConfig())
		w.ObserveLayout()
		w.FeedChunk([]byte(s))
		w.Finish()
		if w.CompleteLayout().CompletePropertyList().Common() != 0 {
			t.Errorf("accepted %q", s)
		}
	}
	w.Reset(DefaultConfig())
	w.ObserveLayout()
	w.FeedChunk([]byte(one + "=x&"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("view.panel.b=other"))
	w.Finish()
	if w.CompleteLayout().CompletePropertyList().Common() != 0 {
		t.Error("crossed field")
	}
}
