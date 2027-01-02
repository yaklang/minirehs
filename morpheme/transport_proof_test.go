package morpheme

import "testing"

func TestDeclaredTransportOnly(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct {
		mode InputMode
		text string
		ok   bool
	}{
		{ModeQuery, "red%20blue", true}, {ModeForm, "list+of%20names", true}, {ModeJSON, "color\\u0020name", true},
		{ModeQuery, "a+b\u200b", false}, {ModeJSON, "\\u0020\\u200B", false}, {ModeQuery, "%EF%BC%A1%20key", false},
		{ModeQuery, "a%20b%FF", false}, {ModeQuery, "abc", false}, {ModePayload, "test%20one", false},
		{ModeForm, "item%20a\x1b[2m", false}, {ModeJSON, "a%20b", false},
	} {
		in := []byte(tc.text)
		cfg := DefaultConfig()
		cfg.Mode = tc.mode
		cfg.DeclaredOnly = true
		for cut := 0; cut <= len(in); cut++ {
			w.Reset(cfg)
			w.FeedChunk(in[:cut])
			w.FeedChunk(in[cut:])
			if w.DeclaredTransportOnly() {
				t.Error("unsealed")
			}
			if cut%2 == 0 {
				w.InsertTransportBoundary()
			}
			w.Finish()
			if got := w.DeclaredTransportOnly(); got != tc.ok {
				t.Errorf("mode=%d at %d %q: %v", tc.mode, cut, in, got)
				break
			}
		}
		w.Reset(cfg)
		w.FeedChunk(in)
		w.InsertTransportBoundary()
		w.FeedChunk([]byte("suffix"))
		w.Finish()
		if w.DeclaredTransportOnly() {
			t.Error("mixed transport")
		}
		cfg.DeclaredOnly = false
		w.Scan(in, cfg)
		if w.DeclaredTransportOnly() {
			t.Error("speculative transform")
		}
	}
}
