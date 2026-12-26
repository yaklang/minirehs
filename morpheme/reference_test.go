package morpheme

import (
	"encoding/json"
	"net/url"
	"testing"
)

func TestCompleteEscapedBinding(t *testing.T) {
	w := NewWorkspace()
	for _, mode := range []InputMode{ModePayload, ModeQuery, ModeForm, ModeJSON, ModeHTTPField} {
		cfg := DefaultConfig()
		cfg.Mode = mode
		cfg.DeclaredOnly = mode != ModePayload
		wrap := func(s string) string {
			switch mode {
			case ModeQuery, ModeForm:
				return url.QueryEscape(s)
			case ModeJSON:
				a, _ := json.Marshal(s)
				return string(a[1 : len(a)-1])
			}
			return s
		}
		head := wrap("/notes?theme=")
		tail := wrap("day%2Dlight")
		b := []byte(head + tail)
		for i := 0; i <= len(b); i++ {
			for _, split := range []bool{false, true} {
				w.Reset(cfg)
				w.ObserveEscapedOperand()
				w.FeedChunk(b[:i])
				if split {
					w.InsertTransportBoundary()
				}
				w.FeedChunk(b[i:])
				if !split && cfg.DeclaredOnly {
					w.InsertTransportBoundary()
				}
				w.Finish()
				r, ok := w.CompleteEscapedBinding()
				if split && i < len(b) {
					if ok {
						t.Errorf("crossing mode=%d cut=%d", mode, i)
					}
					continue
				}
				if !ok || len(r.Head) != 2 || !w.IdentifierIsFold(r.Head[1], "notes") || !w.IdentifierIsFold(r.Key, "theme") ||
					int(r.Value.RawStart) != len(head) || int(r.Value.RawEnd) != len(b) || string(r.Value.Bytes) != "day-light" {
					t.Fatalf("binding mode=%d split=%v cut=%d status=%v atoms=%d ok=%v", mode, split, i, w.Status, len(r.Head), ok)
				}
			}
		}
		for _, v := range []string{"/notes?x=day", "/notes?x=day%2", "/notes?x=day%252Dlight", "/notes?x=day%2Dlight&x=on",
			"/notes?x=day%2Dlight#about", "/notes?x=day%2Dlight and", "/notes?x=day%2Dlight\n", "notes x=day%2Dlight", "/notes ?key=day%2Dlight", "/notes?key==day%2Dlight"} {
			w.Reset(cfg)
			w.ObserveEscapedOperand()
			w.FeedChunk([]byte(wrap(v)))
			w.Finish()
			if _, ok := w.CompleteEscapedBinding(); ok {
				t.Errorf("mode %d accepted %q", mode, v)
			}
		}
	}
}
