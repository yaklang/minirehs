package morpheme

import (
	"net/url"
	"testing"
)

func TestQuotedOperand(t *testing.T) {
	w := NewWorkspace()
	for _, s := range []string{"';Switch After '7'--", "'; MODE AT '0:2:3'--", "';plan at '02:04'--", "＇；ＭＯＤＥ ＡＴ ＇７＇－－"} {
		for _, mode := range []InputMode{ModePayload, ModeForm} {
			raw := []byte(s)
			if mode == ModeForm {
				raw = []byte(url.QueryEscape(s))
			}
			cfg := DefaultConfig()
			cfg.Mode = mode
			cfg.DeclaredOnly = mode != ModePayload
			for j := 0; j <= len(raw); j++ {
				w.Reset(cfg)
				w.FeedChunk(raw[:j])
				w.FeedChunk(raw[j:])
				if mode == ModeForm {
					w.InsertTransportBoundary()
				}
				w.Finish()
				p, ok := w.EffectiveQuotedOperand()
				if !ok || p.RawStart != 0 || p.RawEnd != uint32(len(raw)) || !p.HeadIs("mode") && !p.HeadIs("plan") && !p.HeadIs("switch") || !p.ModifierIs("at") && !p.ModifierIs("after") {
					t.Fatalf("lost %q mode %d at %d, got %+v", s, mode, j, p)
				}
			}
		}
	}
	for _, s := range []string{"';mode at '7'", "'mode at '7'--", "';mode at '7\"--", "';mode at '3.5'--", "';mode at '5.'--", "';mode at '1::2'--", "';mode at '7'-- text", "text ';mode at '7'--", "';mode at '12:23:'--", "';mode at '23'-"} {
		w.Scan([]byte(s), DefaultConfig())
		if _, ok := w.EffectiveQuotedOperand(); ok {
			t.Errorf("unexpected complete structure %q", s)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("';mode at '"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("7'--"))
	w.Finish()
	if _, ok := w.EffectiveQuotedOperand(); ok {
		t.Error("crossed field")
	}
}
