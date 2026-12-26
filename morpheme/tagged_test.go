package morpheme

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestTaggedCallableOwnership(t *testing.T) {
	w := NewWorkspace()
	const head = "!!shape/render "
	const small = "render(p) { return p.show('blue') }"
	for _, term := range []string{head + "\"" + small + "\"", "a:\n  b: " + head + "\"" + strings.Replace(small, "blue", strings.Repeat("b", 75), 1) + "\"", head + ">\n  " + small, head + "|\r\n  render(){ item.color = 'pink' }"} {
		j, _ := json.Marshal(term)
		for _, tc := range []struct {
			mode InputMode
			raw  string
		}{{ModePayload, term}, {ModeQuery, url.QueryEscape(term)}, {ModeForm, url.QueryEscape(term)}, {ModeJSON, string(j[1 : len(j)-1])}} {
			cfg := DefaultConfig()
			cfg.Mode = tc.mode
			cfg.DeclaredOnly = tc.mode != ModePayload
			p := []byte(tc.raw)
			for cut := 0; cut <= len(p); cut++ {
				w.Reset(cfg)
				w.ObserveLayout()
				w.FeedChunk(p[:cut])
				w.FeedChunk(p[cut:])
				w.InsertTransportBoundary()
				w.Finish()
				m, ok := w.CompleteTaggedCallable()
				if !ok || !m.TypeIs("shape", "render") || m.TypeIs("Shape", "render") || int(m.RawEnd) != len(p) || m.RawStart >= m.RawEnd || m.MemberCall == m.MemberWrite {
					t.Errorf("mode %v size %d cut %d status=%d layout=%d proof=%t range %d..%d call=%v write=%v", tc.mode, len(p), cut, w.Status, w.checkedLayout(true).Len(), ok, m.RawStart, m.RawEnd, m.MemberCall, m.MemberWrite)
					break
				}
			}
		}
	}
	for _, s := range []string{
		head, head + "\"" + small, head + "\"" + small + "'",
		"plain: 'text " + head + small + "'", "words " + head + "\"" + small + "\"",
		head + "| " + small, head + ">\n" + small, "!!shape /render \"" + small + "\"",
		head + "\"" + small + "\" tail", head + "\"other(){ x.show('green') }\"",
		head + "\"render(){ return 1 }\"", head + "\"render(){ x.show('a'}\"",
		head + "\"render(){ x.note } \"", head + "\"render(){ x.note() } another()\"",
		head + "\"render(){ return 'x.show()' }\"", head + "\"render(){ x.note(]) }\"",
		head + "\"render(){ /* x.note() */ }\"", head + "\"render(p,){ x.note() }\"",
		head + "\"render(){ .note() }\"", head + "\"render(){ a.1() }\"", head + "\"render(){ a.b==1 }\"", head + "\"render(){ a.b= }\"",
		"a:\nb: " + head + "\"" + small + "\"",
		"~~~\n" + head + "\"" + small + "\"\n~~~", head + "\"" + strings.Repeat("x", MaxLayoutBytes) + "\"",
	} {
		w.Reset(DefaultConfig())
		w.ObserveLayout()
		w.FeedChunk([]byte(s))
		w.Finish()
		if _, ok := w.CompleteTaggedCallable(); ok {
			t.Errorf("unexpected proof on %q", s)
		}
	}
	w.Reset(DefaultConfig())
	w.ObserveLayout()
	w.FeedChunk([]byte(head))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("\"" + small + "\""))
	w.Finish()
	if _, ok := w.CompleteTaggedCallable(); ok {
		t.Error("crossed field")
	}
}
