package morpheme

import (
	"net/url"
	"testing"
)

func TestCompleteReference(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct {
		value string
		mode  InputMode
		ok    bool
		port  uint16
	}{
		{"sample://192.0.2.1:8081/catalog", ModeHTTPField, true, 8081},
		{url.QueryEscape("sample://192.0.2.1:8081/catalog"), ModeForm, true, 8081},
		{url.QueryEscape("sample://192.0.2.1:8081/catalog"), ModeQuery, true, 8081},
		{"sample://192.0.2.1:65535/_notes", ModeJSON, true, 65535},
		{"sample://files.example.test", ModeHTTPField, true, 0},
		{"sample://192.0.2.1:65536/part", ModeHTTPField, false, 0},
		{"sample://192.0.2.1:0/part", ModeHTTPField, false, 0},
		{"sample://192.0.2.1:0081/part", ModeHTTPField, false, 0},
		{"sample://192.0.2.1:+81/part", ModeHTTPField, false, 0},
		{"sample://192.0.2.256:81/part", ModeHTTPField, false, 0},
		{"sample://192.0.2:81/part", ModeHTTPField, false, 0},
		{"sample://192.0.2.1:81 /part", ModeHTTPField, false, 0},
		{"sample://192.0.2.1:81/part ", ModeHTTPField, false, 0},
		{"sample://192.0.2.1:81/part?key=value", ModeHTTPField, false, 0},
		{"text sample://192.0.2.1:81/part", ModeHTTPField, false, 0},
		{url.QueryEscape(url.QueryEscape("sample://192.0.2.1:81/part")), ModeQuery, false, 0},
	} {
		cfg := DefaultConfig()
		cfg.Mode, cfg.DeclaredOnly = tc.mode, true
		w.Reset(cfg)
		w.FeedChunk([]byte(tc.value))
		w.InsertTransportBoundary()
		w.Finish()
		p, ok := w.CompleteReference()
		if ok != tc.ok || ok && (p.Port != tc.port || p.RawStart != 0 || int(p.RawEnd) != len(tc.value) || !p.SchemeIs("sample") || tc.port != 0 && (!p.Octets || !p.Path)) {
			t.Errorf("mode %d, %q: ok=%v port=%d octets=%v path=%v", tc.mode, tc.value, ok, p.Port, p.Octets, p.Path)
		}
		if _, present := w.EffectiveWordApplication(); present && ok {
			t.Error("bare reference manufactured an application head")
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("sample://192.0.2.1"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte(":8081/part"))
	w.Finish()
	if _, ok := w.CompleteReference(); ok {
		t.Error("combined separate transport fields")
	}
}
