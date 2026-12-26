package morpheme

import (
	"encoding/base64"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
)

func TestTextTransferSingleField(t *testing.T) {
	a, b := NewWorkspace(), NewWorkspace()
	for _, tc := range []struct {
		s    string
		mode InputMode
		kind TextTransform
	}{
		{"b3lociBmeGw=", ModePayload, Base64ThenROT13},
		{"Lzk1MFOmn3x=", ModePayload, ROT13ThenBase64},
		{"b3lociBmeGw%3D", ModeForm, Base64ThenROT13},
		{"b3lociBmeGw%3d", ModeQuery, Base64ThenROT13},
		{`Lzk1MFOmn3x\u003d`, ModeJSON, ROT13ThenBase64},
	} {
		data := []byte(tc.s)
		cfg := DefaultConfig()
		cfg.Mode = tc.mode
		cfg.DeclaredOnly = tc.mode != ModePayload
		for i := 0; i <= len(data); i++ {
			for _, w := range []*Workspace{a, b} {
				w.Reset(cfg)
				if w == a {
					w.ObserveTextTransfer()
				}
				w.FeedChunk(data[:i])
				w.FeedChunk(data[i:])
				if _, kind := w.TextTransfer(); kind != 0 {
					t.Fatal("premature result")
				}
				if cfg.DeclaredOnly {
					w.InsertTransportBoundary()
				}
				w.Finish()
			}
			if text, kind := a.TextTransfer(); string(text) != "blue sky" || kind != tc.kind {
				t.Fatalf("mode %d split %d got %q kind %d", tc.mode, i, text, kind)
			}
			if _, kind := b.TextTransfer(); kind != 0 {
				t.Fatal("unexpected opt-in")
			}
			if a.Status != b.Status || a.Ledger != b.Ledger || a.ProjectVector() != b.ProjectVector() || !reflect.DeepEqual(a.EffectiveAtomsForCheck(), b.EffectiveAtomsForCheck()) {
				t.Fatal("hypothesis affected native evidence")
			}
		}
	}
}

func TestTextTransferRejectsDamagedOrMixed(t *testing.T) {
	w := NewWorkspace()
	const src = "b3lociBmeGw="
	for _, v := range []string{"abc", src[:len(src)-1], src + "=", src + src, "b3lociBmeGx=", " b3lociBmeGw=", "b3lo\nciBmeGw=", "AAECAwQF", "b3lociBmeGw%3D", strings.Repeat("YWFh", MaxTransferToken/4+1)} {
		w.Reset(DefaultConfig())
		w.ObserveTextTransfer()
		w.FeedChunk([]byte(v))
		w.Finish()
		if text, kind := w.TextTransfer(); kind != 0 {
			t.Errorf("accepted %.22q as %.22q", v, text)
		}
	}
	for i := 0; i < len(src); i++ {
		w.Reset(DefaultConfig())
		w.ObserveTextTransfer()
		w.FeedChunk([]byte(src[:i]))
		w.InsertTransportBoundary()
		w.FeedChunk([]byte(src[i:]))
		w.Finish()
		if _, kind := w.TextTransfer(); kind != 0 {
			t.Fatal("reassembled unrelated fields")
		}
	}
	cfg := DefaultConfig()
	cfg.Budget.MaxInputBytes = uint32(len(src))
	w.Reset(cfg)
	w.ObserveTextTransfer()
	w.FeedChunk([]byte(src + "X"))
	w.Finish()
	if _, kind := w.TextTransfer(); kind != 0 || !w.Status.HasOverflow() {
		t.Fatal("promoted truncated prefix")
	}
}

func TestTextTransferBudget(t *testing.T) {
	w := NewWorkspace()
	for _, budget := range []func(*ResourceBudget){
		func(b *ResourceBudget) { b.MaxDecodeBytes = 2 },
		func(b *ResourceBudget) { b.MaxDerivedViews = 0 },
		func(b *ResourceBudget) { b.MaxParallelCandidates = 1 },
	} {
		cfg := DefaultConfig()
		budget(&cfg.Budget)
		w.Reset(cfg)
		w.ObserveTextTransfer()
		w.FeedChunk([]byte("b3lociBmeGw="))
		w.Finish()
		if b, _ := w.TextTransfer(); b != nil || !w.Status.HasOverflow() {
			t.Fatal("failed to report transfer budget")
		}
	}
}

func TestTextTransferRadixComposition(t *testing.T) {
	// Benign round trips at every input split, with the same frame kept
	// open and then split across fields.
	const value = "blue sky"
	b64 := base64.StdEncoding.EncodeToString
	asHex := hex.EncodeToString
	first := asHex([]byte(b64([]byte(value))))
	second := b64([]byte(asHex([]byte(value))))
	w := NewWorkspace()
	for _, tc := range []struct {
		token string
		kind  TextTransform
		mode  InputMode
	}{
		{first, HexThenBase64, ModePayload},
		{strings.ToUpper(first), HexThenBase64, ModeQuery},
		{second, Base64ThenHex, ModePayload},
		{strings.ReplaceAll(second, "=", "%3d"), Base64ThenHex, ModeForm},
	} {
		raw := []byte(tc.token)
		cfg := DefaultConfig()
		cfg.Mode, cfg.DeclaredOnly = tc.mode, tc.mode != ModePayload
		for i := 0; i <= len(raw); i++ {
			w.Reset(cfg)
			w.ObserveTextTransfer()
			w.FeedChunk(raw[:i])
			w.FeedChunk(raw[i:])
			if cfg.DeclaredOnly {
				w.InsertTransportBoundary()
			}
			w.Finish()
			if b, kind := w.TextTransfer(); kind != tc.kind || string(b) != value {
				t.Fatalf("mode %v split %d result %d %q", tc.mode, i, kind, b)
			}
			// A barrier at EOF seals the original field. To test separation
			// there must be bytes on its far side.
			if i == len(raw) {
				continue
			}
			w.Reset(cfg)
			w.ObserveTextTransfer()
			w.FeedChunk(raw[:i])
			w.InsertTransportBoundary()
			w.FeedChunk(raw[i:])
			w.Finish()
			if _, kind := w.TextTransfer(); kind != 0 {
				t.Fatalf("joined unrelated fields at %d/%d in mode %v kind %v", i, len(raw), tc.mode, kind)
			}
		}
	}
	for _, token := range []string{
		first[:len(first)-1], first + "00", first + first, first + "ZZZZZZZZ",
		asHex([]byte("aGk=\r\n\r\n")), asHex([]byte("YXNkAA==")),
		asHex([]byte("YXNkZB==")), asHex([]byte("YXNk=Hk=")),
		b64([]byte("666f6")), b64([]byte("666f6g")), b64([]byte("666f00")),
		b64([]byte("666f6f0a")), b64([]byte("666f6fff")),
	} {
		w.Reset(DefaultConfig())
		w.ObserveTextTransfer()
		w.FeedChunk([]byte(token))
		w.Finish()
		if _, kind := w.TextTransfer(); kind == HexThenBase64 || kind == Base64ThenHex {
			t.Errorf("accepted a partial or non-text result for %q", token)
		}
	}
}

func TestTextTransferRadixBudget(t *testing.T) {
	w := NewWorkspace()
	cfg := DefaultConfig()
	plain := strings.Repeat("G", MaxTransferToken/8*3)
	b64 := base64.StdEncoding.EncodeToString
	asHex := hex.EncodeToString
	for _, tc := range []struct {
		input  string
		budget int
		kind   TextTransform
	}{
		{asHex([]byte(b64([]byte(plain)))), len(plain) + MaxTransferToken/2, HexThenBase64},
		{b64([]byte(asHex([]byte(plain)))), 3 * len(plain), Base64ThenHex},
	} {
		src := []byte(tc.input)
		cfg.Budget.MaxDecodeBytes = uint32(tc.budget)
		run := func() {
			w.Reset(cfg)
			w.ObserveTextTransfer()
			w.FeedChunk(src)
			w.Finish()
		}
		if n := testing.AllocsPerRun(25, run); n != 0 {
			t.Fatalf("transfer allocated %v times", n)
		}
		if b, kind := w.TextTransfer(); len(src) != MaxTransferToken || w.Status.HasOverflow() || kind != tc.kind || string(b) != plain {
			t.Fatalf("limit %v %d status=%v kind=%d bytes=%d", tc.kind, len(src), w.Status, kind, len(b))
		}
		cfg.Budget.MaxDecodeBytes--
		run()
		if b, kind := w.TextTransfer(); len(b) != 0 || kind != 0 || !w.Status.HasOverflow() {
			t.Fatalf("incomplete budget %v status=%v kind=%d", tc.kind, w.Status, kind)
		}
	}
}
