package morpheme

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestDocumentFences(t *testing.T) {
	w := NewWorkspace()
	cfg := DefaultConfig()
	for _, tc := range []struct {
		s              string
		seen, balanced bool
	}{
		{"`inline`", false, true},
		{"x ``` inline", false, true},
		{"``", false, true},
		{"~3", false, true},
		{"~~a", false, true},
		{"  ```text\n`\n  ```\t", true, true},
		{"~~~ text\r\nx = 'prefix\r\n~~~~ \r\n", true, true},
		{"```\n/*\n```", true, true},
		{"````\n```\n", true, false},
		{"```\n~~~", true, false},
		{"~~~\n~~~ trailing", true, false},
		{"~~~\n~~~~\n```", true, false},
		{"\n```\n```\n~~~\n~~~", true, true},
	} {
		data := []byte(tc.s)
		w.Scan(data, cfg)
		want := append([]Atom(nil), w.EffectiveAtomsForCheck()...)
		for i := 0; i <= len(data); i++ {
			w.Reset(cfg)
			w.FeedChunk(data[:i])
			w.FeedChunk(data[i:])
			w.Finish()
			if seen, balanced := w.DocumentFences(); seen != tc.seen || balanced != tc.balanced {
				t.Fatalf("%q split %d got %t %t", tc.s, i, seen, balanced)
			}
			if got := w.EffectiveAtomsForCheck(); len(got) != 0 && !reflect.DeepEqual(got, want) || len(got) != len(want) {
				t.Fatalf("split %d %q changes atoms", i, tc.s)
			}
		}
	}
}

func TestDocumentFenceScopes(t *testing.T) {
	const s = "````example\n1=1\n```\n2=2\n````\n3=3"
	w := NewWorkspace()
	cfg := DefaultConfig()
	for _, mode := range []InputMode{ModePayload, ModeQuery, ModeJSON} {
		src := s
		cfg.Mode = mode
		cfg.DeclaredOnly = true
		switch mode {
		case ModeQuery:
			src = url.QueryEscape(s)
		case ModeJSON:
			src = strings.ReplaceAll(s, "\n", `\n`)
		}
		w.Reset(cfg)
		for i := range len(src) {
			w.FeedChunk([]byte(src[i : i+1]))
		}
		w.Finish()
		if seen, balanced := w.DocumentFences(); !seen || !balanced {
			t.Fatalf("mode %d lost delimiters", mode)
		}
		var flags []bool
		for _, c := range w.EffectiveComposites() {
			if c.Kind == CompNumericComparison {
				flags = append(flags, c.Flags&CompFlagInsideDocFence != 0)
			}
		}
		if !reflect.DeepEqual(flags, []bool{true, true, false}) {
			t.Fatalf("mode %d scopes %v", mode, flags)
		}
	}
	cfg = DefaultConfig()
	w.Reset(cfg)
	w.FeedChunk([]byte("~~~\n1=1"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("2=2"))
	w.Finish()
	if seen, balanced := w.DocumentFences(); !seen || balanced {
		t.Fatalf("unclosed delimiter not recorded")
	}
	for _, c := range w.EffectiveComposites() {
		if c.FieldID != 0 && c.Flags&CompFlagInsideDocFence != 0 {
			t.Fatal("fence leaked to next field")
		}
	}
	w.Scan([]byte("`x`"), cfg)
	if seen, balanced := w.DocumentFences(); seen || !balanced {
		t.Fatal("fence survived Reset")
	}
	if a := w.EffectiveAtomsForCheck(); len(a) != 1 || a[0].Kind != AtomStringLiteralCandidate {
		t.Fatalf("inline token lost %+v", a)
	}
}
