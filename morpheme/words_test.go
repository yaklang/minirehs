package morpheme

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestArgumentList(t *testing.T) {
	w := NewWorkspace()
	cfg := DefaultConfig()
	cfg.Mode = ModeForm
	cfg.DeclaredOnly = true
	const s = "Viewer.bin^ /mode:on /s \"let label=title & !label!\""
	src := []byte(url.QueryEscape(s))
	var want []ArgumentWord
	for i := 0; i <= len(src); i++ {
		w.Reset(cfg)
		w.FeedChunk(src[:i])
		w.FeedChunk(src[i:])
		w.InsertTransportBoundary()
		w.Finish()
		seq := w.EffectiveArguments()
		if seq == nil || len(seq.Words()) != 4 || string(seq.Final.ReferencedValue()) != "title" {
			t.Fatalf("split %d lost terms", i)
		}
		a := seq.Words()
		if !a[0].Is("Viewer") || !a[0].SuffixIs("bin") || !a[0].EscapedGap || a[1].Kind != WordModifier ||
			!a[1].Is("mode") || !a[1].SuffixIs("on") || a[2].HasSuffix() || a[3].Kind != WordQuoted || int(a[3].RawEnd) != len(src) {
			t.Fatalf("split %d unowned arguments", i)
		}
		if i == 0 {
			want = append(want, a...)
		} else if !reflect.DeepEqual(a, want) {
			t.Fatalf("split %d differs", i)
		}
	}
	for _, value := range []string{"view /name -key item", "hello;print test 30", "view item > /data/table.txt", "node&&next&&stop"} {
		w.Scan([]byte(value), DefaultConfig())
		if w.EffectiveArguments() == nil {
			t.Errorf("unrecognized %q", value)
		}
	}
}

func TestArgumentListRejectsPartialEvidence(t *testing.T) {
	w := NewWorkspace()
	for _, value := range []string{"x /tmp/", "a;/* gap */print", "a \n name", "~~~\nquery /path\n~~~", "foo /cmd \"unclosed", "cmd^^ /flag name", "print " + strings.Repeat("item ", MaxSymbolSlots) + "last", "print " + strings.Repeat("t", MaxVerifySpanBytes+1)} {
		w.Scan([]byte(value), DefaultConfig())
		if w.EffectiveArguments() != nil {
			t.Errorf("partial proof %q", value)
		}
	}
	for _, suffix := range []string{" ", "other", "; in"} {
		w.Reset(DefaultConfig())
		w.FeedChunk([]byte("view sample.test"))
		w.InsertTransportBoundary()
		w.FeedChunk([]byte(suffix))
		w.Finish()
		if _, ok := w.EffectiveWordApplication(); ok || w.EffectiveArguments() != nil {
			t.Errorf("borrowed tail %q", suffix)
		}
	}
	for _, value := range []string{"let first=name & !last!", "let first=name & !first!more", "let var=name & !va!", "let a name & !a!", "let a=b & !a! & more"} {
		var v LiteralForm
		for _, r := range value {
			v.feed(r)
		}
		if v.ReferencedValue() != nil {
			t.Errorf("unexpected word equality %q", value)
		}
	}
}

func TestAttachedArguments(t *testing.T) {
	w := NewWorkspace()
	cfg := DefaultConfig()
	cfg.DeclaredOnly = true
	cfg.Mode = ModeForm
	for _, item := range []string{"192.0.2.4$(render -f)", "192.0.2.4\x60render -f\x60"} {
		raw := []byte(url.QueryEscape(item))
		for i := 0; i <= len(raw); i++ {
			w.Reset(cfg)
			w.FeedChunk(raw[:i])
			w.FeedChunk(raw[i:])
			w.InsertTransportBoundary()
			w.Finish()
			a := w.EffectiveArguments()
			if a == nil || len(a.Words()) != 5 {
				t.Fatalf("missing attached list %q at %d", item, i)
			}
			v := a.Words()
			if v[0].Kind != WordOctets || v[1].Kind != WordExpansionOpen || !v[2].Is("render") || v[3].Kind != WordModifier || !v[3].Is("f") || v[4].Kind != WordExpansionClose || v[4].RawEnd != uint32(len(raw)) {
				t.Fatal("invalid application")
			}
		}
	}
	for _, s := range []string{"192.0.2.4$(render", "192.0.2.4(render)", "192.0.2.4 `render`", "192.0.2.4$(render`", "192.0.2.4${render}", "192.0.2.4$(render)tail"} {
		w.Scan([]byte(s), DefaultConfig())
		if a := w.EffectiveArguments(); a != nil && a.Words()[1].Kind == WordExpansionOpen {
			t.Errorf("wrong delimiter ownership for %s", s)
		}
	}
}

func TestTerminalAnnotation(t *testing.T) {
	w := NewWorkspace()
	for _, text := range []string{"show token # note", "show 42  #  generated text", "show\tname\t#\tlabel3"} {
		for i := 0; i <= len(text); i++ {
			w.Reset(DefaultConfig())
			w.FeedChunk([]byte(text[:i]))
			w.FeedChunk([]byte(text[i:]))
			w.Finish()
			l := w.EffectiveArguments()
			if l == nil || len(l.Words()) != 3 || l.Words()[2].Kind != WordAnnotation ||
				l.Words()[2].Components == 0 || text[l.Words()[2].RawStart] != '#' || int(l.Words()[2].RawEnd) != len(text) {
				t.Fatalf("lost standalone annotation for %q at %d", text, i)
			}
		}
	}
	for _, text := range []string{"show token# note", "show token #note", "show token -- note", "show token // note", "show token #", "show token # note # line", "show token # word; other", "show token # note\nnext", "show token # /path", "show token # line\rword"} {
		w.Scan([]byte(text), DefaultConfig())
		if l := w.EffectiveArguments(); l != nil && l.Words()[len(l.Words())-1].Kind == WordAnnotation {
			t.Errorf("accepted annotation for %q", text)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("show token"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte(" # note"))
	w.Finish()
	if w.EffectiveArguments() != nil {
		t.Fatal("annotation borrowed from another field")
	}
}
