package morpheme

import (
	"strings"
	"testing"
)

func TestLiteralBindingOwnership(t *testing.T) {
	w := NewWorkspace()
	for _, v := range []string{"<Note data-key=\"size: layout(measure(3))\">x</Note>", "<Note data-key='size: layout(measure(3))'>", "%3CNote%20data-key%3D%22size%3A%20layout(measure(3))%22%3E"} {
		s := []byte(v)
		for i := 0; i <= len(s); i++ {
			w.Reset(DefaultConfig())
			w.FeedChunk(s[:i])
			w.FeedChunk(s[i:])
			w.Finish()
			b := w.EffectiveLiteralBindings()
			if len(b) != 1 || !b[0].ElementIs("note") || !b[0].KeyIs("data-key") || b[0].KeyIs("key") || b[0].ElementStart != 0 || b[0].ElementEnd <= b[0].RawEnd || int(b[0].RawStart) != strings.Index(v, "data-key") {
				t.Fatalf("%d %q: got %d bindings, status %v", i, v, len(b), w.Status)
			}
			x := &b[0].Value
			if x.Len() != 9 || !x.WordIs(0, "size") || x.Punct(1) != ':' || x.Joined(2) || !x.WordIs(4, "measure") || !x.Joined(5) || x.Punct(8) != ')' || x.WordIs(9, "") || x.Word(-1) {
				t.Fatalf("split %d %q length %d", i, v, x.Len())
			}
		}
	}
}
func TestLiteralBindingIsolation(t *testing.T) {
	w := NewWorkspace()
	for _, v := range []string{"item key='value'>", "<n key='value'", "<n key==\"name\">", "<n x:key='value'>", "<n key='val\\ue'>", "<n key='" + strings.Repeat("w", MaxVerifySpanBytes+1) + "'>"} {
		w.Scan([]byte(v), DefaultConfig())
		for _, b := range w.EffectiveLiteralBindings() {
			if b.ElementEnd > 0 && b.KeyIs("key") {
				t.Errorf("loose owner %q", v)
			}
		}
	}
	s := []byte("<n key='value'>")
	for i := 1; i < len(s); i++ {
		w.Reset(DefaultConfig())
		w.FeedChunk(s[:i])
		w.InsertTransportBoundary()
		w.FeedChunk(s[i:])
		w.Finish()
		for _, b := range w.EffectiveLiteralBindings() {
			if b.ElementEnd > 0 {
				t.Errorf("field join %d", i)
			}
		}
	}
}

func TestPrefixedCalls(t *testing.T) {
	for _, tc := range []struct {
		text string
		n    int
		op   byte
	}{
		{"draw shape(3)", 1, 0},
		{"draw shape ( 3 ) . align(123);", 2, '.'},
		{"draw\tbox(1),circle(2),bar(3);", 3, ','},
		{"draw box(2)+bar(3)", 2, '+'},
		{"draw box(3).", 0, 0},
		{"draw box(3)+bar(4),v(5);", 0, 0},
		{"draw box(3); note", 0, 0},
		{"draw box(3);;", 0, 0},
		{"draw box(1a);", 0, 0},
		{"draw box(1,2);", 0, 0},
		{"draw box();", 0, 0},
		{"draw box(1", 0, 0},
		{"draw box(1)bar(2);", 0, 0},
		{"drawbox(3);", 0, 0},
		{"123 one(1);", 0, 0},
		{"draw 1box(1);", 0, 0},
		{"draw a(1)" + strings.Repeat(".b(2)", MaxGrammarIslands), 0, 0},
	} {
		var f LiteralForm
		for _, r := range tc.text {
			f.feed(r)
		}
		if n, op := f.PrefixedCalls(); n != tc.n || op != tc.op {
			t.Errorf("%q: got %d %q", tc.text, n, op)
		}
	}
}

func TestPrefixedCallsOwnFinalOperand(t *testing.T) {
	w := NewWorkspace()
	b := []byte("viewer -g 'draw box(1).shape(20);'")
	for i := 1; i < len(b); i++ {
		w.Reset(DefaultConfig())
		w.FeedChunk(b[:i])
		w.FeedChunk(b[i:])
		w.Finish()
		l := w.EffectiveArguments()
		if l == nil {
			t.Fatalf("argument lost at split %d", i)
		}
		if n, op := l.Final.PrefixedCalls(); n != 2 || op != '.' {
			t.Fatalf("split %d: %d %q", i, n, op)
		}
		w.Reset(DefaultConfig())
		w.FeedChunk(b[:i])
		w.InsertTransportBoundary()
		w.FeedChunk(b[i:])
		w.Finish()
		if w.EffectiveArguments() != nil {
			t.Fatalf("joined fields at split %d", i)
		}
	}
}
