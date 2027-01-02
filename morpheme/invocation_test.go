package morpheme

import (
	"net/url"
	"strings"
	"testing"
)

func TestInvocationOwnership(t *testing.T) {
	w := NewWorkspace()
	const s = "  palette.ui.show('book', {title:'green lake', color:(v) => map.tint('color', v)})"
	for _, m := range []InputMode{ModePayload, ModeForm} {
		c := DefaultConfig()
		c.Mode, c.DeclaredOnly = m, m == ModeForm
		encode := func(q string) string {
			if m == ModeForm {
				return url.QueryEscape(q)
			}
			return q
		}
		raw := []byte(encode(s + "; "))
		for split := 0; split <= len(raw); split++ {
			w.Reset(c)
			w.ObserveLayout()
			w.FeedChunk(raw[:split])
			w.FeedChunk(raw[split:])
			if m == ModeForm {
				w.InsertTransportBoundary()
			}
			w.Finish()
			tree := w.CompleteLayout().CompleteInvocation()
			root := tree.Root()
			left, right, view := root.Span()
			attrs := root.Child(1)
			first, second := attrs.Child(0), attrs.Child(1)
			if !root.Calls("palette", "ui", "show") || root.Calls("ui", "show") || root.Count() != 2 || int(left) != 2 || int(right) != len(encode(s)) ||
				(view != ViewRaw) != (m == ModeForm) || !root.Child(0).LiteralIs("book") || !attrs.IsRecord() || attrs.Count() != 2 ||
				!first.FieldIs("title") || !first.CompoundLiteral() || !second.FieldIs("color") || !second.IsLambda() ||
				!second.Child(0).Calls("map", "tint") || !second.ForwardsParameter(1) || second.ForwardsParameter(0) ||
				root.Child(0).FieldIs("show") || second.Child(-1).LiteralIs("") || root.Child(2).Count() != 0 {
				t.Fatalf("incorrect provenance at cut %d/%d, mode=%v layout=%d nodes=%d", split, len(raw), m, w.CompleteLayout().Len(), tree.n)
			}
		}
	}
}
func TestInvocationIsolation(t *testing.T) {
	w := NewWorkspace()
	parse := func(s string) Invocation {
		w.Reset(DefaultConfig())
		w.ObserveLayout()
		w.FeedChunk([]byte(s))
		w.Finish()
		return w.CompleteLayout().CompleteInvocation()
	}
	for _, s := range []string{"a(x => b(y))", "a(x => b(x.y))", "a(x => b('x'))", "a(x => b(c(x)))", "a(x => x.fn(x))", "a(v => b(V))"} {
		t1 := parse(s)
		if t1.Root().Count() != 1 || t1.Root().Child(0).ForwardsParameter(0) {
			t.Errorf("wrong scope %q", s)
		}
	}
	for _, s := range []string{"a('name ')", "a(' word')", "a('  ')", "a('note')"} {
		t1 := parse(s)
		if t1.Root().Child(0).CompoundLiteral() {
			t.Errorf("not compound %q", s)
		}
	}
	for _, s := range []string{"a(b) extra", "a({x:y}) ; b(z)", "a(b,c,)", "a(a -> b(a))", "a(b", "a({v:x,,})", "f('open)", "a({k:y])", "a(x\n=>b(x))", strings.Repeat("f(", MaxExprStackDepth+1) + "x" + strings.Repeat(")", MaxExprStackDepth+1)} {
		t1 := parse(s)
		if t1.n != 0 {
			t.Errorf("unexpected invocation %q", s)
		}
	}
}
