package morpheme

import "testing"

func TestCallPredicateBindings(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct {
		s                   string
		depth, args         uint8
		named, escape, proj bool
	}{
		{"item=7 AND size(source())>12", 2, 0, true, false, false},
		{"item=7' AND map(piece(source(),2,3))>=17-- -", 3, 2, true, true, false},
		{"item=9 OR map((SELECT source()))<=16", 2, 0, true, false, true},
		{"11' OR map(source())=3", 2, 0, false, true, false},
	} {
		for i := 0; i <= len(tc.s); i++ {
			w.Reset(DefaultConfig())
			w.FeedChunk([]byte(tc.s[:i]))
			w.FeedChunk([]byte(tc.s[i:]))
			w.Finish()
			c, ok := w.EffectiveCallPredicate()
			if !ok || c.Depth != tc.depth || c.Parameters != tc.args || c.NamedInput != tc.named || c.Escaped != tc.escape || c.Projection != tc.proj ||
				!w.IdentifierIs(c.Leaf, "source") || c.RawStart != 0 || c.RawEnd > uint32(len(tc.s)) {
				t.Fatalf("value %q at %d, ok=%t depth=%d params=%d entry=%t proj=%t", tc.s, i, ok, c.Depth, c.Parameters, c.Escaped, c.Projection)
			}
		}
	}
	for _, s := range []string{
		"label=7 AND size(source)>12", "item=7 AND size(source())>12 extra",
		"item=7 AND size(source())>column", "item=7 AND size(source(),name())>12",
		"item=7 AND size(source()>12", "item=7 AND size(source()))>12",
		"item=7 AND size(source(),)>12", "item=7 AND size(source())>",
		"item=7 AND size(source())>12 OR other()", "size(source())>12",
	} {
		w.Scan([]byte(s), DefaultConfig())
		if _, ok := w.EffectiveCallPredicate(); ok {
			t.Errorf("invalid binding for %q", s)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("item=7 AND size("))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("source())>12"))
	w.Finish()
	if _, ok := w.EffectiveCallPredicate(); ok {
		t.Fatal("bound separate fields")
	}
}

func TestProjectedRowStaysWithinCall(t *testing.T) {
	w := NewWorkspace()
	const s = "18 OR measure(slice((SELECT value FROM records LIMIT 2),3,5))<41"
	for i := 0; i <= len(s); i++ {
		w.Reset(DefaultConfig())
		w.FeedChunk([]byte(s[:i]))
		w.FeedChunk([]byte(s[i:]))
		w.Finish()
		c, ok := w.EffectiveCallPredicate()
		if !ok || !c.Row || !c.Projection || c.Depth != 2 || c.Parameters != 2 ||
			!w.IdentifierIs(c.Source, "records") || !w.IdentifierIs(c.Leaf, "value") ||
			!w.IdentifierIs(c.Modifier, "LIMIT") || c.RawStart != 0 || int(c.RawEnd) != len(s) {
			t.Fatalf("bad projected operand at %d: ok=%v depth=%d", i, ok, c.Depth)
		}
	}
	for _, x := range []string{
		"18 OR measure((SELECT value FROM))<41",
		"18 OR measure((SELECT value FROM records LIMIT n))<41",
		"18 OR measure((SELECT value FROM records,x))<41",
		"18 OR measure((SELECT value FROM records)<41",
		"18 OR measure((SELECT value FROM records),other())<41",
	} {
		w.Scan([]byte(x), DefaultConfig())
		if _, ok := w.EffectiveCallPredicate(); ok {
			t.Errorf("invalid binding for %q", x)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("18 OR measure((SELECT value"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte(" FROM records))<41"))
	w.Finish()
	if _, ok := w.EffectiveCallPredicate(); ok {
		t.Fatal("joined two fields")
	}
}

func TestIdentifierFoldIsExplicit(t *testing.T) {
	w := NewWorkspace()
	w.Scan([]byte("item=7 AND Measure(Origin())>12"), DefaultConfig())
	c, ok := w.EffectiveCallPredicate()
	if !ok || !w.IdentifierIsFold(c.Outer, "measure") || !w.IdentifierIs(c.Outer, "Measure") || w.IdentifierIs(c.Outer, "measure") || w.IdentifierIsFold(c.Leaf, "measure") || w.IdentifierIsFold(c.Leaf, "orig") {
		t.Fatal("folded comparison must preserve exact identity")
	}
}

func TestSealedIdentifierScope(t *testing.T) {
	w := NewWorkspace()
	push := func() {
		w.Reset(DefaultConfig())
		w.FeedChunk([]byte("item=7 AND Measure(Origin())>12"))
		w.InsertTransportBoundary()
	}
	push()
	w.Finish()
	c, ok := w.EffectiveCallPredicate()
	if !ok || !w.IdentifierIsFold(c.Outer, "measure") || !w.IdentifierIs(c.Leaf, "Origin") || w.lanes[0].symbolCount != 0 {
		t.Fatal("terminal symbols missing or active")
	}
	push()
	w.FeedChunk([]byte(" "))
	w.Finish()
	if w.IdentifierIsFold(c.Outer, "measure") {
		t.Fatal("a subsequent field cannot use a sealed name")
	}
	push()
	w.FeedChunk([]byte("item=7 AND Measure(Origin())>12"))
	w.InsertTransportBoundary()
	w.Finish()
	if w.IdentifierIsFold(c.Outer, "measure") {
		t.Fatal("two fields cannot share a lookup")
	}
	w.Reset(DefaultConfig())
	w.InsertTransportBoundary()
	w.Finish()
	if w.IdentifierIs(c.Leaf, "Origin") {
		t.Fatal("stale name after reset")
	}
}

func TestCallNullTestOwnership(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct {
		s        string
		neg      bool
		terminal byte
		args     uint8
	}{
		{"7' AND measure(item, 'half', 'blue%') IS NOT NULL--", true, '%', 3},
		{"8' OR overlap(item, 'west') IS NULL--", false, 0, 2},
		{"9' AND render(12) IS NOT NULL--", true, 0, 1},
	} {
		b := []byte(tc.s)
		for i := 0; i <= len(b); i++ {
			w.Reset(DefaultConfig())
			w.FeedChunk(b[:i])
			w.FeedChunk(b[i:])
			w.Finish()
			v, ok := w.EffectiveCallNullTest()
			if !ok || v.RawStart != 0 || v.RawEnd != uint32(len(b)-2) || v.Negated != tc.neg || v.Terminal != tc.terminal || v.Arguments != tc.args {
				t.Fatalf("test at split %d: %q = %+v %v", i, tc.s, v, ok)
			}
			if i == 0 || i == len(b) {
				continue
			}
			w.Reset(DefaultConfig())
			w.FeedChunk(b[:i])
			w.InsertTransportBoundary()
			w.FeedChunk(b[i:])
			w.Finish()
			if _, ok := w.EffectiveCallNullTest(); ok {
				t.Fatal("combined distinct fields")
			}
		}
	}
	for _, s := range []string{
		"measure(item,'a%') IS NULL",
		"8 AND measure(item,'a%') IS NULL--",
		"8' AND measure(item,) IS NOT NULL--",
		"8' AND measure(item,'a%') IS NULL",
		"8' AND measure(item,'a%') NOT NULL--",
		"8' AND measure(item,'a%') IS NULL-- extra",
		"8' AND measure(item,'a%') IS NOT TRUE--",
		"8' AND measure(item,'a%') IS ! NULL--",
		"8' AND measure(item,'a%') IS OTHER NULL--",
		"8' AND measure(item,'a%') IS NOT NULL--\nmore",
		"8' AND measure(item,'a%3A') IS NULL--",
		"8' AND measure(item,'a%%') IS NULL--",
		"8' AND measure(item,'a% ) IS NULL--",
		"note 8' AND measure(item,'a%') IS NULL--",
	} {
		w.Scan([]byte(s), DefaultConfig())
		if _, ok := w.EffectiveCallNullTest(); ok {
			t.Errorf("unexpected test for %q", s)
		}
	}
}

func TestGuardedCall(t *testing.T) {
	w := NewWorkspace()
	for _, s := range []string{"3 and 7=7 then display(4)--", "value=12 and 7=7 then display(4)--", "path?value=12 and 7=7 then display(4)--"} {
		w.Scan([]byte(s), DefaultConfig())
		g := w.EffectiveGuardedCall()
		if g == nil || !g.ModifierIs("then") || !g.CalleeIs("display") || g.Truth != TruthConstantTrue {
			t.Errorf("missing local relation in %q", s)
		}
	}
}

func TestGuardedCallNestedReductions(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct {
		s     string
		op    OperatorCode
		truth EvalTruth
	}{
		{"3 and 7=7 and display(4)--", OpAnd, TruthConstantTrue},
		{"3 and 7=8 or display(4)--", OpOr, TruthConstantFalse},
		{"３ ａｎｄ ７＝８ ｏｒ ｄｉｓｐｌａｙ(４)--", OpOr, TruthConstantFalse},
	} {
		w.Scan([]byte(tc.s), DefaultConfig())
		g := w.EffectiveGuardedCall()
		if g == nil || g.Modifier != tc.op || g.Truth != tc.truth || !g.CalleeIs("display") || g.Argument != 4 ||
			g.RawStart != 0 || int(g.RawEnd) != len(tc.s) {
			t.Errorf("lost reduced children for %q: %+v", tc.s, g)
		}
	}
}

func TestGuardedCallOwnerAndTransport(t *testing.T) {
	w := NewWorkspace()
	const prefix = "items?size="
	const value = "１２ ＡＮＤ ３＝３ ｔｈｅｎ ｄｉｓｐｌａｙ(９)--"
	const rest = " remainder"
	raw := []byte(prefix + value + rest)
	for i := 0; i <= len(raw); i++ {
		w.Reset(DefaultConfig())
		w.FeedChunk(raw[:i])
		w.FeedChunk(raw[i:])
		w.Finish()
		g := w.EffectiveGuardedCall()
		if g == nil || !g.CalleeIs("display") || !g.ModifierIs("then") || g.Argument != 9 || g.Transform&TransformUnicodeCompat == 0 ||
			int(g.RawStart) != len(prefix) || int(g.RawEnd) != len(prefix)+len(value) {
			t.Fatalf("value ownership at split %d: %+v", i, g)
		}
		if i == 0 || i == len(raw) {
			continue
		}
		w.Reset(DefaultConfig())
		w.FeedChunk(raw[:i])
		w.InsertTransportBoundary()
		w.FeedChunk(raw[i:])
		w.Finish()
		if w.EffectiveGuardedCall() != nil {
			t.Fatalf("combined fields at %d", i)
		}
	}
	for _, s := range []string{
		"labels 2 and 4=4 then display(2)--",
		"2 and 4=4 item then display(2)--",
		"2 and 4=4 then display(other)--",
		"2 and 4=4 then display(2,3)--",
		"2 and 4=4 then display(2)",
		"2 and 4=4 and display(2) --",
		"2 and 4=4 and missing display(2)--",
		"2 and 4=4 or 3=3 and display(2)--",
		"2 and 4=4 then display(2)--\n~~~",
		"2 and 4=4 then\ndisplay(2)--",
		"2 and 4=4 then display(2]--",
		"2 and 4=4&another=3 then display(2)--",
		"2 and 4=4 then display(999999999999999999999)--",
	} {
		w.Scan([]byte(s), DefaultConfig())
		if w.EffectiveGuardedCall() != nil {
			t.Errorf("admitted %q", s)
		}
	}
}
