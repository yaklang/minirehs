package morpheme

import (
	"strings"
	"testing"
)

func TestLiteralProofAndViewPrefix(t *testing.T) {
	ws := NewWorkspace()
	n := "3758629016738123467123876789123456789"
	for _, tc := range []struct {
		expr string
		want EvalTruth
	}{
		{n + "0=" + n + "0", TruthConstantTrue},
		{n + "0=" + n + "1", TruthOverflow}, // equal key, different witness
		{n + "0=" + strings.Repeat("0", 22) + n + "0", TruthConstantTrue},
		{"-" + n + "0<" + n + "0", TruthConstantTrue},
		{strings.Repeat("9", 90) + "=" + strings.Repeat("9", 90), TruthOverflow},
		{"-0x10 < -14", TruthConstantTrue},
		{"-0x8000000000000000 < 15", TruthConstantTrue},
		{"0x10000000000000000=18446744073709551616", TruthConstantTrue},
		{"9223372036854775807+1=0", TruthOverflow},
		{"0x24 = 36", TruthConstantTrue},
		{"1+%32=3", TruthConstantTrue},
		{"1+２=３", TruthConstantTrue},
		{"1+2%3D3", TruthConstantTrue},
		{"3.2.7=1.0.0", TruthUnknown},
		{"1.12345678900001=1.12345678900002", TruthOverflow},
		{"1e999=9e999", TruthOverflow},
		{"1e-999=0", TruthOverflow},
		{"42+1=44", TruthConstantFalse},
	} {
		for _, chunk := range []int{1, 7, len(tc.expr)} {
			ws.Reset(DefaultConfig())
			for i := 0; i < len(tc.expr); i += chunk {
				ws.FeedChunk([]byte(tc.expr[i:min(i+chunk, len(tc.expr))]))
			}
			ws.Finish()
			c := ws.EffectiveComposites()
			if len(c) == 0 || c[len(c)-1].Truth != tc.want || ws.Status.HasOverflow() {
				t.Errorf("expr=%q chunk=%d want %d, got %+v status=%d", tc.expr, chunk, tc.want, c, ws.Status)
				break
			}
		}
	}
}

func TestTransportFlushesEveryKindOfCarry(t *testing.T) {
	ws := NewWorkspace()
	for _, p := range []struct{ a, b string }{
		{"12'", "23=23"}, {"a/*", "*/ 23=23"}, {"9+", "-1=2"}, {"%2", "3=3"},
		{"( (", "1+2=3"}, {strings.Repeat(string(rune(96)), 3) + "\n", "90=90"},
		{string([]byte{0xc2}), string([]byte{0x85}) + "4=4"},
	} {
		ws.Reset(DefaultConfig())
		ws.FeedChunk([]byte(p.a))
		ws.InsertTransportBoundary()
		ws.FeedChunk([]byte(p.b))
		ws.Finish()
		solo := NewWorkspace()
		solo.Scan([]byte(p.b), DefaultConfig())
		for _, x := range ws.EffectiveIslands() {
			if x.RawStart < uint32(len(p.a)) && x.RawEnd > uint32(len(p.a)) || x.FieldID == 1 && x.FragMask&^solo.EffectiveFragments() != 0 {
				t.Fatalf("carry from %q to %q: %+v", p.a, p.b, x)
			}
		}
		want := solo.EffectiveComposites()
		for _, c := range ws.EffectiveComposites() {
			if c.FieldID != 1 {
				continue
			}
			c.FieldID = 0
			c.RawStart -= uint32(len(p.a))
			c.RawEnd -= uint32(len(p.a))
			if len(want) == 0 || c != want[0] {
				t.Fatalf("foreign context %+v for %q, %q; isolated %+v", c, p.a, p.b, want)
			}
			want = want[1:]
		}
		if len(want) > 0 {
			t.Fatalf("lost %q after %q: %+v", p.b, p.a, want)
		}
	}
}

func TestDecodedQuoteKeepsOriginalHalfOpenSpan(t *testing.T) {
	w := NewWorkspace()
	for _, q := range []string{"%27", "＇", `\u0027`} {
		b := []byte("42" + q + " ")
		w.Scan(b, DefaultConfig())
		a := w.DerivedAtoms()
		if len(a) != 2 || a[1].Kind != AtomQuote || a[1].RawStart != 2 || int(a[1].RawEnd) != len(b)-1 || a[1].Transform == 0 {
			t.Errorf("decoded delimiter %q: %+v", q, a)
		}
	}
}

func TestLocalBindingFollowsExpressionNotDocument(t *testing.T) {
	w := NewWorkspace()
	for _, x := range []struct {
		input                       string
		anchored, truth, terminated bool
	}{
		{"54' OR 30+2=32--", true, true, true},
		{"54' OR 30+2=32 and more words", false, false, false},
		{"54' OR 30+2=32 text follows", true, true, false},
		{"54' OR 30+2=39--", true, false, true},
		{"54' AND (2+3=5)", true, true, false},
		{"54' OR 7/0=7", false, false, false},
		{"54' other prose 11 OR 30+2=32", false, false, false},
		{"54' other prose 11 OR 30+2=32--", false, false, false},
	} {
		w.Scan([]byte(x.input), DefaultConfig())
		found := false
		for _, i := range w.EffectiveIslands() {
			h, b := i.Head, i.Binding
			if h.Kind != CompPredicateFragment || !b.Numeric || b.Edge == AtomNone {
				continue
			}
			found = true
			if !i.FragMask.Has(FragLeftOpenFragment) || h.RawStart != 0 || b.EdgeStart != 2 || h.RawEnd != b.OperandEnd || b.Terminated != x.terminated ||
				(b.OperandTruth == TruthConstantTrue) != x.truth || h.Truth != i.Truth || i.AtomCount == 0 {
				t.Errorf("incorrect binding for %q: %+v", x.input, i)
			}
		}
		if found != x.anchored {
			t.Errorf("anchored=%v for %q: %+v", found, x.input, w.EffectiveIslands())
		}
	}
}

func TestTopKRetainsBindingAfterPrefixEviction(t *testing.T) {
	w := NewWorkspace()
	const expr = "54' OR 30+2=32"
	p := strings.Repeat("example prose ", 1100) + strings.Repeat("2+4; ", 60)
	raw := []byte(p + expr + "--" + strings.Repeat(" text", 3110))
	w.Reset(DefaultConfig())
	for i := 0; i < len(raw); i += 37 {
		w.FeedChunk(raw[i:min(i+37, len(raw))])
	}
	w.Finish()
	for _, i := range w.EffectiveIslands() {
		if i.Head.Kind == CompPredicateFragment && i.Binding.Numeric && i.Binding.Terminated &&
			i.Binding.OperandTruth == TruthConstantTrue && int(i.Head.RawStart) == len(p) && string(raw[i.Head.RawStart:i.Head.RawEnd]) == expr {
			return
		}
	}
	t.Fatal("local relation lost beyond retained atom prefix")
}

func TestClauseRequiresContinuation(t *testing.T) {
	w := NewWorkspace()
	for _, v := range []string{"1e0UNION", "30px", "12em", "12UNION unknown", "3.4.5UNION SELECT 9", "500ms duration"} {
		w.Scan([]byte(v), DefaultConfig())
		for _, i := range w.EffectiveIslands() {
			if i.Head.Kind == CompClause {
				t.Fatalf("single suffix became a clause: %+v", i)
			}
		}
	}
	w.Scan([]byte("1e0UNION SELECT 9"), DefaultConfig())
	is := w.EffectiveIslands()
	if len(is) != 1 || is[0].Head.Kind != CompClause || is[0].Binding.Edge != AtomScientificNumberCandidate {
		t.Fatalf("missing structural continuation: %+v", is)
	}
}

func TestOnlyClosedSingleExpressionCarriesTruth(t *testing.T) {
	ws := NewWorkspace()
	for _, expr := range []string{"(3]=3", "(7 3)=3", "(2,3)=3", "[3]=3", "{3}=3", "obj[3]=3", "f(3)=3", "{{3}}=3"} {
		ws.Scan([]byte(expr), DefaultConfig())
		for _, c := range ws.EffectiveComposites() {
			if c.Truth == TruthConstantTrue || c.Truth == TruthConstantFalse {
				t.Fatalf("unproven reduction %q: %+v", expr, c)
			}
		}
	}
	ws.Scan([]byte("(1+2)=3"), DefaultConfig())
	cs := ws.EffectiveComposites()
	if len(cs) == 0 || cs[len(cs)-1].Truth != TruthConstantTrue {
		t.Fatalf("lost grouped constant: %+v", cs)
	}
}

func TestBoundedRecordPathAndAdjacentClosers(t *testing.T) {
	ws := NewWorkspace()
	const prefix = `{"entry":`
	for _, n := range []int{1, 2, 7, 16, 21, 24} {
		input := strings.Repeat(prefix, n) + "3" + strings.Repeat("}", n)
		ws.Reset(DefaultConfig())
		for i := 0; i < len(input); i++ {
			ws.FeedChunk([]byte(input[i : i+1]))
		}
		ws.Finish()
		if ws.Status.HasOverflow() || ws.EffectiveFragments().Has(FragUnmatchedDelimiter) || ws.Ledger.PeakStackDepth > MaxExprStackDepth {
			t.Fatalf("n=%d status=%d fragments=%x depth=%d", n, ws.Status, ws.EffectiveFragments(), ws.Ledger.PeakStackDepth)
		}
		groups, members := 0, 0
		for _, c := range ws.EffectiveComposites() {
			switch c.Kind {
			case CompGroupExpr:
				groups++
				if int(c.RawStart) != (n-groups)*len(prefix) || int(c.RawEnd) != len(input)-(n-groups) {
					t.Fatalf("group %d/%d %+v", groups, n, c)
				}
			case CompKeyValuePair:
				members++
				if int(c.RawStart) != (n-members)*len(prefix)+1 || int(c.RawEnd) != len(input)-(n-members)-1 {
					t.Fatalf("member %d/%d %+v", members, n, c)
				}
			case CompSubshellOrTemplate:
				t.Fatalf("record closers merged: %+v", c)
			}
		}
		if groups != n || members != n {
			t.Fatalf("lost %d groups or %d members", n-groups, n-members)
		}
	}
	for _, input := range []string{"{{item}}", "${item}", `{"x":{"y":2},"t":{{item}}}`, `f({"x":{"n":4}}, item)`, strings.Repeat("value.next[", 8) + "1" + strings.Repeat("]", 8)} {
		ws.Scan([]byte(input), DefaultConfig())
		if ws.Status.HasOverflow() || ws.EffectiveFragments().Has(FragUnmatchedDelimiter) {
			t.Errorf("%q: status=%d fragments=%x", input, ws.Status, ws.EffectiveFragments())
		}
	}
	for _, prefix := range []string{"(", "[", "a(", prefix} {
		ws.Scan([]byte(strings.Repeat(prefix, 3*MaxExprStackDepth)+"7"), DefaultConfig())
		if ws.Status&StatusOverflowDepth == 0 || !ws.Status.IsIncomplete() || ws.Ledger.PeakStackDepth > MaxExprStackDepth {
			t.Errorf("lost depth limit for %q", prefix)
		}
	}
}

func TestOperandGapsKeepEffectiveOrigin(t *testing.T) {
	w := NewWorkspace()
	for _, p := range []struct {
		mode InputMode
		gap  string
	}{{ModePayload, "\u0085"}, {ModeQuery, "%C2%85"}, {ModeForm, "%C2%85"}, {ModeJSON, `\u0085`},
		{ModePayload, "\u200b"}, {ModeQuery, "%E2%80%8C"}, {ModeForm, "%E2%80%8D"}, {ModeJSON, "\\u200b"}} {
		cfg := DefaultConfig()
		cfg.Mode = p.mode
		cfg.DeclaredOnly = p.mode != ModePayload
		data := []byte("4" + p.gap + "OR" + p.gap + "9-3=6")
		w.Scan(data, cfg)
		whole := w.ProjectVector()
		for n := 1; n <= len(data); n++ {
			w.Reset(cfg)
			for i := 0; i < len(data); i += n {
				w.FeedChunk(data[i:min(i+n, len(data))])
			}
			w.Finish()
			found := false
			for _, g := range w.EffectiveIslands() {
				b := g.Binding
				if g.Head.Kind != CompPredicateFragment || g.Head.Frag != FragIsolatedPredicate {
					continue
				}
				found = true
				if b.OperatorGap&BoundControlChar == 0 || b.OperandGap&BoundControlChar == 0 || b.OperatorStart != uint32(1+len(p.gap)) ||
					b.OperatorEnd != b.OperatorStart+2 || b.OperandStart != b.OperatorEnd+uint32(len(p.gap)) ||
					!b.Numeric || b.OperandTruth != TruthConstantTrue || b.OperandEnd != uint32(len(data)) {
					t.Fatalf("lost operand boundary: %+v", b)
				}
			}
			if !found || whole != w.ProjectVector() {
				t.Fatalf("missing local relationship mode=%d chunk=%d", p.mode, n)
			}
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("end\u200b"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("word"))
	w.Finish()
	for _, a := range w.EffectiveAtomsForCheck() {
		if a.FieldID == 1 && a.Transform&TransformControl != 0 {
			t.Fatalf("foreign format control: %+v", a)
		}
	}
}

func TestDeclaredTransportIsLexicalUntilDecoded(t *testing.T) {
	ws := NewWorkspace()
	cfg := DefaultConfig()
	cfg.DeclaredOnly = true
	cfg.Mode = ModeJSON
	// Adjacent record closers are not template delimiters. Wire quotes
	// must not expose arithmetic or operators inside string values.
	key := `{\"field\":`
	for _, input := range []string{strings.Repeat(key, 10) + `\"m/n\"` + strings.Repeat("}", 10),
		strings.Repeat("*.package ", 30), strings.Repeat("*.one.two ", 30)} {
		ws.Scan([]byte(input), cfg)
		if ws.Status.HasOverflow() {
			t.Fatalf("accumulated path siblings or wire escapes: status %x", ws.Status)
		}
	}
	for _, input := range []string{strings.Repeat("(", 24), strings.Repeat(`\u0028`, 24)} {
		ws.Scan([]byte(input), cfg)
		if !ws.Status.HasOverflow() || !ws.Status.IsIncomplete() {
			t.Fatal("depth failure missing")
		}
	}
	cfg.Budget.MaxAtoms = 3
	ws.Scan([]byte(`\u0028 a b c d`), cfg)
	if ws.Status&StatusOverflowAtoms == 0 {
		t.Fatal("lexical budget missing")
	}
}

func TestBoundedNamedScopesAndPathSegments(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct {
		input string
		kind  CompositeKind
		want  int
	}{
		{"tree/" + strings.Repeat("..\\src/", 20) + "view.txt", CompPathSequence, 20},
		{strings.Repeat("node { ", 22) + "item" + strings.Repeat(" }", 22), CompGroupExpr, 22},
		{strings.Repeat("call(field:=", 11) + "item" + strings.Repeat(")", 11), CompAssignmentExpr, 11},
	} {
		w.Reset(DefaultConfig())
		for i := 0; i < len(tc.input); i++ {
			w.FeedChunk([]byte(tc.input[i : i+1]))
		}
		w.Finish()
		got := 0
		for _, c := range w.EffectiveComposites() {
			if c.RawEnd > uint32(len(tc.input)) || c.RawEnd <= c.RawStart {
				t.Fatalf("invalid span %+v", c)
			}
			if c.Kind == tc.kind {
				got++
			}
		}
		if w.Status.HasOverflow() || w.Ledger.PeakStackDepth > MaxExprStackDepth || got < tc.want || w.EffectiveFragments().Has(FragUnmatchedDelimiter) {
			t.Errorf("kind=%v count=%d, status=%d depth=%d", tc.kind, got, w.Status, w.Ledger.PeakStackDepth)
		}
	}
	in := "pick(key:=value(2)+3,other:=7)"
	w.Scan([]byte(in), DefaultConfig())
	var spans []string
	for _, c := range w.EffectiveComposites() {
		if c.Kind == CompAssignmentExpr {
			spans = append(spans, in[c.RawStart:c.RawEnd])
		}
	}
	if strings.Join(spans, ";") != "key:=value(2)+3;other:=7" {
		t.Errorf("premature assignment binding %v", spans)
	}
	for _, pref := range []string{"call(name:=", "block { ", "(", "(2 + "} {
		w.Scan([]byte(strings.Repeat(pref, 48)+"x"), DefaultConfig())
		if !w.Status.HasOverflow() || !w.Status.IsIncomplete() {
			t.Fatalf("true nesting escaped the cap for %q", pref)
		}
	}
}

func TestResidualPercentIsOpaqueAtDeclaredDepth(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Mode, cfg.DeclaredOnly = ModeQuery, true
	w := NewWorkspace()
	for _, tc := range []struct {
		input            string
		residual, modulo int
	}{
		{"a%2520b%2500c", 2, 0},
		{"a%25AB", 1, 0},
		{"a%25F", 0, 1},
		{"a%252", 0, 1},
		{"a%25Fx", 0, 1},
		{"7%2520=7", 0, 1},
		{"7%253=1", 0, 1},
		{"a%20b", 0, 0},
	} {
		x := []byte(tc.input)
		for split := 0; split <= len(x); split++ {
			w.Reset(cfg)
			w.FeedChunk(x[:split])
			w.FeedChunk(x[split:])
			w.Finish()
			trips, mods := 0, 0
			atoms, bounds := w.DerivedAtoms(), w.DerivedBoundaries()
			for j, a := range atoms {
				if a.Op == OpMod {
					mods++
				}
				if a.Kind == AtomEscapeSequence {
					trips++
					if a.RawEnd-a.RawStart != 5 || a.Transform&TransformURLPercent == 0 ||
						bounds[j].KindMask&BoundEncodingEscape == 0 || !bounds[j].BlocksReduction() {
						t.Fatalf("escape origin %q %+v", tc.input, a)
					}
				}
			}
			if w.Status.IsIncomplete() || len(atoms) == 0 || atoms[len(atoms)-1].RawEnd != uint32(len(x)) || trips != tc.residual || mods != tc.modulo {
				t.Fatalf("%q split=%d status=%d trips=%d mod=%d", x, split, w.Status, trips, mods)
			}
		}
	}
}

func TestStructuralBoundariesAndTokenWidth(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct {
		input string
		want  []RoleMask
	}{
		{"O\u200bR\u200b④", []RoleMask{RoleLogicalOp, RoleNumericValue}},
		{"se\u200dlect\u200citem", []RoleMask{RoleProjection, RoleIdentifier}},
		{"un\u200bion\u200bſelect\u200b⓪", []RoleMask{RoleSetConnector, RoleProjection, RoleNumericValue}},
		{"ſеleсt", []RoleMask{RoleProjection}}, // mixed Cyrillic and Latin
		{"acc\u200bount42", []RoleMask{RoleIdentifier}},
		{"cаt", []RoleMask{RoleIdentifier}},
	} {
		for _, chunk := range []int{1, 2, 3, len(tc.input)} {
			cfg := DefaultConfig()
			w.Reset(cfg)
			b := []byte(tc.input)
			for i := 0; i < len(b); i += chunk {
				w.FeedChunk(b[i:min(i+chunk, len(b))])
			}
			w.Finish()
			ats := w.EffectiveAtomsForCheck()
			if len(ats) != len(tc.want) {
				t.Fatalf("chunk=%d %q: %d atoms, want %d", chunk, tc.input, len(ats), len(tc.want))
			}
			for i, a := range ats {
				if a.Roles&tc.want[i] == 0 || i > 0 && a.RawStart <= ats[i-1].RawEnd {
					t.Fatalf("chunk=%d %q atom %d got %v roles=%#x, want %#x", chunk, tc.input, i, a.Kind, a.Roles, tc.want[i])
				}
			}
		}
	}
	for _, s := range []string{"іѕ", "іſѕѕ", "оі", "order42", "ſelector", strings.Repeat("q", 65536) + "or"} {
		w.Scan([]byte(s), DefaultConfig())
		for _, a := range w.EffectiveAtomsForCheck() {
			if a.Kind == AtomKeywordCandidate {
				t.Errorf("%q became a structural token", s[:min(22, len(s))])
			}
		}
	}
}

func TestIncompleteSelectorsAreFlatAndUnknown(t *testing.T) {
	w := NewWorkspace()
	for _, sep := range []string{"..", "%2E%2E", "..%01"} {
		cfg := DefaultConfig()
		cfg.Mode = ModeQuery
		input := []byte(strings.Repeat(sep+"label", 80) + sep + "0x3D=61")
		w.Reset(cfg)
		for i := range input {
			w.FeedChunk(input[i : i+1])
		}
		w.Finish()
		if w.Status.HasOverflow() || !w.EffectiveFragments().Has(FragMissingOperand) {
			t.Errorf("prefix %q status %d fragments %x", sep, w.Status, w.EffectiveFragments())
		}
		for _, v := range w.EffectiveComposites() {
			if v.Truth == TruthConstantTrue || v.Truth == TruthConstantFalse {
				t.Fatalf("invalid selector folded: %+v", v)
			}
		}
	}
	for s, kind := range map[string]CompositeKind{"path.leaf": CompMemberAccess, "../one": CompPathSequence, "../../records/.config": CompPathSequence} {
		w.Scan([]byte(s), DefaultConfig())
		seen := false
		for _, v := range w.EffectiveComposites() {
			seen = seen || v.Kind == kind
		}
		if !seen {
			t.Fatalf("lost valid reduction %q", s)
		}
	}
}

func TestNegationAndHyphenatedNames(t *testing.T) {
	w := NewWorkspace()
	for _, part := range []string{" > not-ready", "=!active", "&.name"} {
		w.Scan([]byte("key"+strings.Repeat(part, 75)), DefaultConfig())
		if w.Status.HasOverflow() || w.Ledger.PeakStackDepth >= MaxExprStackDepth {
			t.Errorf("flat names %q used depth %d", part, w.Ledger.PeakStackDepth)
		}
	}
	for _, expr := range []string{"NOT 4=4", "NOT (5=5)", "!(3=3)"} {
		w.Scan([]byte(expr), DefaultConfig())
		c := w.EffectiveComposites()
		if len(c) == 0 || c[len(c)-1].Op != OpNot || c[len(c)-1].Truth != TruthConstantFalse {
			t.Errorf("lost negation in %q: %+v", expr, c)
		}
	}
	w.Scan([]byte(strings.Repeat("not ", MaxExprStackDepth+1)+"(1=2)"), DefaultConfig())
	if !w.Status.HasOverflow() {
		t.Error("genuine unary nesting must report overflow")
	}
}

// A child of a brace block may follow several sibling names or a
// completed condition. Neither consumes an argument frame of its own.
func TestCompletedBlockHeadersAreLocal(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct {
		head  string
		depth int
	}{
		{" first second child {", 19},
		{" state.phase == current {", 9},
	} {
		s := strings.Repeat(tc.head, tc.depth) + " total + 1 " + strings.Repeat("} ", tc.depth)
		for _, chunk := range []int{1, len(s)} {
			w.Reset(DefaultConfig())
			for i := 0; i < len(s); i += chunk {
				w.FeedChunk([]byte(s[i:min(i+chunk, len(s))]))
			}
			w.Finish()
			if w.Status.HasOverflow() || w.EffectiveFragments().Has(FragUnmatchedDelimiter) {
				t.Errorf("header %q depth %d status %d fragments %x", tc.head, tc.depth, w.Status, w.EffectiveFragments())
			}
			count := 0
			for _, c := range w.EffectiveComposites() {
				if c.Kind != CompGroupExpr {
					continue
				}
				count++
				if c.Truth == TruthConstantTrue || c.Truth == TruthConstantFalse || int(c.RawStart) != (tc.depth-count+1)*len(tc.head)-1 || int(c.RawEnd) != len(s)-1-2*(tc.depth-count) {
					t.Fatalf("header %q group %d invalid span or leaked truth %+v", tc.head, count, c)
				}
			}
			if count != tc.depth {
				t.Errorf("header %q closed %d of %d blocks", tc.head, count, tc.depth)
			}
		}
	}
}

func TestQualifiedWordOperatorsStayLocal(t *testing.T) {
	w := NewWorkspace()
	for _, part := range []string{"div.item ", "mod.element ", "div.item%20", "mod.element%20"} {
		input := []byte(strings.Repeat(part, 40))
		cfg := DefaultConfig()
		cfg.Mode = ModeQuery
		w.Reset(cfg)
		for i := range input {
			w.FeedChunk(input[i : i+1])
		}
		w.Finish()
		if w.Status.HasOverflow() {
			t.Errorf("qualified names %q overflow depth %d", part, w.Ledger.PeakStackDepth)
		}
		members := 0
		for _, c := range w.EffectiveComposites() {
			if c.Kind == CompMemberAccess {
				members++
			}
		}
		if members == 0 {
			t.Errorf("no qualified names for %q", part)
		}
	}
	for _, s := range []string{"8 div 2 = 4", "8div.5=16", "11 mod 3 = 2", "8 / 2 = 4", "11 % 3 = 2"} {
		w.Scan([]byte(s), DefaultConfig())
		cs := w.EffectiveComposites()
		if len(cs) == 0 || cs[len(cs)-1].Truth != TruthConstantTrue {
			t.Errorf("lost infix arithmetic %q", s)
		}
	}
}

func TestLeadingSelectorKeepsOnlyItsOwnOperand(t *testing.T) {
	w := NewWorkspace()
	for _, s := range []string{
		"{{title " + strings.Repeat("(or .X.Y (index $.X) ", 4) + ".Page" + strings.Repeat(")", 4) + "}}",
		"(.blue)=(.blue)", "(or .entry)=(or .entry)", "(.green.name)=(.green.name)",
	} {
		for _, chunk := range []int{1, 7, len(s)} {
			w.Reset(DefaultConfig())
			raw := []byte(s)
			for len(raw) > 0 {
				n := min(len(raw), chunk)
				w.FeedChunk(raw[:n])
				raw = raw[n:]
			}
			w.Finish()
			if w.Status.IsIncomplete() || w.Ledger.StackOverflows != 0 {
				t.Fatalf("unbound selector consumed operator stack: %v depth %d", w.Status, w.Ledger.PeakStackDepth)
			}
			for _, v := range w.EffectiveComposites() {
				if v.Truth == TruthConstantTrue || v.Truth == TruthConstantFalse {
					t.Fatalf("unknown selector exported a constant: %+v", v)
				}
			}
		}
	}
	// Dot pairs, fractional numbers and explicit member owners are
	// handled by their own productions.
	w.Scan([]byte("(.5+.5)=1"), DefaultConfig())
	if c := w.EffectiveComposites(); len(c) == 0 || c[len(c)-1].Truth != TruthConstantTrue {
		t.Fatal("lost fractional expression")
	}
	w.Scan([]byte("(palette.blue)"), DefaultConfig())
	if c := w.EffectiveComposites(); len(c) < 2 || c[0].Kind != CompMemberAccess || c[0].RawStart != 1 || c[0].RawEnd != 13 {
		t.Fatalf("lost owner: %+v", c)
	}
	n := MaxExprStackDepth + 1
	w.Scan([]byte(strings.Repeat("(", n)+".name"+strings.Repeat(")", n)), DefaultConfig())
	if w.Status&StatusOverflowDepth == 0 || !w.Status.IsIncomplete() {
		t.Fatal("real depth limit ignored")
	}
}
