package morpheme

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func limitStats(t *testing.T) func([]byte) *ragel.StreamStats {
	t.Helper()
	b := ragel.NewBuilder()
	b.RuleFlag(b.Flag("word"), b.Lit("word"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sc.Close() })
	return func(raw []byte) *ragel.StreamStats {
		if _, err := p.ScanStream(raw, 0, ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}, sc); err != nil {
			t.Fatal(err)
		}
		return &sc.Stats
	}
}

func TestProveLimitsScopes(t *testing.T) {
	stats := limitStats(t)
	fields := strings.Repeat("item(a,b) ", 24)
	deep := strings.Repeat("(", MaxExprStackDepth+1) + "x" + strings.Repeat(")", MaxExprStackDepth+1)
	for _, tc := range []struct {
		mode InputMode
		text string
		want bool
	}{
		{ModeHTTPField, "a#b " + fields, true},
		{ModeHTTPField, "a--b " + fields, true},
		{ModeForm, "a%2D%2Db+" + fields, true},
		{ModeQuery, "a%23b+" + fields, true},
		{ModeHTTPField, "a // note\n" + fields, true},
		{ModeQuery, "a%2F%2Fnote%0D" + fields, true},
		{ModeHTTPField, "a /* ' ( */ " + fields, true},
		{ModeHTTPField, "a<b " + fields, true},
		{ModeHTTPField, "a <= b " + fields, true},
		{ModeHTTPField, "<and x=1></and><or y=f(2)></or>", true},
		{ModeHTTPField, "a < (b > c)", false},
		{ModeForm, "a%3Cb+" + fields, true},
		{ModeHTTPField, "<a x=\"v\"></a><b y=f(1)></b>", true},
		{ModeQuery, "%3Ca+x%3D%22v%22%3E%3C%2Fa%3E%3Cb+y%3Df%281%29%3E%3C%2Fb%3E", true},
		{ModeHTTPField, "x=\"a\\\"b\\\\\" " + fields, true},
		{ModeQuery, "x%3D%22a%5C%22b%22+" + fields, true},
		{ModeQuery, "item_1%28123%2C45.6e-7%29", true},
		{ModeQuery, "item_1%28123%2C45.6e-7%5D", false},
		{ModeForm, "a%3D%22green+and+blue%22%26b%3D0x123F", true},
		{ModeQuery, "abc%29", false},
		{ModeJSON, `x=\"a\\\"b\" ` + fields, true},
		{ModeHTTPField, "'" + strings.Repeat("x", maxQuoteLookahead) + "' " + fields, true},
		{ModeHTTPField, "x='" + strings.Repeat("x", 128) + "' " + fields, true},
		{ModeHTTPField, "([x], {y:z})", true},
		{ModeHTTPField, strings.Repeat("a(b,c);", 100), true},
		{ModeHTTPField, "'" + strings.Repeat("x", maxQuoteLookahead+1) + "'", false},
		{ModeHTTPField, "x='abc\\'", false},
		{ModeHTTPField, "x='" + strings.Repeat("a", 128), false},
		{ModeQuery, "'" + strings.Repeat("!", maxQuoteLookahead) + "%27", false},
		{ModeJSON, "'" + strings.Repeat("!", maxQuoteLookahead) + `\u0027`, false},
		{ModeHTTPField, "a /* (", false},
		{ModeHTTPField, "([)]", false},
		{ModeHTTPField, "a(", false},
		{ModeHTTPField, "a)", false},
		{ModeHTTPField, "a--b " + deep, false},
		{ModeHTTPField, "a#b " + deep, false},
		{ModeHTTPField, "a // note\n" + deep, false},
		{ModeHTTPField, "a : /*gap*/ //" + deep, false},
		{ModeForm, "a%3A%2F%2F" + deep, false},
		{ModeQuery, strings.Repeat("%28", MaxExprStackDepth+1) + "x", false},
		{ModeJSON, strings.Repeat(`\u0028`, MaxExprStackDepth+1) + "x", false},
		{ModeHTTPField, "4'" + deep + "'", false},
		{ModeHTTPField, "word\"" + deep + "\"", false},
		{ModeHTTPField, "'" + deep + strings.Repeat("x", maxQuoteLookahead) + "'", false},
		{ModeHTTPField, "@in '" + deep + strings.Repeat("x", maxQuoteLookahead) + "'", false},
		{ModeHTTPField, strings.Repeat("!", MaxExprStackDepth+1) + "a", false},
		{ModeHTTPField, strings.Repeat("not ", MaxExprStackDepth+1) + "x", false},
		{ModeHTTPField, strings.Repeat("a", maxLimitProofBytes+1), false},
	} {
		raw := []byte(tc.text)
		st := stats(raw)
		got := (*IdentifierField)(nil).ProveLimits(raw, tc.mode, st)
		if got != tc.want || DeclaredFieldCannotOverflowASCII(raw, tc.mode) != tc.want {
			t.Errorf("mode %d len %d %.80q: proof=%v want %v", tc.mode, len(raw), raw, got, tc.want)
		}
	}
}

func TestStatsProveLimitsScopes(t *testing.T) {
	stats := limitStats(t)
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"plain short text", true},
		{"red (green, blue)", true},
		{"(a(b(c(d))))", true},
		{strings.Repeat("(a,b,c) ", 128), true},
		{strings.Repeat("[a,b,c] ", 128), true},
		{"{a:1,b:2,c:3}", true},
		{"(a < b)", false},
		{"(a//b)", false},
		{"([)]", false},
		{"(x", false},
		{"x)", false},
		{"'x", false},
		{"x=\"a\\\"", false},
		{strings.Repeat("(", MaxExprStackDepth+1) + strings.Repeat(")", MaxExprStackDepth+1), false},
		{strings.Repeat("not ", MaxExprStackDepth+1), false},
		{strings.Repeat("a!", MaxExprStackDepth+1), false},
		{strings.Repeat("0x", int(DefaultBudget().MaxAtoms)), false},
	} {
		raw := []byte(tc.text)
		st := stats(raw)
		if got := StatsProveLimits(len(raw), ModeHTTPField, st); got != tc.want {
			t.Errorf("len %d %.64q: stats=%v want %v", len(raw), raw, got, tc.want)
		}
	}
}

func TestLimitProofRequiresCompleteEvidence(t *testing.T) {
	stats := limitStats(t)
	raw := []byte(strings.Repeat("!", MaxExprStackDepth+1))
	st := stats(raw)
	st.Freq = [256]uint16{}
	if StatsProveLimits(len(raw), ModeHTTPField, st) {
		t.Fatal("missing histogram admitted a prefix chain")
	}
	if StatsProveLimits(len(raw), ModePayload, st) || DeclaredFieldCannotOverflowASCII([]byte("x"), ModePayload) {
		t.Fatal("undeclared view admitted")
	}

	// Before the closing escape is committed, the raw lane can replay
	// the entire lookahead. A normalized-only proof would miss it.
	raw = []byte("'" + strings.Repeat("!", maxQuoteLookahead) + "%27")
	w := NewWorkspace()
	if !w.DeclaredFieldOverflowsSinglePrechecked(raw, ModeQuery, false) {
		t.Fatal("expected a real overflow in the original spelling")
	}
	if ProveFieldLimits(raw, ModeQuery, stats(raw), nil, nil, true) {
		t.Fatal("accepted a replay on the raw lane")
	}
}

func TestLimitProofSoundness(t *testing.T) {
	stats := limitStats(t)
	full, exact := NewWorkspace(), NewWorkspace()
	proved, byStats, overflows := 0, 0, 0
	check := func(raw []byte, mode InputMode) {
		st := stats(raw)
		a := (*IdentifierField)(nil).ProveLimits(raw, mode, st)
		b := StatsProveLimits(len(raw), mode, st)
		cfg := DefaultConfig()
		cfg.Mode, cfg.DeclaredOnly = mode, true
		full.Reset(cfg)
		full.FeedChunk(raw)
		full.InsertTransportBoundary()
		full.Finish()
		if full.Status.HasOverflow() {
			overflows++
		}
		if a {
			proved++
		}
		if b {
			byStats++
		}
		if !a && !b {
			return
		}
		single, _ := SelectFieldViews(mode, len(raw), st, false, false)
		// The prechecked entry bypasses both proofs, even on short fields.
		if full.Status.IsIncomplete() || exact.DeclaredFieldOverflowsSinglePrechecked(raw, mode, single) {
			t.Fatalf("mode=%d n=%d proof=%v stats=%v status=%#x depth=%d %.200q", mode, len(raw), a, b, full.Status, full.Ledger.PeakStackDepth, raw)
		}
	}
	r := rand.New(rand.NewSource(684))
	parts := []string{
		"a", "x", " ", "2.0", "0x0", "e-", "-", "--", "#", "//", "/*", "*/", "\n", ":", "::", "<",
		">", "</", "/>", "<<", "=", "!=", ".", "..", "/", "\\", "!", "+", "*", "&", "|", "(", ")",
		"[", "]", "{", "}", "{{", "}}", "()", "(x)", "f(x,y)", ",", ";", "not ", "and ", "in ",
		"is ", "or ", "where ", "@", "$", "'", "\"", "\\\"", "%2F", "%28", "%22", "%3C", "%21",
		"%20", "\\u0028", "字",
	}
	for _, mode := range []InputMode{ModeHTTPField, ModeQuery, ModeForm, ModeJSON} {
		for _, prefix := range []string{"", "a#", "a--", "a<", "a://", "x='a\\'b' ", "a/*b*/", "1e--", "x%20", "%3C", "a\\u003C", "a(1;)", "x : //", "a -", "a<q>"} {
			for _, op := range []string{"!", "not ", " +", "(", "f(", "%21", "\\u0021"} {
				for i := MaxExprStackDepth - 3; i <= MaxExprStackDepth+2; i++ {
					check([]byte(prefix+strings.Repeat(op, i)+"x"), mode)
				}
			}
		}
		for i := 0; i < 2500; i++ {
			var text strings.Builder
			for j := r.Intn(32) + 1; j > 0; j-- {
				text.WriteString(parts[r.Intn(len(parts))])
			}
			if i%4 == 0 {
				text.WriteString(strings.Repeat("!", r.Intn(24)))
			}
			check([]byte(text.String()), mode)
		}
	}
	if proved == 0 || byStats == 0 || overflows == 0 {
		t.Fatalf("missing coverage: proof=%d stats=%d overflow=%d", proved, byStats, overflows)
	}
	t.Logf("proof=%d stats=%d overflow=%d", proved, byStats, overflows)
}

func TestLimitProofAllocs(t *testing.T) {
	raw := []byte("item(a,b) < word # " + strings.Repeat("f(a,b) ", 8))
	shallow := []byte(strings.Repeat("(a,b) ", 16))
	st := limitStats(t)(shallow)
	if got := testing.AllocsPerRun(100, func() {
		if !DeclaredFieldCannotOverflowASCII(raw, ModeHTTPField) || !StatsProveLimits(len(shallow), ModeHTTPField, st) {
			t.Fatal("expected both proofs")
		}
	}); got != 0 {
		t.Fatalf("allocations per proof pair: %g", got)
	}
}

func TestLimitChainCombinations(t *testing.T) {
	ws := NewWorkspace()
	r := rand.New(rand.NewSource(735377))
	parts := []string{
		"x", "1", "0x", "19.0", "a ", "1e-", "-", "--", "#", "//x\n", "/*x*/", "\n", ":", "::", "<",
		">", "</", "/>", "<<", "=", "!=", ".", "..", "/", "\\", "!", "+", "*", "&", "|", "()",
		"(x)", "f(x,y)", ",", ";", "not ", "and ", "in ", "is ", "or ", "where ", "@", "$", "''",
		"\"\"", "'x'", "x=y", "<a>", "</a>", "<and>", "</and>", "</or>", "<or>", "</not>", "><",
		"!x", "x.", "9", "{{a}}", "(a;b)", ".1", "e", "0.0e+", "%21", "%3C", "%2F", "+++", " : ",
		" and ", "foo-bar", "a&a", "!", "x+y", "x-y", "x.y", "x/>", " . ", "x#", "x--",
	}
	var approved int
	for i := 0; i < 20000; i++ {
		mode := ModeHTTPField
		if i%3 == 0 {
			mode = ModeQuery
		}
		var text strings.Builder
		d := r.Intn(5)
		text.WriteString(strings.Repeat("(", d))
		for j := r.Intn(17) + 1; j > 0; j-- {
			part := parts[r.Intn(len(parts))]
			text.WriteString(part)
			if r.Intn(15) == 0 {
				text.WriteString(strings.Repeat(part, r.Intn(13)))
			}
		}
		text.WriteString(strings.Repeat(")", d))
		raw := []byte(text.String())
		if !DeclaredFieldCannotOverflowASCII(raw, mode) {
			continue
		}
		approved++
		cfg := DefaultConfig()
		cfg.Mode, cfg.DeclaredOnly = mode, true
		for _, g := range []uint32{0, GrammarShiftReduce | GrammarASTCalls} {
			cfg.ActiveGrammars = g
			ws.Reset(cfg)
			ws.FeedChunk(raw)
			ws.InsertTransportBoundary()
			ws.Finish()
			if ws.Status.IsIncomplete() {
				t.Fatalf("mode=%d g=%d status=%#x depth=%d %.200q", mode, g, ws.Status, ws.Ledger.PeakStackDepth, raw)
			}
		}
	}
	if approved == 0 {
		t.Fatal("no balanced combinations proved")
	}
	t.Logf("approved=%d", approved)
}

func TestProveLimitsLineCommentNewline(t *testing.T) {
	raw := []byte("where//\n.0xin '" + strings.Repeat("(", 49) + "'")
	if DeclaredFieldCannotOverflowASCII(raw, ModeHTTPField) {
		t.Fatal("line comment newline bypass must not be proved safe")
	}
}
