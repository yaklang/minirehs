package morpheme

import (
	"bytes"
	"math"
	"slices"
	"strings"
	"testing"
)

func TestLexicalAtomsNumericAndOverflowComparison(t *testing.T) {
	ws := NewWorkspace()

	// 1. Isomorphic numeric tautologies across small integers, leading zeros, hex, negative, and 40-digit overflow!
	cases := []struct {
		name      string
		expr      string
		wantKind  CompositeKind
		wantTruth EvalTruth
	}{
		{"small_eq", "1 = 1", CompNumericComparison, TruthConstantTrue},
		{"large_eq", "987654321 = 987654321", CompNumericComparison, TruthConstantTrue},
		{"leading_zero_eq", "00042 = 42", CompNumericComparison, TruthConstantTrue},
		{"hex_vs_dec_eq", "0x10 = 16", CompNumericComparison, TruthConstantTrue},
		{"signed_neg_lt", "-15 < -3", CompNumericComparison, TruthConstantTrue},
		{"decimal_eq", "3.25 = 3.25", CompNumericComparison, TruthConstantTrue},
		{"scientific_eq", "1e2 = 100", CompNumericComparison, TruthConstantTrue},
		{"arith_fold_eq", "1 + 2 * 3 = 7", CompNumericComparison, TruthConstantTrue},
		{"arith_fold_neq", "10 - 3 = 9", CompNumericComparison, TruthConstantFalse},
		{"div_zero_invalid", "1 / 0", CompArithmeticExpr, TruthInvalid},
		{
			"overflow_35digit_lt",
			"9999999999999999999999999999999999 < 10000000000000000000000000000000000",
			CompNumericComparison,
			TruthConstantTrue,
		},
		{
			"overflow_35digit_tie_reports_overflow",
			"99999999999999999999999999999999991 = 99999999999999999999999999999999992",
			CompNumericComparison,
			TruthOverflow,
		},
	}

	for _, tc := range cases {
		ws.Scan([]byte(tc.expr), DefaultConfig())
		comps := ws.EffectiveComposites()
		if len(comps) == 0 {
			t.Fatalf("%s (%q): expected >=1 composite atom, got 0", tc.name, tc.expr)
		}
		last := comps[len(comps)-1]
		if last.Kind != tc.wantKind || last.Truth != tc.wantTruth {
			t.Fatalf("%s (%q): got (kind=%d, truth=%d), want (kind=%d, truth=%d)",
				tc.name, tc.expr, last.Kind, last.Truth, tc.wantKind, tc.wantTruth)
		}
	}
}

func TestDialectCoercionNotConflatedAndIdentityVerified(t *testing.T) {
	ws := NewWorkspace()

	// Cross-type string vs number ('1' = 1) MUST NOT be conflated into ConstantTrue or ConstantFalse!
	ws.Scan([]byte("'1' = 1"), DefaultConfig())
	comps := ws.EffectiveComposites()
	if len(comps) != 1 || comps[0].ValRel != ValRelDialectCoercion || comps[0].Truth != TruthUnknown {
		t.Fatalf("expected ('1' = 1) -> ValRelDialectCoercion + TruthUnknown, got %+v", comps)
	}

	// NULL = NULL -> TruthNull (not ConstantTrue)
	ws.Scan([]byte("NULL = NULL"), DefaultConfig())
	comps = ws.EffectiveComposites()
	if len(comps) != 1 || comps[0].Truth != TruthNull {
		t.Fatalf("expected (NULL = NULL) -> TruthNull, got %+v", comps)
	}

	// NULL IS NULL -> TruthConstantTrue
	ws.Scan([]byte("NULL IS NULL"), DefaultConfig())
	comps = ws.EffectiveComposites()
	if len(comps) != 1 || comps[0].Truth != TruthConstantTrue {
		t.Fatalf("expected (NULL IS NULL) -> TruthConstantTrue, got %+v", comps)
	}

	// Byte-verified local symbol identity: user_token = user_token -> ConstantTrue + StructSameIdentity
	ws.Scan([]byte("user_token = user_token"), DefaultConfig())
	comps = ws.EffectiveComposites()
	if len(comps) != 1 || comps[0].Truth != TruthConstantTrue {
		t.Fatalf("expected (user_token = user_token) -> TruthConstantTrue, got %+v", comps)
	}
	rels := ws.EffectiveRelations()
	foundSame := false
	for _, r := range rels {
		if r.StructKind == StructSameIdentity && r.Flags&RelFlagExactByteVerified != 0 {
			foundSame = true
		}
	}
	if !foundSame {
		t.Fatalf("expected StructSameIdentity with RelFlagExactByteVerified, got %+v", rels)
	}

	// Case-sensitive difference: UserToken = usertoken -> NOT proven identical!
	ws.Scan([]byte("UserToken = usertoken"), DefaultConfig())
	comps = ws.EffectiveComposites()
	if len(comps) != 1 || comps[0].Truth == TruthConstantTrue {
		t.Fatalf("expected case-distinct (UserToken = usertoken) NOT to fold to ConstantTrue, got %+v", comps)
	}
}

func TestFirstClassBoundaryEvidenceAndTransportIsolation(t *testing.T) {
	ws := NewWorkspace()

	// 1. Scientific number immediately adjoining keyword: "1e0UNION SELECT 1"
	ws.Scan([]byte("1e0UNION SELECT 1"), DefaultConfig())
	atoms := ws.PrimaryAtoms()
	bounds := ws.PrimaryBoundaries()
	if len(atoms) < 4 {
		t.Fatalf("expected >=4 atoms for '1e0UNION SELECT 1', got %d: %+v", len(atoms), atoms)
	}
	if atoms[0].Kind != AtomScientificNumberCandidate || atoms[1].Kind != AtomKeywordCandidate {
		t.Fatalf("expected [ScientificNumber(1e0), KeywordCandidate(UNION)], got [%v, %v]", atoms[0].Kind, atoms[1].Kind)
	}
	if bounds[1].KindMask&BoundNumIdent == 0 || bounds[1].Flags&BoundFlagContinuous == 0 {
		t.Fatalf("expected BoundNumIdent | BoundFlagContinuous between 1e0 and UNION, got mask=%#x flags=%#x",
			bounds[1].KindMask, bounds[1].Flags)
	}

	// 2. Comment-interrupted boundary: "1/**/OR/**/1=1"
	ws.Scan([]byte("1/**/OR/**/1=1"), DefaultConfig())
	comps := ws.EffectiveComposites()
	foundPred := false
	for _, c := range comps {
		if c.Kind == CompPredicateFragment && c.Truth == TruthConstantTrue && c.Flags&CompFlagHasLowConfBound != 0 {
			foundPred = true
		}
	}
	if !foundPred {
		t.Fatalf("expected PredicateFragment(ConstantTrue, HasLowConfBound) for '1/**/OR/**/1=1', got %+v", comps)
	}

	// 3. Hard TransportBoundary prevents cross-HTTP-field false syntax concatenation!
	// Field 1 ends with `1 +`, Field 2 begins with `2 = 3`.
	// Across TransportBoundary, they MUST NOT combine into `1 + 2 = 3`!
	ws.Reset(DefaultConfig())
	ws.FeedChunk([]byte("1 +"))
	ws.InsertTransportBoundary()
	ws.FeedChunk([]byte("2 = 3"))
	ws.Finish()

	for _, c := range ws.EffectiveComposites() {
		if c.Kind == CompArithmeticExpr {
			t.Fatalf("TransportBoundary violated: cross-field '1 +' and '2' reduced into ArithmeticExpr: %+v", c)
		}
		if c.Kind == CompNumericComparison && c.Truth == TruthConstantTrue {
			t.Fatalf("TransportBoundary violated: '2 = 3' falsely evaluated ConstantTrue via cross-field '1 +': %+v", c)
		}
	}
	if ws.EffectiveFragments()&fragBit(FragMissingOperand) == 0 {
		t.Fatalf("expected Field 1 '1 +' to record FragMissingOperand at TransportBoundary")
	}
}

func TestPhysicalChunkInvariance(t *testing.T) {
	inputs := []string{
		"1' OR '1'='1' -- comment",
		"SELECT/*split*/user_id, count(*) FROM orders WHERE amount >= 100.50 AND status != 'cancelled'",
		"%3Cscript%3Ealert(%22xss%22)%3C%2Fscript%3E",
		"１＇ ＯＲ ＇１＇＝＇１",
		"𝐬𝐞𝐥𝐞𝐜𝐭 * 𝐟𝐫𝐨𝐦 users 𝐰𝐡𝐞𝐫𝐞 1\u0085=\u00851",
		`{"query": "hello\u0027 OR 1=1", "emoji": "\uD83D\uDE00", "nested": [1, 2, 3]}`,
		"&lt;img src=x onerror=&#x61;&#x6c;&#x65;&#x72;&#x74;(1)&gt;",
		"你好，请问（2026年）订单状态：image_001.png 正常！",
	}

	chunkSizes := []int{1, 2, 3, 5, 7, 13, 64}
	wsFull := NewWorkspace()
	wsChunk := NewWorkspace()

	for _, inp := range inputs {
		raw := []byte(inp)
		cfg := DefaultConfig()
		if strings.Contains(inp, "%3C") {
			cfg.Mode = ModeQuery
		} else if strings.HasPrefix(inp, "{") {
			cfg.Mode = ModeJSON
		}

		wsFull.Scan(raw, cfg)
		vecFull := wsFull.ProjectVector()
		atomsFull := append([]Atom(nil), wsFull.PrimaryAtoms()...)
		drvAtomsFull := append([]Atom(nil), wsFull.DerivedAtoms()...)
		compsFull := append([]CompositeAtom(nil), wsFull.EffectiveComposites()...)

		for _, cs := range chunkSizes {
			wsChunk.Reset(cfg)
			for off := 0; off < len(raw); off += cs {
				end := off + cs
				if end > len(raw) {
					end = len(raw)
				}
				wsChunk.FeedChunk(raw[off:end])
			}
			wsChunk.Finish()
			vecChunk := wsChunk.ProjectVector()

			// 1. Exact IEEE-754 bit-for-bit Semantic128 vector equality across arbitrary chunk sizes!
			for d := 0; d < DimSemantic128; d++ {
				if math.Float32bits(vecFull[d]) != math.Float32bits(vecChunk[d]) {
					t.Fatalf("chunk=%d input=%q: vector dim %d (%s) mismatch: full=%v vs chunk=%v",
						cs, inp, d, FeatureNames128()[d], vecFull[d], vecChunk[d])
				}
			}

			// 2. Exact Primary & Derived Atom sequence equality!
			atomsChunk := wsChunk.PrimaryAtoms()
			if len(atomsFull) != len(atomsChunk) {
				t.Fatalf("chunk=%d input=%q: primary atom count full=%d vs chunk=%d", cs, inp, len(atomsFull), len(atomsChunk))
			}
			for i := range atomsFull {
				if atomsFull[i] != atomsChunk[i] {
					t.Fatalf("chunk=%d input=%q: primary atom[%d] full=%+v vs chunk=%+v", cs, inp, i, atomsFull[i], atomsChunk[i])
				}
			}

			drvChunk := wsChunk.DerivedAtoms()
			if len(drvAtomsFull) != len(drvChunk) {
				t.Fatalf("chunk=%d input=%q: derived atom count full=%d vs chunk=%d", cs, inp, len(drvAtomsFull), len(drvChunk))
			}

			// 3. Exact CompositeAtom sequence equality!
			compsChunk := wsChunk.EffectiveComposites()
			if len(compsFull) != len(compsChunk) {
				t.Fatalf("chunk=%d input=%q: composite count full=%d vs chunk=%d", cs, inp, len(compsFull), len(compsChunk))
			}
			for i := range compsFull {
				if compsFull[i] != compsChunk[i] {
					t.Fatalf("chunk=%d input=%q: composite[%d] full=%+v vs chunk=%+v", cs, inp, i, compsFull[i], compsChunk[i])
				}
			}
		}
	}
}

func TestMultilingualWidecharControlAndZeroWidthHandling(t *testing.T) {
	ws := NewWorkspace()

	// 1. Fullwidth SQL tautology recovers PredicateFragment(ConstantTrue) with raw byte provenance!
	fwSQL := "１＇ ＯＲ １＝１"
	ws.Scan([]byte(fwSQL), DefaultConfig())
	if !ws.DerivedChanged() {
		t.Fatalf("expected DerivedChanged()=true on fullwidth input")
	}
	vecFW := ws.ProjectVector()
	if vecFW[15] == 0 || vecFW[56] == 0 {
		t.Fatalf("expected fullwidth_compat_signal>0 and truth_constant_true>0, got v[15]=%v v[56]=%v", vecFW[15], vecFW[56])
	}

	// 2. C1 NEL (U+0085) whitespace bypass: "1\u0085OR\u00851=1"
	ws.Scan([]byte("1\u0085OR\u00851=1"), DefaultConfig())
	vecNEL := ws.ProjectVector()
	if vecNEL[24] == 0 || vecNEL[40] == 0 || vecNEL[56] == 0 {
		t.Fatalf("expected C1 NEL control boundary + PredicateFragment + ConstantTrue, got ctrl=%v pred=%v true=%v",
			vecNEL[24], vecNEL[40], vecNEL[56])
	}

	// 3. Zero-width splitter inside keyword: "1 OR\u200B 1=1" and "sel\u200Bect(1)"
	ws.Scan([]byte("sel\u200Bect(1)"), DefaultConfig())
	compsZW := ws.EffectiveComposites()
	if len(compsZW) == 0 || compsZW[0].Kind != CompFunctionCall {
		t.Fatalf("expected zero-width split 'sel\\u200Bect(1)' to recover FunctionCall in derived lane, got %+v", compsZW)
	}

	// 4. Cyrillic homoglyph mixed inside single ASCII identifier token: "s\u0435lect" (Cyrillic 'е' U+0435)
	ws.Scan([]byte("s\u0435lect 1=1"), DefaultConfig())
	vecHomo := ws.ProjectVector()
	if vecHomo[14] == 0 {
		t.Fatalf("expected mixed_script_token_signal > 0 on 's\\u0435lect', got 0")
	}

	// 5. Benign Chinese + English natural prose MUST NOT trigger mixed_script_token_signal or attack predicates!
	benignCN := "你好，请问 2026 年 Nginx 访问日志 image_001.png 状态：正常！"
	ws.Scan([]byte(benignCN), DefaultConfig())
	vecCN := ws.ProjectVector()
	if vecCN[14] != 0 {
		t.Fatalf("benign Chinese+English prose falsely triggered mixed_script_token_signal=%v", vecCN[14])
	}
	if vecCN[13] == 0 || ws.EffectiveLanguages().Dominant != LangProseDoc {
		t.Fatalf("expected CJK prose ratio > 0 and Dominant=LangProseDoc, got cjk=%v dom=%v",
			vecCN[13], ws.EffectiveLanguages().Dominant)
	}
}

func TestPartialASTFragmentsAndAntiDilutionTopKIslands(t *testing.T) {
	ws := NewWorkspace()

	// 1. Left-open isolated predicate with trailing comment (`' OR 1=1--`)
	ws.Scan([]byte("' OR 1=1--"), DefaultConfig())
	fm := ws.EffectiveFragments()
	if fm&fragBit(FragLeftOpenFragment) == 0 || fm&fragBit(FragRightOpenFragment) == 0 {
		t.Fatalf("expected LeftOpenFragment and RightOpenFragment on `' OR 1=1--`, got mask=%#x", fm)
	}

	// 2. Incomplete function call (`eval(atob('aGVsbG8='`) — must NOT hallucinate closing `)`!
	ws.Scan([]byte("eval(atob('aGVsbG8='"), DefaultConfig())
	fm = ws.EffectiveFragments()
	if fm&fragBit(FragIncompleteCall) == 0 || fm&fragBit(FragOpenExpression) == 0 {
		t.Fatalf("expected FragIncompleteCall | FragOpenExpression, got mask=%#x", fm)
	}

	// 3. Detached HTML event attribute (`onload=alert(1)`) without `<tag`
	ws.Scan([]byte("onload=alert(1)"), DefaultConfig())
	fm = ws.EffectiveFragments()
	if fm&fragBit(FragDetachedAttribute) == 0 {
		t.Fatalf("expected FragDetachedAttribute on 'onload=alert(1)', got mask=%#x", fm)
	}

	// 4. Anti-Dilution Top-K Island Test: embed `1' OR 1=1--` inside 16 KB of normal English prose!
	prose := bytes.Repeat([]byte("The quarterly financial report shows steady growth across cloud services. "), 120)
	var diluted []byte
	diluted = append(diluted, prose...)
	diluted = append(diluted, []byte(" 1' OR 1=1-- ")...)
	diluted = append(diluted, prose...)

	ws.Scan(diluted, DefaultConfig())
	vecDiluted := ws.ProjectVector()
	// island_max_salience (v[60]) must stay >= 0.80 despite 18 KB of surrounding prose!
	if vecDiluted[60] < 0.80 {
		t.Fatalf("Top-K Grammar Island diluted by long prose: island_max_salience=%v (<0.80)", vecDiluted[60])
	}
}

func TestResourceBudgetOverflowNeverSilent(t *testing.T) {
	ws := NewWorkspace()

	// 1. Tight MaxAtoms budget -> StatusOverflowAtoms + IsIncomplete() == true
	cfg := DefaultConfig()
	cfg.Budget.MaxAtoms = 5
	ws.Scan([]byte("1 + 2 + 3 + 4 + 5 + 6 + 7"), cfg)
	if ws.Status&StatusOverflowAtoms == 0 || !ws.Status.IsIncomplete() {
		t.Fatalf("expected StatusOverflowAtoms and IsIncomplete()=true, got status=%#x", ws.Status)
	}

	// 2. Tight MaxStackDepth budget on deeply nested parentheses -> StatusOverflowDepth + IsIncomplete() == true
	cfg2 := DefaultConfig()
	cfg2.Budget.MaxStackDepth = 4
	ws.Scan([]byte("((((((1 + 2))))))"), cfg2)
	if ws.Status&StatusOverflowDepth == 0 || !ws.Status.IsIncomplete() || ws.Ledger.StackOverflows == 0 {
		t.Fatalf("expected StatusOverflowDepth on deep nesting, got status=%#x overflows=%d",
			ws.Status, ws.Ledger.StackOverflows)
	}

	// 3. Tight MaxInputBytes budget -> StatusOverflowBytes + StatusTruncated
	cfg3 := DefaultConfig()
	cfg3.Budget.MaxInputBytes = 10
	ws.Scan([]byte("SELECT * FROM users WHERE id = 1"), cfg3)
	if ws.Status&StatusOverflowBytes == 0 || !ws.Status.IsIncomplete() {
		t.Fatalf("expected StatusOverflowBytes, got status=%#x", ws.Status)
	}
}

func TestDeclaredFieldOverflowParity(t *testing.T) {
	full, limits := NewWorkspace(), NewWorkspace()
	for _, mode := range []InputMode{ModeForm, ModeQuery, ModeJSON, ModeHTTPField} {
		cfg := DefaultConfig()
		cfg.Mode, cfg.DeclaredOnly = mode, true
		check := func(text string) {
			t.Helper()
			raw := []byte(text)
			full.Reset(cfg)
			full.FeedChunk(raw)
			full.InsertTransportBoundary()
			full.Finish()
			if got := limits.DeclaredFieldOverflows(raw, mode); got != full.Status.HasOverflow() {
				t.Fatalf("mode %d length %d: limits=%t full=%#x", mode, len(raw), got, full.Status)
			}
		}
		for _, head := range []string{"%20", "%28", "%2f", "%7b", "%1B", "%E2%80%8B", "%Q1", "+", "ref%20"} {
			for _, depth := range []int{1, MaxExprStackDepth - 1, MaxExprStackDepth, MaxExprStackDepth + 1} {
				check(head + strings.Repeat("%28", depth) + "v")
				check(head + strings.Repeat("(", depth) + "v)")
				check(head + strings.Repeat("1 + 2 * ", depth) + "3")
			}
		}
		for _, n := range []int{4095, 4096, 4097, int(cfg.Budget.MaxDecodeBytes) + 4} {
			check("%2F" + strings.Repeat("a", n-3))
		}
		check("plain value")
		check(strings.Repeat("/", MaxExprStackDepth+2))
		check(strings.Repeat("=", 2*MaxExprStackDepth+2))
		check(strings.Repeat("+", MaxExprStackDepth+2))
		check(strings.Repeat("and ", MaxExprStackDepth+2))
		check("https%3A%2F%2Fexample.com%2Fa%2Fb%2Fc%3Fx%3D1%26y%3D2%26z%3D3%26w%3D4%26u%3D5%26v%3D6")
		if mode == ModeQuery || mode == ModeForm {
			url := []byte("https%3A%2F%2Fexample.com%2Fa%2Fb%2Fc%3Fx%3D1%26y%3D2%26z%3D3%26w%3D4%26u%3D5%26v%3D6")
			if !DeclaredFieldCannotOverflowASCII(url, mode) {
				t.Fatalf("mode %d: expected ProveLimits to certify multi-param encoded URL without fallback", mode)
			}
		}
		if DeclaredFieldCannotOverflowASCII([]byte(strings.Repeat("/", MaxExprStackDepth+2)), mode) {
			t.Fatalf("mode %d: ProveLimits must never certify consecutive slashes overflow", mode)
		}
		if DeclaredFieldCannotOverflowASCII([]byte(strings.Repeat("=", 2*MaxExprStackDepth+2)), mode) {
			t.Fatalf("mode %d: ProveLimits must never certify consecutive equals overflow", mode)
		}
	}
}

func TestStructuralIsomorphismVectorSimilarity(t *testing.T) {
	ws := NewWorkspace()

	// Isomorphic expressions with completely different numbers & variable names
	// should have much smaller L2 vector distance than literally overlapping non-isomorphic prose!
	ws.Scan([]byte("alpha_id = 12345 OR 10 = 10"), DefaultConfig())
	vIso1 := ws.ProjectVector()

	ws.Scan([]byte("zeta_key = 9876543 OR 42 = 42"), DefaultConfig())
	vIso2 := ws.ProjectVector()

	ws.Scan([]byte("alpha_id 12345 order total 10 items shipped"), DefaultConfig())
	vNonIso := ws.ProjectVector()

	distIso := l2Dist(vIso1, vIso2)
	distNonIso := l2Dist(vIso1, vNonIso)
	if distIso >= distNonIso*0.5 {
		t.Fatalf("expected isomorphic pair distance (%v) << literal-similar non-isomorphic distance (%v)",
			distIso, distNonIso)
	}
}

func l2Dist(a, b Semantic128) float64 {
	var sum float64
	for i := 0; i < DimSemantic128; i++ {
		d := float64(a[i] - b[i])
		sum += d * d
	}
	return math.Sqrt(sum)
}

func BenchmarkMorphemeScanZeroAlloc(b *testing.B) {
	ws := NewWorkspace()
	cfg := DefaultConfig()
	payload := []byte("1' OR (SELECT count(*) FROM users WHERE role='admin' AND 10+5=15) > 0 -- ")
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ws.Scan(payload, cfg)
		_ = ws.ProjectVector()
	}
}

func TestIdentifierRunsRespectBudgets(t *testing.T) {
	// A layout observer takes the ordinary per-rune path. No input in
	// this table has a layout event or a record separator.
	fast, observed := NewWorkspace(), NewWorkspace()
	for _, text := range []string{
		"prefix%20Long_AbC0123456789_" + strings.Repeat("item", 28),
		"alpha%41beta%25more_text",
		"word%20汉字NextPart",
		"early_" + strings.Repeat("word ", AtomRingSize+1) + "%20tail_abc",
	} {
		raw := []byte(text)
		for _, limits := range [][2]uint32{{8, 500}, {120, 500}, {500, 1}, {500, 8}, {500, 500}} {
			c := DefaultConfig()
			c.Mode = ModeForm
			c.Budget.MaxInputBytes, c.Budget.MaxDecodeBytes = limits[0], limits[1]
			fast.Scan(raw, c)
			observed.Reset(c)
			observed.ObserveLayout()
			observed.FeedChunk(raw)
			observed.Finish()
			if fast.Status != observed.Status || fast.Ledger != observed.Ledger ||
				!slices.Equal(fast.PrimaryAtoms(), observed.PrimaryAtoms()) ||
				!slices.Equal(fast.DerivedAtoms(), observed.DerivedAtoms()) ||
				fast.ProjectVector() != observed.ProjectVector() {
				t.Fatalf("identifier reduction changed for limits %v on %q", limits, text)
			}
		}
	}
}

func TestBoundaryCounterScope(t *testing.T) {
	w := NewWorkspace()
	ln := &w.lanes[0]
	want := ln.boundBitCounts
	for _, mask := range []BoundaryMask{0, 1, BoundPhysicalChunk, 1 << 63, 1<<23 | 1<<7 | 1<<2, ^BoundaryMask(0)} {
		b := BoundaryEvidence{KindMask: mask}
		w.recordBoundaryStats(ln, b)
		for i := range want {
			if b.EffectiveKindMask()&(1<<i) != 0 {
				want[i]++
			}
		}
		if ln.boundBitCounts != want {
			t.Fatalf("mask %x got %v want %v", mask, ln.boundBitCounts, want)
		}
	}
}
