package ragel

import (
	"bytes"
	"strings"
	"testing"
)

func buildMorphemeParityProgram(t *testing.T, withCallback bool) *Program {
	t.Helper()
	b := NewBuilder()
	b.DecodeSplitPrefixes("javascript", "vbscript", "http", "https", "data", "file", "ftp", "gopher", "ldap", "ldaps", "jar", "rmi", "dict", "php")
	fSel := b.Flag("sel")
	b.RuleFlag(fSel, b.LitI("select"))
	if withCallback {
		fCb := b.Flag("cb_marker")
		b.OnMatch(b.LitI("yield_here"), func(c *ActionCtx) {
			c.SetFlag(fCb)
		})
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func TestMorphemeAndSingleLayerURLParity(t *testing.T) {
	cases := []struct {
		name          string
		input         []byte
		wantSingleURL bool
		wantUpper     bool
		wantCompMask  uint32
		wantPairMask  uint32
		wantTruthTrue bool
		wantOverflow  bool
	}{
		{
			name:  "empty",
			input: nil,
		},
		{
			name:          "url_upper_hex_lower_decoded",
			input:         []byte("https%3A%2F%2Fexample.com%2Fapi%2Fv1%3Fpage%3D2%26sort%3Dasc"),
			wantSingleURL: true,
			wantUpper:     false,
		},
		{
			name:          "url_decoded_uppercase_A",
			input:         []byte("user%3D%41dmin%26role%3Dguest"),
			wantSingleURL: true,
			wantUpper:     true,
		},
		{
			name:          "url_literal_uppercase",
			input:         []byte("User%3Dadmin%26role%3Dguest"),
			wantSingleURL: true,
			wantUpper:     true,
		},
		{
			name:          "url_query_plus",
			input:         []byte("hello+world%21+2026"),
			wantSingleURL: true,
			wantUpper:     false,
		},
		{
			name:          "url_double_encoded",
			input:         []byte("..%252f..%252fetc%252fpasswd"),
			wantSingleURL: false,
			wantPairMask:  MorphPairPercent25 | MorphPairDoubleDotSlash,
		},
		{
			name:          "url_residual_invalid_percent",
			input:         []byte("discount%3D50%+off"),
			wantSingleURL: false,
		},
		{
			name:          "url_nul_byte",
			input:         []byte("avatar.php%00.png"),
			wantSingleURL: false,
			wantPairMask:  MorphPairPercent00,
		},
		{
			name:          "url_split_uri_scheme",
			input:         []byte("java%0ascript:alert(1)"),
			wantSingleURL: false,
			wantCompMask:  1 << MorphCompFuncCall,
		},
		{
			name:          "sqli_tautology_and_semi_dash",
			input:         []byte("1' OR 0042 = 42; -- comment"),
			wantCompMask:  (1 << MorphCompNumericCmp) | (1 << MorphCompLogicalExpr),
			wantPairMask:  MorphPairSemiDashComment,
			wantTruthTrue: true,
		},
		{
			name:          "huge_integer_magkey_tautology",
			input:         []byte("9999999999999999999999999 = 0009999999999999999999999999"),
			wantCompMask:  1 << MorphCompNumericCmp,
			wantTruthTrue: true,
		},
		{
			name:          "fullwidth_and_math_alpha_fold",
			input:         []byte("１＝＝１ ｜｜ \xf0\x9d\x90\x80(\xef\xbc\x91)"),
			wantCompMask:  (1 << MorphCompNumericCmp) | (1 << MorphCompFuncCall),
			wantTruthTrue: true,
		},
		{
			name:         "template_and_double_underscore",
			input:        []byte(`{"tok":"eyJhbGciOiJub25lIn0.e30.","tpl":"{{__proto__.x}}","expr":"${ref:scheme://x}"}`),
			wantPairMask: MorphPairDoubleBrace | MorphPairDoubleUnderscore | MorphPairDollarBrace | MorphPairProtoSlash | MorphPairBracePair,
		},
		{
			name:          "callback_yield_midstream",
			input:         []byte("prefix%20yield_here%201=1;--"),
			wantSingleURL: true,
			wantCompMask:  1 << MorphCompNumericCmp,
			wantPairMask:  MorphPairSemiDashComment,
			wantTruthTrue: true,
		},
		{
			name:  "invalid_truncated_utf8",
			input: []byte("abc\xe2\x80"),
		},
		{
			name:         "depth_overflow",
			input:        []byte(strings.Repeat("(", 20) + "1=1" + strings.Repeat(")", 20)),
			wantOverflow: true,
		},
		{
			name:         "atoms_overflow",
			input:        bytes.Repeat([]byte(";"), 70000),
			wantOverflow: true,
		},
		{
			name:         "bytes_overflow",
			input:        bytes.Repeat([]byte("a"), (1<<20)+16),
			wantOverflow: true,
		},
	}

	for _, withCB := range []bool{false, true} {
		p := buildMorphemeParityProgram(t, withCB)
		sc1, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		scBatch := make([]*Scratch, len(cases))
		batchInputs := make([][]byte, len(cases))
		for i := range cases {
			scBatch[i], err = p.NewScratch()
			if err != nil {
				t.Fatal(err)
			}
			batchInputs[i] = cases[i].input
		}

		opts := StreamOptions{
			EnableInlineDecode: true,
			MaxDecodeBytes:     32768,
			EnableBase64Peek:   true,
			CollectMorphology:  true,
			EnableSketch12:     true,
			EnableMorpheme:     true,
		}

		if err := p.ScanStreamBatch(batchInputs, 0, opts, scBatch); err != nil {
			t.Fatalf("ScanStreamBatch(withCB=%v): %v", withCB, err)
		}

		for idx, tc := range cases {
			if _, err := p.ScanStream(tc.input, 0, opts, sc1); err != nil {
				t.Fatalf("%s: ScanStream: %v", tc.name, err)
			}

			var goMorph MorphemeSummary
			scanMorphemeDualGo(&goMorph, tc.input, sc1.NormBytes(), &sc1.Stats)

			if sc1.Morpheme != goMorph {
				t.Fatalf("%s (withCB=%v): ScanStream Morpheme != PureGo:\n got: %+v\nwant: %+v", tc.name, withCB, sc1.Morpheme, goMorph)
			}
			if scBatch[idx].Morpheme != goMorph {
				t.Fatalf("%s (withCB=%v): ScanStreamBatch Morpheme != PureGo:\n got: %+v\nwant: %+v", tc.name, withCB, scBatch[idx].Morpheme, goMorph)
			}
			if sc1.Stats.SingleLayerURL != tc.wantSingleURL || scBatch[idx].Stats.SingleLayerURL != tc.wantSingleURL {
				t.Fatalf("%s (withCB=%v): SingleLayerURL single=%v batch=%v want=%v (URLEnc=%d NormLen=%d Nested=%d)",
					tc.name, withCB, sc1.Stats.SingleLayerURL, scBatch[idx].Stats.SingleLayerURL, tc.wantSingleURL,
					sc1.Stats.URLEncBytes, sc1.Stats.NormLen, sc1.Stats.NestedLayers)
			}
			if sc1.Stats.URLDecodedUpper != tc.wantUpper || scBatch[idx].Stats.URLDecodedUpper != tc.wantUpper {
				t.Fatalf("%s (withCB=%v): URLDecodedUpper single=%v batch=%v want=%v",
					tc.name, withCB, sc1.Stats.URLDecodedUpper, scBatch[idx].Stats.URLDecodedUpper, tc.wantUpper)
			}
			if sc1.Morpheme.CompMask&tc.wantCompMask != tc.wantCompMask {
				t.Fatalf("%s: CompMask=%#x missing %#x", tc.name, sc1.Morpheme.CompMask, tc.wantCompMask)
			}
			if sc1.Morpheme.PairFlags&tc.wantPairMask != tc.wantPairMask {
				t.Fatalf("%s: PairFlags=%#x missing %#x", tc.name, sc1.Morpheme.PairFlags, tc.wantPairMask)
			}
			if tc.wantTruthTrue && (sc1.Morpheme.TruthMask&(1<<MorphTruthTrue)) == 0 {
				t.Fatalf("%s: expected TruthTrue in TruthMask=%#x", tc.name, sc1.Morpheme.TruthMask)
			}
			if tc.wantOverflow && !sc1.Morpheme.Status.HasOverflow() {
				t.Fatalf("%s: expected HasOverflow, got Status=%#x", tc.name, sc1.Morpheme.Status)
			}

			// Verify dirty-flag reset clears Morpheme when EnableMorpheme is false on reuse.
			offOpts := opts
			offOpts.EnableMorpheme = false
			if _, err := p.ScanStream([]byte("plain"), 0, offOpts, sc1); err != nil {
				t.Fatal(err)
			}
			if sc1.Morpheme != (MorphemeSummary{}) {
				t.Fatalf("%s: expected zero MorphemeSummary after reset with EnableMorpheme=false, got %+v", tc.name, sc1.Morpheme)
			}
		}

		// Verify steady-state 0 allocs/op.
		payload := []byte("id=1024%20OR%201%3D1%3B--&tok=eyJhbGciOiJub25lIn0.e30.")
		allocs := testing.AllocsPerRun(100, func() {
			_, _ = p.ScanStream(payload, 0, opts, sc1)
		})
		if allocs != 0 {
			t.Fatalf("withCB=%v: expected 0 allocs/op, got %v", withCB, allocs)
		}
	}
}

func TestPrecompiledReactiveMorphemeParity(t *testing.T) {
	b := NewBuilder()
	fDummy := b.Flag("dummy")
	b.RuleFlag(fDummy, b.LitI("dummy_sentinel"))

	// 1. Vocabulary & 64-bit word classes (including dunders, JSON keys, Mongo ops).
	clsProto := b.MorphemeClass("proto_keys", "__proto__", "constructor", "prototype")
	clsMongo := b.MorphemeClass("mongo_quoted", "$where", "$gt", "$ne", "$regex")
	clsExec := b.MorphemeClass("exec_callees", "eval", "settimeout", "setinterval", "function")
	clsFields := b.MorphemeClass("json_fields", "role", "is_admin", "access_token", "__viewstate")
	wWhere := b.MorphemeWord("where")

	// R0: Unified unquoted OR JSON-quoted dunder/proto key: __proto__ / "__proto__" followed by ':' or '[' or '.'
	rProto := b.AddMorphemeRule("proto_access",
		MorphStepClass(clsProto),
		MorphStepFam((1<<MorphFamOperator)|(1<<MorphFamDelimiter)),
	)
	// R1: JSON quoted Mongo operator {"$where": ...}
	rMongoQuoted := b.AddMorphemeRule("mongo_quoted_op",
		MorphStepClass(clsMongo).ClosedString(),
		MorphStepPunct(':'),
	)
	// R2: Unquoted Mongo operator $where (decomposed via ParseMorphemePhrase)
	rMongoPhrase := b.AddMorphemeRule("mongo_unquoted_phrase",
		b.ParseMorphemePhrase("$where")...,
	)
	// R3: Spring4Shell dotted phrase class.module.classloader
	rSpringPhrase := b.AddMorphemeRule("spring_classloader_phrase",
		b.ParseMorphemePhrase("class.module.classloader")...,
	)
	// R4: Bounded 16-slot ring lookbehind: same string/ident tautology ('x' == 'x' or role == role)
	rSymTaut := b.AddMorphemeRule("sym_tautology",
		MorphStepFam((1<<MorphFamIdentifier)|(1<<MorphFamQuoteString)),
		MorphStepOp(MorphOpEq),
		MorphStepFam((1<<MorphFamIdentifier)|(1<<MorphFamQuoteString)).Lookbehind(2, MorphLBSameSymHash, 0),
	)
	// R5: Bounded numeric magnitude lookbehind (0042 == 42)
	rNumTaut := b.AddMorphemeRule("num_tautology",
		MorphStepFam(1<<MorphFamNumeric),
		MorphStepOp(MorphOpEq),
		MorphStepFam(1<<MorphFamNumeric).Lookbehind(2, MorphLBMagEq, 0),
	)
	// R6: Callee + optional/gap + EOF length bound
	rExecCall := b.AddMorphemeRule("exec_call",
		MorphStepIdentClass(clsExec).AsCallee(),
		MorphStepPunct('('),
		MorphStepPunct(')').WithGap(MorphBoundLineBreak, 0, ';'),
	)
	// R7: Decoded-only rule (TrackMaskDecoded) for URL-encoded JSON member
	rDecodedField := b.AddMorphemeRuleTracks("decoded_only_field", TrackMaskDecoded,
		MorphStepClass(clsFields),
		MorphStepOp(MorphOpAssign).Optional(),
	)
	// R8: First-token + short-field EOF check (<= 32 bytes)
	rShortWhereEOF := b.AddMorphemeRule("short_where_eof",
		MorphStepWord(wWhere).AtFirst(),
		MorphStepEOF(32),
	)

	p, err := b.Compile()
	if err != nil {
		t.Fatalf("Compile reactive morpheme rules: %v", err)
	}
	defer p.Close()
	pureGo := p.PureGoView()

	cases := []struct {
		name     string
		input    string
		wantHits []MorphemeRuleID
		forbid   []MorphemeRuleID
		wantRaw  []MorphemeRuleID
		wantNorm []MorphemeRuleID
	}{
		{
			name:     "unquoted_dunder_proto",
			input:    "__proto__.polluted = 1",
			wantHits: []MorphemeRuleID{rProto},
			forbid:   []MorphemeRuleID{rMongoQuoted, rSpringPhrase},
		},
		{
			name:     "json_quoted_dunder_proto_casefold",
			input:    `{"__PROTO__": {"admin": true}}`,
			wantHits: []MorphemeRuleID{rProto},
		},
		{
			name:     "json_quoted_mongo_where",
			input:    `{"$WHERE": "this.credits > 0"}`,
			wantHits: []MorphemeRuleID{rMongoQuoted},
			forbid:   []MorphemeRuleID{rMongoPhrase},
		},
		{
			name:     "unquoted_mongo_phrase",
			input:    `filter[$where]=1`,
			wantHits: []MorphemeRuleID{rMongoPhrase},
			forbid:   []MorphemeRuleID{rMongoQuoted},
		},
		{
			name:     "spring4shell_phrase",
			input:    `class.module.classLoader.resources.context.parent=1`,
			wantHits: []MorphemeRuleID{rSpringPhrase},
		},
		{
			name:     "lookbehind_string_and_numeric_tautology",
			input:    `admin' || 'x'=='x' && 007 == 7`,
			wantHits: []MorphemeRuleID{rSymTaut, rNumTaut},
		},
		{
			name:   "lookbehind_distinct_strings_no_tautology",
			input:  `'x' == 'y' && 007 == 8`,
			forbid: []MorphemeRuleID{rSymTaut, rNumTaut},
		},
		{
			name:     "callee_with_gap",
			input:    `setTimeout(alert, 0)`,
			wantHits: []MorphemeRuleID{rExecCall},
		},
		{
			name:     "track_decoded_only_url_encoded",
			input:    `%7B%22access_token%22%3A%22xyz%22%7D`,
			wantHits: []MorphemeRuleID{rDecodedField},
			forbid:   []MorphemeRuleID{},
			wantNorm: []MorphemeRuleID{rDecodedField},
		},
		{
			name:     "short_first_eof",
			input:    `  WHERE  `,
			wantHits: []MorphemeRuleID{rShortWhereEOF},
		},
		{
			name:   "long_first_eof_rejected",
			input:  `WHERE ` + strings.Repeat("a", 40),
			forbid: []MorphemeRuleID{rShortWhereEOF},
		},
		{
			name:   "single_token_pure_digits_fastpath",
			input:  "1703462400123456",
			forbid: []MorphemeRuleID{rProto, rNumTaut},
		},
		{
			name:   "single_token_pure_alnum_long_fastpath",
			input:  "SessionToken987654321abcdefXYZ",
			forbid: []MorphemeRuleID{rProto, rShortWhereEOF},
		},
		{
			name:   "single_token_eyJ_prefix_preserves_jwt_pair_flag",
			input:  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
			forbid: []MorphemeRuleID{rProto},
		},
	}

	opts := StreamOptions{
		EnableInlineDecode: true,
		MaxDecodeBytes:     32768,
		EnableBase64Peek:   true,
		CollectMorphology:  true,
		EnableSketch12:     true,
		EnableMorpheme:     true,
	}

	scC, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	scGo, err := pureGo.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	batchInputs := make([][]byte, len(cases))
	batchSc := make([]*Scratch, len(cases))
	for i := range cases {
		batchInputs[i] = []byte(cases[i].input)
		batchSc[i], err = p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := p.ScanStreamBatch(batchInputs, 0, opts, batchSc); err != nil {
		t.Fatalf("ScanStreamBatch: %v", err)
	}

	for idx, tc := range cases {
		in := []byte(tc.input)
		if _, err := p.ScanStream(in, 0, opts, scC); err != nil {
			t.Fatalf("%s: C99 ScanStream: %v", tc.name, err)
		}
		if _, err := pureGo.ScanStream(in, 0, opts, scGo); err != nil {
			t.Fatalf("%s: PureGo ScanStream: %v", tc.name, err)
		}
		if scC.Morpheme != scGo.Morpheme {
			t.Fatalf("%s: C99 != PureGo MorphemeSummary:\n C99: %+v\n  Go: %+v", tc.name, scC.Morpheme, scGo.Morpheme)
		}
		if batchSc[idx].Morpheme != scGo.Morpheme {
			t.Fatalf("%s: Batch8 != PureGo MorphemeSummary:\nBatch: %+v\n   Go: %+v", tc.name, batchSc[idx].Morpheme, scGo.Morpheme)
		}
		for _, r := range tc.wantHits {
			if !scC.Morpheme.HasRule(r) {
				t.Fatalf("%s: expected rule %d to match, Hits=%#x", tc.name, r, scC.Morpheme.Hits)
			}
		}
		for _, r := range tc.forbid {
			if scC.Morpheme.HasRule(r) {
				t.Fatalf("%s: expected rule %d NOT to match, Hits=%#x", tc.name, r, scC.Morpheme.Hits)
			}
		}
		for _, r := range tc.wantNorm {
			if !scC.Morpheme.HasNormRule(r) || scC.Morpheme.HasRawRule(r) {
				t.Fatalf("%s: expected rule %d on NormHits only (raw=%v norm=%v)",
					tc.name, r, scC.Morpheme.HasRawRule(r), scC.Morpheme.HasNormRule(r))
			}
		}
	}

	// Zero steady-state heap allocations with active reactive rules.
	sample := []byte(`{"__proto__":{"$where":"'x'=='x'"}}`)
	if allocs := testing.AllocsPerRun(100, func() {
		_, _ = p.ScanStream(sample, 0, opts, scC)
	}); allocs != 0 {
		t.Fatalf("expected 0 allocs/op, got %v", allocs)
	}
}
