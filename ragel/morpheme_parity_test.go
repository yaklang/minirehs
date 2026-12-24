package ragel

import (
	"bytes"
	"strings"
	"testing"
)

func buildMorphemeParityProgram(t *testing.T, withCallback bool) *Program {
	t.Helper()
	b := NewBuilder()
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
		name           string
		input          []byte
		wantSingleURL  bool
		wantUpper      bool
		wantCompMask   uint32
		wantPairMask   uint32
		wantTruthTrue  bool
		wantOverflow   bool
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
			name:         "jwt_and_template_and_dunder",
			input:        []byte(`{"tok":"eyJhbGciOiJub25lIn0.e30.","tpl":"{{__proto__.x}}","jndi":"${jndi:ldap://x}"}`),
			wantPairMask: MorphPairJWTEyJ | MorphPairDoubleBrace | MorphPairDunder | MorphPairDollarBrace | MorphPairProtoSlash | MorphPairBracePair,
		},
		{
			name:         "callback_yield_midstream",
			input:        []byte("prefix%20yield_here%201=1;--"),
			wantSingleURL: true,
			wantCompMask: 1 << MorphCompNumericCmp,
			wantPairMask: MorphPairSemiDashComment,
			wantTruthTrue: true,
		},
		{
			name:         "invalid_truncated_utf8",
			input:        []byte("abc\xe2\x80"),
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
