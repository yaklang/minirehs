package ragel

import "testing"

func TestKVPairRuleMinNumericRatio(t *testing.T) {
	vocab, err := CompileTextVocabulary([]string{"price"}, true, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	spec := &KVListSpec{
		KeyVocab:    vocab,
		KeyRoleByID: []uint64{0, 1},
		Rules: []KVPairRule{
			{KeyRole: 1, MinNumericRatio: 5, OutBit: 1},
			{KeyRole: 1, MinNumericRatio: 20, OutBit: 2},
		},
	}
	f5 := evalKVListBytes([]byte("price=100&price=10"), spec, nil)
	if f5.RuleHits&(1<<1) == 0 || f5.RuleHits&(1<<2) != 0 {
		t.Fatalf("expected 5x hit only, got RuleHits=%#x", f5.RuleHits)
	}
	f25 := evalKVListBytes([]byte("price=250&price=10"), spec, nil)
	if f25.RuleHits&(1<<1) == 0 || f25.RuleHits&(1<<2) == 0 {
		t.Fatalf("expected both 5x and 20x hits, got RuleHits=%#x", f25.RuleHits)
	}
	f2 := evalKVListBytes([]byte("price=20&price=10"), spec, nil)
	if f2.RuleHits != 0 {
		t.Fatalf("expected no ratio hits, got RuleHits=%#x", f2.RuleHits)
	}
	fBigEq := evalKVListBytes([]byte("price=5000000000000000&price=5000000000000000"), spec, nil)
	if fBigEq.RuleHits != 0 {
		t.Fatalf("overflow regression on equal large decimals: RuleHits=%#x", fBigEq.RuleHits)
	}
}

func TestPathNameSpecCallerInjectedSyntaxMask(t *testing.T) {
	syn, err := CompilePathSyntaxMask(
		[]string{"::altstream"},
		[]string{"%00"},
		[]string{`"; name=`},
		[]string{"%ee%27"},
		[]string{" ."},
	)
	if err != nil {
		t.Fatal(err)
	}
	ext, err := CompileASCIIClassifier([]string{`(?i:bin)`, `(?i:txt)`}, 64)
	if err != nil {
		t.Fatal(err)
	}
	spec := &PathNameSpec{
		ExtClassifier:        ext,
		SyntaxMask:           syn,
		AttrSplitTokens:      []string{`"; name=`},
		MultibyteQuoteTokens: []string{"%ee%27"},
		PaddedDotTokens:      []string{" ."},
		NulEscTokens:         []string{"%00"},
	}

	b := NewBuilder()
	f0 := b.Flag("dummy")
	b.RuleFlag(f0, b.Lit("zzz_unused_marker"))
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	eval := func(s string) PathNameFacts {
		var got PathNameFacts
		rs, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		if err := rs.BeginOptionsOutputs(0, StreamOptions{CollectMorphology: true, SkipLegacyMaterialize: true}, RegionLimits{}, func(out RegionOutput) {
			f, ok := spec.EvalOn(out, ViewSpec{Kind: ViewRaw, MaxBytes: 512})
			if !ok {
				t.Fatalf("PathNameSpec.EvalOn failed on %q", s)
			}
			got = f
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Push(0, []byte(s)); err != nil {
			t.Fatal(err)
		}
		if err := rs.Flush(); err != nil {
			t.Fatal(err)
		}
		return got
	}

	if f := eval("report.bin::altstream"); !f.HasColonDataStream {
		t.Fatalf("expected caller-injected data stream hit: %+v", f)
	}
	if f := eval(`a.bin"; name="b.txt`); f.AttrExtBits != 3 {
		t.Fatalf("expected caller-injected attr split ext bits 3, got %#x", f.AttrExtBits)
	}
	if f := eval("a.bin%ee%27.txt"); f.MultibyteQuoteExtBits != 1 || f.MultibyteTailExtBits != 2 {
		t.Fatalf("expected caller-injected multibyte quote bits (1,2), got (%#x,%#x)", f.MultibyteQuoteExtBits, f.MultibyteTailExtBits)
	}
}
