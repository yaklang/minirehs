package ragel

import (
	"strings"
	"testing"
)

func TestDecodeFlagsAndAutomatonFastScalarsParity(t *testing.T) {
	b := NewBuilder()
	fLit := b.Flag("hit_lit")
	fPfx := b.Flag("hit_pfx")
	fGlush := b.Flag("hit_glush")
	b.RuleFlag(fLit, b.LitI("forbidden_token"))
	b.RuleFlag(fLit, b.LitI("0005"))
	b.PrefixFlag(PrefixSOI, true, fPfx, "launch_cmd")
	b.RuleFlag(fGlush, b.Re(`[a-z]{3}_[0-9]{2}_end`, 0))
	mask, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "passive_dict"}})
	if err != nil {
		t.Fatal(err)
	}
	b.ObserveMask(mask)

	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()

	decodeCases := []struct {
		name     string
		in       string
		wantRaw  DecodeFlags
		wantNorm DecodeFlags
	}{
		{"plain", strings.Repeat("hello-world-123 ", 6), 0, 0},
		{"pct_alnum", strings.Repeat("a", 56) + "%41%20", DecodeFlagPercentHex | DecodeFlagPercentNon25 | DecodeFlagPercentAlnum, 0},
		{"mako_def_only", strings.Repeat("x", 56) + "<%def name='f'>%25</%def>", DecodeFlagPercentHex, 0},
		{"double_pct_delim", strings.Repeat("x", 56) + "%257Bfoo%257D", DecodeFlagPercentHex | DecodeFlagDoublePctDelim, 0},
		{"triple_pct_residual", strings.Repeat("x", 56) + "%25252541", DecodeFlagPercentHex, DecodeFlagPercentHex | DecodeFlagPercentNon25 | DecodeFlagPercentAlnum},
		{"pct_u", strings.Repeat("x", 56) + "%u003cscript", DecodeFlagPercentU, 0},
		{"nonfork_unsafe_uni_ls", strings.Repeat("x", 56) + `{"a":"\u2028"}`, DecodeFlagUnsafeUnicodeEsc, 0},
		{"nonfork_malformed_uni", strings.Repeat("x", 56) + `{"a":"\u12GZ"}`, DecodeFlagUnsafeUnicodeEsc, 0},
		{"safe_nonascii_uni", strings.Repeat("x", 56) + `{"a":"\u00a9\u4e2d"}`, 0, 0},
		{"unsafe_ascii_ident_uni", strings.Repeat("x", 56) + `{"a":"\u0061"}`, DecodeFlagUnsafeUnicodeEsc, 0},
		{"comment_wrapping_pct", strings.Repeat("x", 56) + "/* %41 */", DecodeFlagPercentHex | DecodeFlagPercentNon25 | DecodeFlagPercentAlnum, 0},
	}

	opts := StreamOptions{
		CollectMorphology:  true,
		EnableInlineDecode: true,
		EnableBase64Peek:   true,
		EnableSyntaxWindow: true,
	}
	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	for _, tc := range decodeCases {
		if _, err := prog.ScanStream([]byte(tc.in), 0, opts, sc); err != nil {
			t.Fatalf("%s: ScanStream error: %v", tc.name, err)
		}
		if sc.Stats.RawDecodeFlags != tc.wantRaw {
			t.Fatalf("%s: RawDecodeFlags=%#x, want %#x", tc.name, sc.Stats.RawDecodeFlags, tc.wantRaw)
		}
		if sc.Stats.NormDecodeFlags != tc.wantNorm {
			t.Fatalf("%s: NormDecodeFlags=%#x, want %#x", tc.name, sc.Stats.NormDecodeFlags, tc.wantNorm)
		}
	}

	pol := FastScalarEmpty | FastScalarBoolNull | FastScalarUnsignedInt | FastScalarSignedInt | FastScalarDecimal | FastScalarUUID | FastScalarSlash | FastScalarIdent
	plan, err := prog.CompileRegionPlan(opts)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()

	fastCases := []struct {
		in      string
		wantCls ScalarClass
	}{
		{"", ScalarEmpty},
		{"true", ScalarBooleanNull},
		{"false", ScalarBooleanNull},
		{"123456", ScalarInteger},
		{"-42", ScalarInteger},
		{"3.14159", ScalarDecimal},
		{"/", ScalarCleanSlash},
		{"550e8400-e29b-41d4-a716-446655440000", ScalarUUID},
		{"user-42", ScalarPlainIdent},
		{"user_profile-42", ScalarSimpleIdent},
		{"user.profile_1", ScalarDottedIdent},
		{"../../etc/passwd", ScalarNone},
		{"https://evil.example/a", ScalarNone},
	}

	var gotArena []ScalarClass
	var gotArenaWin []SyntaxWindow
	if err := rs.BeginPlan(0, plan, RegionLimits{}, func(index int, _ []byte, lane *Scratch) {
		if lane.Stats.FastScalarCertified {
			gotArena = append(gotArena, lane.Stats.ScalarClass)
		} else {
			gotArena = append(gotArena, ScalarNone)
		}
		gotArenaWin = append(gotArenaWin, lane.Stats.SyntaxWindow)
	}); err != nil {
		t.Fatal(err)
	}
	rs.EnableArena()
	for idx, fc := range fastCases {
		rs.SetNextFastScalar(pol)
		if _, err := rs.Push(idx, []byte(fc.in)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rs.Finish(); err != nil {
		t.Fatal(err)
	}
	if len(gotArena) != len(fastCases) {
		t.Fatalf("got %d outputs, want %d", len(gotArena), len(fastCases))
	}
	for i, fc := range fastCases {
		if gotArena[i] != fc.wantCls {
			t.Fatalf("arena case %d (%q): got %v, want %v", i, fc.in, gotArena[i], fc.wantCls)
		}
		wantWin, _ := ObserveSyntax([]byte(fc.in), nil, nil)
		if gotArenaWin[i] != wantWin {
			t.Fatalf("arena SyntaxWindow case %d (%q): got %+v, want %+v", i, fc.in, gotArenaWin[i], wantWin)
		}
		sc.fastPolicy = pol
		if _, err := prog.scanStream([]byte(fc.in), 0, opts, sc, regionAuto); err != nil {
			t.Fatal(err)
		}
		gotGo := ScalarNone
		if sc.Stats.FastScalarCertified {
			gotGo = sc.Stats.ScalarClass
		}
		sc.fastPolicy = 0
		if gotGo != fc.wantCls {
			t.Fatalf("go case %d (%q): got %v, want %v", i, fc.in, gotGo, fc.wantCls)
		}
		if sc.Stats.SyntaxWindow != wantWin {
			t.Fatalf("go SyntaxWindow case %d (%q): got %+v, want %+v", i, fc.in, sc.Stats.SyntaxWindow, wantWin)
		}
	}
}
