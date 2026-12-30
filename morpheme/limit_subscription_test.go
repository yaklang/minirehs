package morpheme

import (
	"github.com/yaklang/minirehs/ragel"
	"strings"
	"testing"
)

func TestLimitProofSubscriptions(t *testing.T) {
	spec := LimitProofSpec()
	spec.RawRoles, spec.PercentRoles, spec.EscapedRoles = 1|2, 1|4, 1|8
	spec.Percent = ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true, RequireUTF8: true})
	plan, err := ragel.CompileSymbolFold(spec)
	if err != nil {
		t.Fatal(err)
	}
	b := ragel.NewBuilder()
	if err := b.ObserveSymbolFold(plan); err != nil {
		t.Fatal(err)
	}
	if err := b.ObserveSymbolFold(plan); err != nil {
		t.Fatal(err)
	}
	flag := b.Flag("word")
	b.OnMatch(b.Lit("word"), func(c *ragel.ActionCtx) { c.SetFlag(flag) })
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	scanner, err := prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()
	type sample struct {
		text string
		// Per-view expectation, in raw, form, escaped order.
		// 'x' is an unavailable view, '0' a completed inconclusive proof.
		want string
	}
	cases := []sample{
		{"word (4 + 6)", "111"},
		{"word%28", "101"},
		{"word%2", "1x1"},
		{"word%25", "101"},
		{"word%2b4", "111"},
		{"word\\u0028", "110"},
		{"word\\u005c", "110"},
		{"word\\u123", "11x"},
		{"word\\t4", "111"},
		{"word\\q", "110"},
		{"word\\uD800\\uDC12", "110"},
		{"word\\uD800\\u0041", "110"},
		{"word\\uDC00", "110"},
		{"word (a + \"b\") ", "111"},
		{"word (x + %29", "010"},
		{"word (x + \\u0029", "001"},
		{"word (x + \\u0029 %29", "011"},
		{"word (x + %29 \\u0029", "011"},
		{"word " + strings.Repeat("!", MaxExprStackDepth+1) + "end", "000"},
		{strings.Repeat("a", maxLimitProofBytes), "111"},
		{strings.Repeat("b", maxLimitProofBytes+1), "xxx"},
	}
	views := [...]ragel.ViewKind{ragel.ViewRaw, ragel.ViewPercent, ragel.ViewJSON}
	var leaked ragel.RegionFacts
	for _, tc := range cases {
		raw := []byte(tc.text)
		for role := 0; role < 5; role++ {
			seen := 0
			err := scanner.BeginOptionsOutputs(0, ragel.StreamOptions{EnableInlineDecode: true}, ragel.RegionLimits{MaxRegions: 2, MaxBytes: 2 * maxLimitProofBytes}, func(out ragel.RegionOutput) {
				seen++
				leaked = out.Facts()
				for i, v := range views {
					want := tc.want[i]
					if role != 0 && role != i+1 {
						want = 'x'
					}
					got, ok := plan.Read(leaked, v)
					if (want != 'x') != ok || got != 0 != (want == '1') {
						t.Errorf("role=%d view=%d width=%d prefix=%.20q got=(%d,%v), want %c", role, v, len(raw), raw, got, ok, want)
					}
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			scanner.SetNextFieldRole(ragel.FieldRole(role))
			if _, err := scanner.Push(0, raw); err != nil {
				t.Fatal(err)
			}
			if _, err := scanner.Finish(); err != nil {
				t.Fatal(err)
			}
			if seen != 1 {
				t.Fatal("lost delivery")
			}
			for _, v := range views {
				if _, ok := plan.Read(leaked, v); ok {
					t.Fatal("expired proof")
				}
			}
		}
	}
}
