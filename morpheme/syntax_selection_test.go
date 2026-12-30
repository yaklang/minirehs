package morpheme

import (
	"github.com/yaklang/minirehs/ragel"
	"math/bits"
	"slices"
	"strings"
	"testing"
)

func TestDeclaredSyntaxSelections(t *testing.T) {
	groups := []uint32{GrammarASTSQL | GrammarASTCalls, GrammarASTPath, GrammarASTCalls, GrammarASTMarkup | GrammarASTCalls, GrammarASTShell | GrammarASTCalls}
	p, err := CompileFieldSelections(nil, ProductConditionalSyntax, groups)
	if err != nil {
		t.Fatal(err)
	}
	clear(groups)
	if bits.OnesCount32(uint32(p.syntax)) != 17 {
		t.Fatalf("unexpected closure %x", p.syntax)
	}
	scan, err := printableProgram(t).NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer scan.Close()
	cases := []string{"a.b(2+3) / <a> | left & right", "x+y%20%2F%20f(31)", "name(3)/a+b|next", strings.Repeat("part+(", 34), "", strings.Repeat("value(f) <tag> 3 / a.b(y) ", 21)}
	var got, ref Workspace
	var count int
	err = scan.BeginOptionsOutputs(0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
		receipt := ragel.ProductsOf(out)
		for i := 1; i <= 31; i++ {
			active := syntaxMask[i] | GrammarCustom | GrammarShiftReduce | GrammarLangObservers
			ok := p.Capture(&got, receipt, ModeQuery, FieldSelection{ActiveGrammars: active}, nil)
			if i < 16 && i != 8 {
				if ok || got.Status&StatusUnsupported == 0 || got.EffectiveTotalAtoms() != 0 {
					t.Fatalf("unsupported group %d", i)
				}
				continue
			}
			ref.ReduceField([]byte(cases[out.Index()]), ModeQuery, FieldRequest{ActiveGrammars: active})
			if !ok || got.Status != ref.Status || !slices.Equal(got.EffectiveIslands(), ref.EffectiveIslands()) || !slices.Equal(got.EffectiveAtomsForCheck(), ref.EffectiveAtomsForCheck()) || !slices.Equal(got.EffectiveComposites(), ref.EffectiveComposites()) {
				t.Fatalf("selection=%d case=%d status=%v/%v", i, out.Index(), got.Status, ref.Status)
			}
		}
		count++
	})
	if err != nil {
		t.Fatal(err)
	}
	scan.EnableArena()
	for i, v := range cases {
		if err = p.SubscribeNext(scan, ModeQuery, ProductConditionalSyntax); err != nil {
			t.Fatal(err)
		}
		if ok, err := scan.Push(i, []byte(v)); !ok || err != nil {
			t.Fatal(err)
		}
	}
	if _, err := scan.Finish(); err != nil || count != len(cases) {
		t.Fatal(err, count)
	}
}
