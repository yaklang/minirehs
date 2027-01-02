package morpheme

import (
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestRegionAnalysisSealedFields(t *testing.T) {
	p := printableProgram(t)
	scanner, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()
	plan, err := CompileFieldPlan(nil, allFieldProducts)
	if err != nil {
		t.Fatal(err)
	}
	cases := []string{"", "a", "Tea123", "green+tea%20small", "cost(1+2*3)", "120%20%2B4", "text=Blue%2520Sky", "Alice\\nBob", "第一章\\u0020茶", "名%20称", "a%", "\\u", string([]byte{0xff}), "a\x00b", "row=12%0Acount=45", "x\\uD834\\uDD1E", "%E8%8C%B6", strings.Repeat("item 25 ", 75), strings.Repeat("(", 18) + "price", strings.Repeat("a ", 40000), "  \t120%20%2B4", " 007%2E00%20%2B%20(3)"}
	r := rand.New(rand.NewSource(519))
	for range 240 {
		letters := []byte("A壹B_0123 /%+\\tn$@#()[]<>;,'\".:-=\n\x1b")
		x := make([]byte, r.Intn(191))
		for j := range x {
			x[j] = letters[r.Intn(len(letters))]
		}
		cases = append(cases, string(x))
	}
	control, got, overflow := NewWorkspace(), NewWorkspace(), NewWorkspace()
	for _, mode := range []InputMode{ModeQuery, ModeForm, ModeJSON, ModeHTTPField} {
		products := ProductConditionalSyntax | ProductLayout | ProductColumns | ProductOperand | ProductPair
		switch mode {
		case ModeQuery:
			products |= ProductCompact
		case ModeForm:
			products |= ProductCompact | ProductPlainAlternative
		case ModeJSON:
			products |= ProductNumberAlternative
		}
		var prev ragel.RegionOutput
		var seen int
		inputs := make([][]byte, len(cases))
		err = scanner.BeginOptionsOutputs(0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
			i := out.Index()
			if plan.Capture(got, ragel.ProductsOf(prev), mode, FieldSelection{}, nil) || !got.Status.IsIncomplete() || got.EffectiveTotalAtoms() != 0 {
				t.Fatal("expired field")
			}
			prev = out
			clear(inputs[i])
			compare := func(m InputMode, req FieldRequest) {
				t.Helper()
				control.ReduceField([]byte(cases[i]), m, req)
				if !plan.Capture(got, ragel.ProductsOf(out), m, req.Selection(), nil) {
					t.Fatalf("missing field %d mode %d", i, m)
				}
				if got.Status != control.Status || got.Ledger.BytesScanned != control.Ledger.BytesScanned ||
					got.ProjectVector() != control.ProjectVector() || got.ProjectContentVector() != control.ProjectContentVector() ||
					!slices.Equal(got.EffectiveAtomsForCheck(), control.EffectiveAtomsForCheck()) ||
					!slices.Equal(got.EffectiveComposites(), control.EffectiveComposites()) ||
					!slices.Equal(got.EffectiveRelations(), control.EffectiveRelations()) ||
					!slices.Equal(got.EffectiveIslands(), control.EffectiveIslands()) ||
					!slices.Equal(got.PrimaryBoundaries(), control.PrimaryBoundaries()) ||
					!slices.Equal(got.DerivedBoundaries(), control.DerivedBoundaries()) {
					t.Fatalf("field %d mode %d view %+v status %x/%x bytes %d/%d, atoms %d/%d", i, m, req, got.Status, control.Status, got.Ledger.BytesScanned, control.Ledger.BytesScanned, got.EffectiveTotalAtoms(), control.EffectiveTotalAtoms())
				}
			}
			compare(mode, FieldRequest{Layout: true, Columns: true, Operand: true})
			compare(mode, FieldRequest{Pair: true})
			if products&ProductCompact != 0 {
				compare(mode, FieldRequest{Compact: true})
			}
			if mode == ModeForm {
				compare(ModeHTTPField, FieldRequest{Operand: true})
			}
			if mode == ModeJSON && (i == 5 || i == 20 || i == 21) {
				compare(mode, FieldRequest{Hypothesis: true})
				compare(mode, FieldRequest{Hypothesis: true, ActiveGrammars: GrammarCustom | GrammarShiftReduce | GrammarASTCalls})
			}
			want := overflow.DeclaredFieldOverflowsWithForm([]byte(cases[i]), mode, false, nil, ragel.FormSpelling{})
			if over, ok := plan.Overflow(ragel.ProductsOf(out), mode); !ok || over != want {
				t.Fatalf("bad overflow verdict %d mode %d", i, mode)
			}
			seen++
		})
		if err != nil {
			t.Fatal(err)
		}
		scanner.EnableArena()
		for i, s := range cases {
			inputs[i] = []byte(s)
			if err = plan.SubscribeNext(scanner, mode, products); err != nil {
				t.Fatal(err)
			}
			if ok, e := scanner.Push(i, inputs[i]); e != nil || !ok {
				t.Fatal(e)
			}
		}
		if _, e := scanner.Finish(); e != nil || seen != len(cases) {
			t.Fatalf("%d entries, %v", seen, e)
		}
	}
}
