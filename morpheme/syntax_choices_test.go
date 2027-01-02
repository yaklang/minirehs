package morpheme

import (
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestRegionSyntaxChoices(t *testing.T) {
	p := printableProgram(t)
	sc, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	plan, err := CompileFieldPlan(nil, ProductConditionalSyntax)
	if err != nil {
		t.Fatal(err)
	}
	inputs := []string{"", "Blue + green", "title(2+3*4)", "book.author(name)", "2=1", "price >= 41 && rate < 2", "a|b", "a[b].c(q,r)", "x.y(z) <item attr='abc'>", "1/s+4", "2+3 | x > y", "Hello <%41>", "a/b + c.d() | tag", "Title(sub)%20page", "heading\n" + "\x60\x60\x60\n" + "a.b(1)\n" + "\x60\x60\x60\n" + "x", "first %20 title(21)", "foo.bar(42)\\u0020name", "tea + milk", "1%20%2B%203", "total = 'unclosed", "a +(x+y))", "「第1页」", " \t \n", "title<", strings.Repeat("book.author(10) ./a/b | 15 <t> 2 + 3 ; ", 35), strings.Repeat("(", 25) + "end"}
	masks := []uint32{0, GrammarCustom, GrammarCustom | GrammarStringsOnly, GrammarCustom | GrammarApplication, GrammarCustom | GrammarLangObservers}
	for _, bits := range syntaxMask[1:] {
		masks = append(masks, bits|GrammarCustom|GrammarShiftReduce, bits|GrammarCustom|GrammarShiftReduce|GrammarLangObservers|GrammarApplication|GrammarCallsAndLiterals|GrammarSequences|GrammarProjection)
	}
	a, b := NewWorkspace(), NewWorkspace()
	for _, mode := range []InputMode{ModeHTTPField, ModeQuery, ModeJSON} {
		sources := make([][]byte, len(inputs))
		seen := 0
		failures := 0
		err = sc.BeginOptionsOutputs(0, ragel.StreamOptions{EnableInlineDecode: true}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
			i := out.Index()
			seen++
			clear(sources[i])
			for _, mask := range masks {
				req := FieldRequest{ActiveGrammars: mask}
				a.ReduceField([]byte(inputs[i]), mode, req)
				if !plan.Capture(b, ragel.ProductsOf(out), mode, req.Selection(), nil) {
					t.Fatalf("missing %d %d %x", i, mode, mask)
				}
				x, y := a.ProjectVector(), b.ProjectVector()
				if a.Status != b.Status || x != y || a.ProjectContentVector() != b.ProjectContentVector() ||
					!slices.Equal(a.EffectiveIslands(), b.EffectiveIslands()) || !slices.Equal(a.EffectiveComposites(), b.EffectiveComposites()) ||
					!slices.Equal(a.EffectiveRelations(), b.EffectiveRelations()) || !slices.Equal(a.EffectiveAtomsForCheck(), b.EffectiveAtomsForCheck()) ||
					!slices.Equal(a.PrimaryBoundaries(), b.PrimaryBoundaries()) || !slices.Equal(a.DerivedBoundaries(), b.DerivedBoundaries()) {
					if failures < 8 {
						d := -1
						for j := range x {
							if x[j] != y[j] {
								d = j
								break
							}
						}
						t.Errorf("field %d mode %d mask %x status %x/%x first %d comp %d/%d islands %d/%d", i, mode, mask, a.Status, b.Status, d, len(a.EffectiveComposites()), len(b.EffectiveComposites()), len(a.EffectiveIslands()), len(b.EffectiveIslands()))
					}
					failures++
					break
				}
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		for i, v := range inputs {
			sources[i] = []byte(v)
			if e := plan.SubscribeNext(sc, mode, ProductConditionalSyntax); e != nil {
				t.Fatal(e)
			}
			if ok, e := sc.Push(i, sources[i]); !ok || e != nil {
				t.Fatal(e)
			}
		}
		if _, e := sc.Finish(); e != nil || seen != len(inputs) {
			t.Fatalf("count %d err %v", seen, e)
		}
	}
}
