package morpheme

import (
	"slices"
	"strings"
	"testing"
)

func TestIdentifierPlanProjections(t *testing.T) {
	p, err := CompileIdentifierPlan([]string{"True|Else|Tea", "(?i:tea|when)"})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		label string
		roles RoleMask
		op    OperatorCode
		extra uint64
	}{
		{"True", RoleKeyword | RoleBoolLiteral, OpNone, 1},
		{"true", RoleKeyword | RoleBoolLiteral, OpNone, 0},
		{"Else", RoleKeyword | RoleAlternative, OpNone, 1},
		{"WHEN", RoleKeyword | RoleGuard, OpNone, 2},
		{"Tea", 0, OpNone, 3},
		{"TEA", 0, OpNone, 2},
		{"tea_leaf", 0, OpNone, 0},
		{"Not", RoleKeyword | RoleLogicalOp | RolePrefixOp, OpNot, 0},
		{"Ordered", 0, OpNone, 0},
		{"Tea" + strings.Repeat("A", MaxVerifySpanBytes), 0, OpNone, 0},
	} {
		l := laneLexer{}
		l.ident = p.Lexemes().StartFacts()
		l.ident.Extend([]byte(test.label))
		roles, op, kw := l.structuralWord()
		extra := AdditionalClasses(l.ident.Match.Classes())
		if kw != (test.roles != 0) || roles != test.roles || op != test.op || extra != test.extra {
			t.Fatalf("%q roles %x op %d extra %x", test.label, roles, op, extra)
		}
	}
	if _, err := CompileIdentifierPlan([]string{"("}); err == nil {
		t.Fatal("accepted malformed word class")
	}
}

func TestIdentifierPlanSpellingSplits(t *testing.T) {
	one, split := NewWorkspace(), NewWorkspace()
	cfg := DefaultConfig()
	for _, word := range []string{"Blue_Green123", "Ｏｒｄｅｒ", "Ｔｅａ Leaf", "Ηello", "Orchid花", "230px", "14MS", "14ms2", "色彩%20Navy"} {
		buf := []byte(word)
		one.Scan(buf, cfg)
		a := one.PrimaryAtoms()
		if word == "230px" || word == "14MS" {
			if len(a) != 2 || a[1].Kind != AtomNumericSuffix {
				t.Fatalf("%q: %+v", word, a)
			}
		}
		for i := 0; i <= len(buf); i++ {
			split.Reset(cfg)
			split.FeedChunk(buf[:i])
			split.FeedChunk(buf[i:])
			split.Finish()
			// A real chunk break is also recorded in the boundary ledger.
			if split.Status != one.Status || !slices.Equal(split.PrimaryAtoms(), a) || !slices.Equal(split.DerivedAtoms(), one.DerivedAtoms()) || split.ProjectVector() != one.ProjectVector() {
				t.Fatalf("%q split %d", word, i)
			}
		}
	}
}
