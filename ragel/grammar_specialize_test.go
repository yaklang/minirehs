package ragel

import (
	"math/rand"
	"reflect"
	"testing"
)

func TestGrammarFoldAndActivate(t *testing.T) {
	a := InRole(0)
	b := HasWord(1)
	twice := If(a, If(a, b).Else(HasBoundary(1))).Else(Condition{})
	p := testGrammar(t, Schema{
		Words: []Word{{ID: 1, Text: "ok"}},
		Grammar: Grammar{
			Rules: []Production{
				When(1, twice),
				When(2, AllOf(a, b)),
				When(3, If(Always(), Ref(1)).Else(HasBoundary(2))),
				When(64, If(b, Ref(1)).Else(Ref(2))),
			},
			Triggers: []Trigger{
				{Always(), ProjectGroups},
				{Not(a), ProjectForm},
				{InRole(65535), ProjectJSON},
			},
		},
	})
	// Only false, role, word, and their conjunction survive.
	if len(p.nodes) != 4 || len(p.rules) != 1 || len(p.triggers) != 0 || p.rules[0].bit != 7|1<<63 {
		t.Fatalf("unfolded program: nodes %+v rules %+v triggers %+v", p.nodes, p.rules, p.triggers)
	}
	for role, want := range map[Role]Projection{0: ProjectGroups, 1: ProjectGroups | ProjectForm, 65535: ProjectGroups | ProjectForm | ProjectJSON} {
		if v := p.start.forRole(role); v != want {
			t.Fatalf("role %d: %d != %d", role, v, want)
		}
	}
}

func TestGrammarDeadBranchesStillValidated(t *testing.T) {
	dead := func(x Condition) Condition { return If(Always(), Always()).Else(x) }
	for _, c := range []Condition{Ref(1), Ref(2), DecodedBoundary(1), HasWord(1)} {
		if _, err := CompileSchema(Schema{Grammar: Grammar{Rules: []Production{When(1, dead(c))}}}); err == nil {
			t.Errorf("accepted invalid arm %v", c.node)
		}
	}
	if _, err := CompileSchema(Schema{Grammar: Grammar{Triggers: []Trigger{{dead(HasBoundary(1)), ProjectForm}}}}); err == nil {
		t.Error("accepted late activation")
	}
	if _, err := CompileListSchema(ListSchema{Fields: ListSpec{Syntax: fixtureList}, Fragment: Schema{Grammar: Grammar{Triggers: []Trigger{{Condition{}, ProjectForm}}}}}); err == nil {
		t.Error("accepted disabled list activation")
	}
}

func TestGrammarSpecializeDifferential(t *testing.T) {
	rng := rand.New(rand.NewSource(31))
	for i := 0; i < 60; i++ {
		s := Schema{Limits: GrammarLimits{DerivedBytes: 4, Events: 7}, Words: []Word{{ID: 1, Text: "a", Match: WordContains, Class: 1}}}
		q := []Condition{Always(), {}, InRole(0), InRole(1), InRole(65535), Prior(1)}
		pick := func() Condition { return q[rng.Intn(len(q))] }
		extend := func(n int) {
			for j := 0; j < n; j++ {
				c, y, z := pick(), pick(), pick()
				switch j % 5 {
				case 0:
					z = y
				case 1:
					y = If(c, y).Else(z)
				case 2:
					z = If(c, y).Else(z)
				case 3:
					y = Always()
					z = Condition{}
				}
				q = append(q, If(c, y).Else(z))
			}
		}
		extend(18)
		s.Grammar.Triggers = []Trigger{{InRole(0), ProjectPercent}, {InRole(1), ProjectForm}, {Prior(1), ProjectGroups}}
		for _, v := range q[6:] {
			s.Grammar.Triggers = append(s.Grammar.Triggers, Trigger{v, Projection(1 << rng.Intn(4))})
		}
		x := DecodedWord(1)
		q = append(q, HasWord(1), HasClass(1), x, DecodedBoundary(2), DecodedClass(1), HasBoundary(1))
		extend(32)
		s.Grammar.Rules = []Production{{ID: 1, Test: x, Export: true}, When(2, If(x, Always()).Else(Always())), When(3, If(Prior(1), Always()).Else(Always()))}
		for _, v := range q[30:] {
			s.Grammar.Rules = append(s.Grammar.Rules, When(FactID(len(s.Grammar.Rules)+1), v))
		}
		original, err := compileSchemaGraph(s)
		if err != nil {
			t.Fatal(err)
		}
		p := testGrammar(t, s)
		var a, b GrammarStream
		var ea, eb []GrammarEvent
		a.Reset(original, func(v GrammarEvent) { ea = append(ea, v) })
		b.Reset(p, func(v GrammarEvent) { eb = append(eb, v) })
		for j, role := range []Role{7, 1, 0, 65535, 1, 0} {
			for _, word := range []string{"", "%61", "a+b", "(abcd+)", "01234a%", "%zz"} {
				cut := rng.Intn(len(word) + 1)
				chunks := [][]byte{[]byte(word[:cut]), nil, []byte(word[cut:])}
				w := grammarField(t, &a, role, j*16, chunks...)
				g := grammarField(t, &b, role, j*16, chunks...)
				if w != g || a.Stats() != b.Stats() || a.prior != b.prior || a.uncertain != b.uncertain || !reflect.DeepEqual(ea, eb) {
					t.Fatalf("plan %d field %d %q: %+v != %+v", i, j, word, w, g)
				}
				ea, eb = ea[:0], eb[:0]
			}
		}
	}
}
