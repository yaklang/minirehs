package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func TestWordSectionsAtEveryCut(t *testing.T) {
	w, base := wordReductionFixture(t)
	forms, err := CompileASCIIClassifier([]string{"Oak|maple", "r[0-5]", "r3d"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	spec := WordSectionSpec{Forms: forms, Separators: "-_", Guarded: 2, Window: 7, Context: [3]string{"AOB", "abc", "012345"}}
	sections, err := CompileWordSections(spec)
	if err != nil {
		t.Fatal(err)
	}
	b := base.spec
	b.Sections = sections
	p, err := CompileWordReduction(b)
	if err != nil {
		t.Fatal(err)
	}
	words := []string{"Oak", "o_Oak", "a_O_23-r2", "a_O_23-r3d", "a_O_23-r2_Oak", "aa-b_maple", "__r0", "r0---", "oa_k", "a_O_23---r1", strings.Repeat("a_", 36) + "r1"}
	rng := rand.New(rand.NewSource(403))
	for i := 0; i < 100; i++ {
		const alphabet = "AaOr_3-2b0"
		raw := make([]byte, 1+rng.Intn(50))
		for i := range raw {
			raw[i] = alphabet[rng.Intn(len(alphabet))]
		}
		words = append(words, string(raw))
	}
	want := func(v string) int {
		for i := 0; i < len(v); i++ {
			if i != 0 && !strings.ContainsAny(v[i-1:i], spec.Separators) {
				continue
			}
			hide := i >= spec.Window
			if hide {
				for _, g := range spec.Context {
					hide = hide && strings.ContainsAny(v[i-spec.Window:i], g)
				}
			}
			for j := i; j < len(v) && !strings.ContainsAny(v[j:j+1], spec.Separators); j++ {
				out := forms.Classify([]byte(v[i : j+1]))
				if hide {
					out &^= spec.Guarded
				}
				if out != 0 {
					return i + 1
				}
			}
		}
		return 0
	}
	for k, v := range words {
		raw := []byte("Oak." + v + ".x")
		for cut := 0; cut <= len(raw); cut++ {
			r := p.Start(w)
			seq := [3]int{}
			n := 0
			take := func(f WordFacts) bool { seq[n] = f.Section; n++; return true }
			r.Feed(raw[:cut], false, take)
			if r.Feed(raw[cut:], true, take) != 0 || n != 3 || seq != [3]int{1, want(v), 0} {
				t.Fatalf("word %d cut %d got %v expected %d", k, cut, seq, want(v))
			}
		}
	}
	for _, bad := range []WordSectionSpec{{}, {Forms: forms, Window: 33}, {Forms: forms, Guarded: 2}, {Forms: forms, Window: 3, Guarded: 2}, {Forms: base.spec.Prefix}} {
		if _, err := CompileWordSections(bad); err == nil {
			t.Fatal("accepted invalid plan")
		}
	}
}

func TestColumnExactOnCommittedSource(t *testing.T) {
	p := testColumnPlan(t)
	d, err := CompileExactWords([]string{"a.b", "a%2Eb"})
	if err != nil {
		t.Fatal(err)
	}
	p.fields[FlowContent].exact = d
	text, _ := CompileTextPlan(TextSpec{})
	wire := CompilePercentPlan(PercentOptions{AllowMalformed: true})
	for i, v := range []string{"x", "a.b", "a%2Eb"} {
		for cut := 0; cut <= len(v); cut++ {
			r := text.StartPercentStream(nil, wire)
			var col ColumnReader
			if r.ObserveColumn(p, FlowContent, &col, len(v)) != nil {
				t.Fatal("attach")
			}
			r.Feed([]byte(v[:cut]), false, nil)
			if _, ok := r.Column(); ok {
				t.Fatal("committed prefix")
			}
			r.Feed([]byte(v[cut:]), true, nil)
			got, ok := r.Column()
			orig, ready := p.ProjectColumn(FlowContent, []byte(v))
			if !ok || !ready || got != orig || int(got.Exact) != i {
				t.Fatalf("case %d cut %d got %d", i, cut, got.Exact)
			}
		}
	}
}
