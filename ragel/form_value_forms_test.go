package ragel

import (
	"reflect"
	"testing"
)

func TestConditionalValueForms(t *testing.T) {
	keys, err := CompileASCIIClassifier([]string{"(?i:count|box)", "label"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	text, err := CompileTextPlan(TextSpec{Forms: keys})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := CompileSpelling("", text)
	if err != nil {
		t.Fatal(err)
	}
	value, err := CompileASCIIClassifier([]string{"[0-9]+", "0*[1-9][0-9]{3,}", "a=b", ""}, 64)
	if err != nil {
		t.Fatal(err)
	}
	base, err := CompileFormPlan(FormSpec{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = base.WithValueForms(1, value); err == nil {
		t.Fatal("missing key plan")
	}
	base = base.WithKeySpelling(seed)
	if _, err = base.WithValueForms(0, value); err == nil {
		t.Fatal("empty trigger")
	}
	if _, err = base.WithValueForms(1, nil); err == nil {
		t.Fatal("missing value plan")
	}
	plan, err := base.WithValueForms(1, value)
	if err != nil {
		t.Fatal(err)
	}
	src := []byte("box=9&label=1000&count=01000&count&Count=0022&box=a=b&box=&box=2+3&box=1000%26&box=012345")
	want := []int{1, -1, 3, -1, 1, 4, 8, 0, 0, 3}
	for _, x := range []FormComponents{{}, testFormComponents(t)} {
		ref := runForm(t, plan, x, 4, src)
		if len(ref.events) != len(want) {
			t.Fatalf("length %d", len(ref.events))
		}
		for i, e := range ref.events {
			if e.ValueKnown != (want[i] >= 0) || e.ValueForms != uint64(max(0, want[i])) {
				t.Fatalf("slot %d: %v/%d", i, e.ValueKnown, e.ValueForms)
			}
		}
		for cut := 0; cut <= len(src); cut++ {
			got := runForm(t, plan, x, 4, src[:cut], src[cut:])
			if !reflect.DeepEqual(got, ref) {
				t.Fatalf("cut %d changed delivery", cut)
			}
		}
		if r := runForm(t, base, x, 4, src); r.events[0].ValueKnown {
			t.Fatal("mutated previous plan")
		}
	}
	if n := testing.AllocsPerRun(50, func() {
		c := plan.Read(src)
		var f FormPair
		i := 0
		for c.Next(&f, nil) {
			d := c.Details()
			if d.ValueKnown != (want[i] >= 0) || d.ValueForms != uint64(max(0, want[i])) {
				panic("wrong value")
			}
			i++
		}
		if i != len(want) {
			panic("count")
		}
	}); n != 0 {
		t.Fatalf("%f allocations", n)
	}
}
