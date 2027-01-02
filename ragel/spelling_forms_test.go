package ragel

import "testing"

func TestSpellingAdditionalForms(t *testing.T) {
	text, err := CompileTextPlan(TextSpec{Forms: contractForms(t, "(?i:blue|sky)", "[0-9]+")})
	if err != nil {
		t.Fatal(err)
	}
	primary, err := CompileSpelling("p", text)
	if err != nil {
		t.Fatal(err)
	}
	more, err := contractForms(t, "[A-Za-z]*[A-Z][A-Za-z]*", "b(lue)?", "").WithOutputs(4, 8, 16)
	if err != nil {
		t.Fatal(err)
	}
	merged, err := primary.WithAdditionalForms(more)
	if err != nil {
		t.Fatal(err)
	}
	if _, e := merged.WithAdditionalForms(more); e == nil {
		t.Fatal("overwritten subscriber")
	}
	if _, e := primary.WithAdditionalForms(nil); e == nil {
		t.Fatal("empty subscriber")
	}
	list, err := CompileListNames(contractListSchema(), text)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := list.WithAdditionalNameForms(more)
	if err != nil {
		t.Fatal(err)
	}
	if _, e := bound.WithAdditionalNameForms(more); e == nil {
		t.Fatal("overwritten list subscriber")
	}
	form, err := CompileFormPlan(FormSpec{})
	if err != nil {
		t.Fatal(err)
	}
	form = form.WithKeySpelling(merged)
	check := func(n string) SpellingFacts {
		got := primary.ReadString(n)
		if got.Forms != text.forms.ClassifyString(n) {
			t.Fatal("base plan changed")
		}
		got.Forms |= more.ClassifyString(n)
		if merged.ReadString(n) != got {
			t.Fatal("direct mismatch")
		}
		return got
	}
	raw := []byte("b=1&blue=2&Blue=3&SKY=4&xL=5&10&éA=a&=b")
	var item FormPair
	c := form.Read(raw)
	for c.Next(&item, nil) {
		end := item.Equal
		if end < 0 {
			end = item.End
		}
		if item.Spelling != check(string(raw[item.Start:end])) {
			t.Fatal("form assignment", item.Start)
		}
	}
	s := []byte("b@1| blue@2|Blue@3|SKY@4|xL@5|b|10@q|éA@a|@b|x@y")
	for step := 1; step <= len(s); step++ {
		r := bound.Reader(nil)
		var seen int
		for i := 0; i < len(s); {
			end := min(i+step, len(s))
			var event ListEvent
			used, ok := r.Next(s[i:end], end == len(s), false, &event)
			if used <= 0 {
				t.Fatal("cursor stopped")
			}
			i += used
			if !ok {
				continue
			}
			if event.Equal < 0 {
				if event.NameKnown || event.NameForms != 0 {
					t.Fatal("fragment inherited name")
				}
				continue
			}
			seen++
			if !event.NameKnown || check(string(s[event.Start:event.Equal])).Forms != event.NameForms {
				t.Fatal("list mismatch", step, i)
			}
		}
		if seen != 9 {
			t.Fatal("missing assignments", step, seen)
		}
	}
}
