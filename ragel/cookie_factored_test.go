package ragel

import (
	"reflect"
	"strings"
	"testing"
)

func TestCookieFactoredNameForms(t *testing.T) {
	keys, err := CompileTextPlan(TextSpec{Words: []Word{
		{ID: 1, Match: WordContains, Text: strings.Repeat("a", 38), Class: 1},
		{ID: 2, Match: WordSuffix, Text: "end", Class: 2},
	}})
	if err != nil {
		t.Fatal(err)
	}
	forms, err := CompileASCIIClassifier([]string{"[a-z]{1,68}", "z*", "(?i:end)"}, 256)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*ASCIIClassifier{nil, {}} {
		if _, err := keys.WithForms(bad); err == nil {
			t.Fatal("invalid classifier")
		}
	}
	if _, err := (*TextPlan)(nil).WithForms(forms); err == nil {
		t.Fatal("nil plan")
	}
	combined, err := keys.WithForms(forms)
	if err != nil || keys.forms != nil || combined.contains != keys.contains || combined.fields != keys.fields {
		t.Fatal("changed immutable lexicon", err)
	}
	plain, err := CompileCookieNames(CookieSchema{}, keys)
	if err != nil {
		t.Fatal(err)
	}
	g, err := CompileCookieNames(CookieSchema{}, combined)
	if err != nil {
		t.Fatal(err)
	}
	if g.compact.nameSide != forms || plain.compact.nameSide != nil || len(g.compact.out) != len(plain.compact.out) || len(g.compact.out) > 1024 {
		t.Fatal("expected bounded factored plan")
	}
	for _, value := range []string{
		"z=1; =empty; z=2; zz =a; aZ; eNd=z; end=1; z界=z; a=\tz; end",
		strings.Repeat("a", 38) + "=v;" + strings.Repeat("a", 65) + "end=x; " + strings.Repeat("a", 69) + "=n;",
	} {
		raw := []byte(value)
		want := cookieParts(t, plain, raw, [][]byte{raw})
		batch := g.Read(raw)
		var names CookieNames
		for i := range want {
			e := &want[i]
			if e.Equal >= 0 {
				e.NameForms = forms.Classify(raw[e.Start:e.Equal])
			}
			var event CookieEvent
			if !batch.Next(&event, &names, false) || event != *e {
				t.Fatalf("batch mismatch event %d", i)
			}
		}
		if batch.Next(&CookieEvent{}, &names, false) {
			t.Fatal("extra event")
		}
		for j := 0; j <= len(raw); j++ {
			got := cookieParts(t, g, raw, [][]byte{raw[:j], nil, raw[j:]})
			if !reflect.DeepEqual(want, got) {
				t.Fatalf("cut %d", j)
			}
		}
	}
}
