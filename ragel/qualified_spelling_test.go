package ragel

import (
	"strings"
	"testing"
)

func TestQualifiedSpelling(t *testing.T) {
	forms, e := CompileASCIIClassifier([]string{"(?i:blue)", "[0-9]+"}, 64)
	if e != nil {
		t.Fatal(e)
	}
	words, e := CompileTextPlan(TextSpec{Forms: forms})
	if e != nil {
		t.Fatal(e)
	}
	spell, e := CompileSpelling("raw:", words)
	if e != nil {
		t.Fatal(e)
	}
	spec := MIMESpec{Syntax: fixtureQualified(), SingleQuotes: true, DoubledQuotes: true, Keys: []MIMEKey{{Name: "name", Role: 1, ValueName: testMIMEPlan(t, 12).entries[1].ValueName, ValueSpelling: spell, FoldedPrefix: "fold:"}, {Name: "join", Role: 2, ValueSpelling: spell, CommaList: true}}}
	p, e := CompileMIMEPlan(spec)
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"x; name=BlUe  ;unseen=12;join=one, two;name=018", "x;name=  ;name=\"\";name=\"a \\\" B  \"", "x;name=\"\"Paris\"\";name=\"\"a;name=two", "x; join=one\"  ,two;join=,;name='Ä北É';name=Ё", "x; name=\xff\xea\x85P;name=\xe2\x9c;name=\xf1\x80\x81", "x;name=\"A  "} {
		for cut := 0; cut <= len(s); cut++ {
			es, _ := collectParams(t, p, s[:cut], s[cut:])
			if len(es) == 0 {
				t.Fatal("missing values")
			}
			for _, event := range es {
				if event.Role == 0 {
					if event.Spelling.Present || event.FoldedHash != 0 {
						t.Fatal("unknown inherited facts")
					}
					continue
				}
				text := s[event.ValueStart-27 : event.ValueEnd-27]
				var folded uint64
				if event.Role == 1 {
					folded = spellingSeed("fold:" + strings.ToLower(text))
				}
				if event.Spelling != spell.ReadString(text) || event.FoldedHash != folded {
					t.Fatalf("cut=%d width=%d role=%d start=%d", cut, len(text), event.Role, event.ValueStart)
				}
			}
		}
	}
	spec.Keys[0].ValueSpelling = nil
	if _, err := CompileMIMEPlan(spec); err == nil {
		t.Fatal("unowned sketch accepted")
	}
}
