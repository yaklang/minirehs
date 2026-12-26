package ragel

import "testing"

func TestAuthorityPlan(t *testing.T) {
	labels, err := CompileASCIIClassifier([]string{"[0-9]+\\.[a-z]+"}, 60)
	if err != nil {
		t.Fatal(err)
	}
	spec := AuthoritySpec{Stops: "/?#", BracketStops: "<>", Labels: labels, Words: []Word{
		{ID: 1, Class: 1, Text: ".test", Match: WordSuffix, FoldASCII: true},
		{ID: 2, Class: 2, Text: "site.test", Match: WordExact, FoldASCII: true},
		{ID: 3, Class: 4, Text: "te", Match: WordContains, FoldASCII: true},
		{ID: 4, Class: 8, Text: "test.", Match: WordSuffix, FoldASCII: true},
		{ID: 64, Class: 16, Text: "AB", Match: WordContains, FoldASCII: true},
	}}
	plan, err := CompileAuthority(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Words[0].Text = "modified"
	for _, tt := range []struct {
		text, authority, name string
		roles                 Class
		stop                  byte
	}{
		{"//Site.Test.:300/guide", "site.test.:300", "site.test", 7, '/'},
		{"SITe.tESt...:3 ", "site.test...:3", "site.test..", 4, ' '},
		{"site.test.", "site.test.", "site.test", 7, 0},
		{"site.test..", "site.test..", "site.test.", 12, 0},
		{"site.test..a", "site.test..a", "site.test..a", 4, 0},
		{"ab@site.test?lang", "ab@site.test", "site.test", 7, '?'},
		{"site.test:1x", "site.test:1x", "site.test:1x", 4, 0},
		{"site.test@xy", "site.test@xy", "xy", 0, 0},
		{"site.test<drop", "site.test", "site.test", 7, 0},
		{"na<me@site.test", "na<me@site.test", "site.test", 7, 0},
		{"//[a/b?c]:8#top", "[a/b?c]:8", "[a/b?c]", 0, '#'},
		{"[AB<site", "[ab", "[ab", 16, '<'},
		{"a:12:90", "a:12:90", "a:12", 0, 0},
		{"a@", "a@", "", 0, 0},
		{"a@.x:23", "a@.x:23", ".x", 0, 0},
	} {
		b := []byte(tt.text)
		var storage [64]byte
		f := plan.Read(b, storage[:], false)
		if f.Status != 0 || string(storage[:f.End]) != tt.authority || string(storage[f.Host:f.NameEnd]) != tt.name ||
			f.Name != tt.roles || f.Stop != tt.stop || f.RawEnd-f.RawStart != len(tt.authority) {
			t.Fatal(tt.text, f)
		}
		for split := 0; split <= len(b); split++ {
			var dst [64]byte
			r := plan.Start(dst[:], false)
			r.Feed(b[:split], false)
			if !r.Facts().Stopped {
				r.Feed(b[split:], true)
			}
			if out := r.Facts(); out != f || string(dst[:out.End]) != tt.authority {
				t.Fatal(tt.text, split, out)
			}
		}
	}
	var v [64]byte
	if f := plan.Read([]byte("\\32.test"), v[:], true); !f.Seed || !f.Backslash || f.Leading != 2 || f.Labels != 1 || f.RawEnd != 8 {
		t.Fatal(f)
	}
	if f := plan.Read([]byte("/name"), v[:], true); f.Status != Invalid || !f.Abandoned {
		t.Fatal(f)
	}
	if f := plan.Read([]byte("//name.example/test"), v[:3], false); f.Status != Overflow || f.End != 3 || f.RawStart != 2 || f.Stop != '/' {
		t.Fatal(f)
	}
	if f := plan.Read([]byte("//abc/path"), nil, false); f.Status != Overflow || f.End != 0 || f.RawStart != 2 || f.Stop != '/' {
		t.Fatal(f)
	}
	if f := plan.Read([]byte("a/path"), v[:1], true); f.Status != Overflow || f.End != 1 || f.Abandoned || f.Stop != '/' {
		t.Fatal(f)
	}
	if f := plan.Read([]byte("x@01.2.03.04.:8080"), v[:], false); f.Numbers.Count != 4 || f.Numbers.Parts[2] != 3 {
		t.Fatal(f)
	}
	r := plan.Start(v[:], false)
	if r.Feed([]byte("abc<"), false)&Pending == 0 {
		t.Fatal("premature angle")
	}
	if r.Feed([]byte("x@site.test"), true) != 0 || r.Facts().Name != 7 {
		t.Fatal(r.Facts())
	}
	b := []byte("test@site.test.:80/guide")
	if n := testing.AllocsPerRun(100, func() { plan.Read(b, v[:], false) }); n != 0 {
		t.Fatal(n)
	}
}
func TestInvalidAuthoritySpec(t *testing.T) {
	a := Word{ID: 1, Text: "test", Match: WordExact, FoldASCII: true, Class: 1}
	for _, s := range []AuthoritySpec{
		{Labels: &ASCIIClassifier{}}, {Words: []Word{a, a}}, {Words: []Word{{}}}, {Words: []Word{{ID: 1, Text: "x", Class: 1}}},
	} {
		if _, err := CompileAuthority(s); err == nil {
			t.Fatal(s)
		}
	}
}
