package ragel

import (
	"strings"
	"testing"
)

func TestCookieValueProjection(t *testing.T) {
	forms, err := CompileASCIIClassifier([]string{"[A-Za-z]+", "[a-z0-9]+", "[+0-9A-Z%]+"}, 96)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileCookiePlan(CookieSpec{NameContains: []string{"pair"}, Forms: forms, MaxValueBytes: 16, MaxFormBytes: 8})
	if err != nil {
		t.Fatal(err)
	}
	var item CookiePair
	raw := []byte("a=b;b=;c=abcXYZ; d=%3B+99; e=abc    ;f=abcdefghi;g=x==;h=十;pair=test; i=" + strings.Repeat("a", 18) + ";k=hi")
	c := p.Read(raw)
	for i, want := range []struct{ known, forms bool }{
		{true, true}, {true, true}, {true, true}, {true, true}, {false, false},
		{true, false}, {true, true}, {false, false}, {false, false}, {false, false}, {true, true},
	} {
		if !c.Next(&item, nil) {
			t.Fatal(i)
		}
		b := raw[item.Equal+1 : item.End]
		if item.Value.Known != want.known || item.Value.FormsKnown != want.forms {
			t.Fatalf("item %d %+v", i, item)
		}
		if !want.known {
			continue
		}
		m, mask := forms.ClassifyWithMask(b)
		if mask[0] != item.Value.Mask[0] || mask[1] != item.Value.Mask[1] || want.forms && item.Value.Forms != m {
			t.Fatalf("projected %d differs from isolated value", i)
		}
	}
	if c.Next(&item, nil) {
		t.Fatal("extra")
	}
}

func TestCookieHeldProjectionBounds(t *testing.T) {
	for _, s := range []CookieSpec{{MaxFormBytes: -1}, {MaxValueBytes: -1}, {Forms: &ASCIIClassifier{}}} {
		if _, err := CompileCookiePlan(s); err == nil {
			t.Fatal("invalid limit or uncompiled forms")
		}
	}
	f, err := CompileASCIIClassifier([]string{"[[:alnum:]]+"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileCookiePlan(CookieSpec{Forms: f, MaxValueBytes: 8, MaxFormBytes: 8})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{7, 8, 9} {
		b := []byte("key=" + strings.Repeat("A", n) + ";tail=z")
		c := p.Read(b)
		var pair CookiePair
		if !c.Next(&pair, nil) || pair.Value.Known != (n <= 8) || pair.Value.FormsKnown != (n <= 8) || pair.End != 4+n {
			t.Fatal(pair)
		}
		if !c.Next(&pair, nil) || pair.Value.Forms != 1 || pair.Value.Mask[1] != 1<<('z'&63) {
			t.Fatal(pair)
		}
	}
}

func TestCookieProjectionIsolated(t *testing.T) {
	f, err := CompileASCIIClassifier([]string{"[[:alnum:]%]+"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	spec := EncodedObjectSpec{Prefix: "tag", MinSingle: 24, MinRepeated: 40, Limit: 128}
	o, err := CompileEncodedObjectPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileCookiePlan(CookieSpec{Objects: o, Forms: f})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"a=%7B%22", "b=%257b%2522", "c=%7b%22Tag=x", "d=%257b%2522x%253d"} {
		var want CookiePair
		cursor := p.Read([]byte(b))
		if !cursor.Next(&want, nil) || want.AssignmentDepth != 0 {
			t.Fatalf("unexpected isolated projection %+v", want)
		}
		cursor = p.Read([]byte(b + "; tail=" + strings.Repeat("a", 64)))
		var got CookiePair
		if !cursor.Next(&got, nil) || got != want {
			t.Fatalf("following field changed projection %+v vs %+v", got, want)
		}
	}
	spec.SingleVeto = "g"
	if _, err := CompileEncodedObjectPlan(spec); err == nil {
		t.Fatal("ambiguous alphabet")
	}
}
