package ragel

import (
	"strings"
	"testing"
)

func TestComponentsUseCommittedDirectSpans(t *testing.T) {
	host, err := CompileHostPlan(HostSpec{Labels: []string{"(?i:acme)", "(?i:example)"}})
	if err != nil {
		t.Fatal(err)
	}
	ext, err := CompileASCIIClassifier([]string{"(?i:md|html)"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	terms, err := CompileLiteralMask([]LiteralBit{{Bit: 70, Text: "entry"}, {Bit: 1, Text: "ple/"}})
	if err != nil {
		t.Fatal(err)
	}
	opt := ReferenceComponents{Schemes: 1, Terms: terms, Extension: ext, PercentBytes: [4]uint64{1 << ' '}}
	spec := ReferenceSpec{Schemes: []string{"(?i:https?)", "ftp"}, Host: host, MaxSeparators: 8, MaxAuthority: 384, Components: &opt}
	plan, err := CompileReferencePlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	opt = ReferenceComponents{}
	for _, tc := range []struct {
		tail                                       string
		dotted, extension, space, percent, invalid bool
	}{
		{"/./entry.MD?a=%20", true, true, false, false, false},
		{"?title=entry.md", false, false, false, false, false},
		{"/a b.md?tag=%2", false, true, true, false, true},
		{"/a%20b.Md?a=123", false, true, false, true, false},
		{"?a=%21", false, false, false, false, true},
		{"/doc.md/new.x?title=x", false, false, false, false, false},
		{"?a=/./entry.Md#id", true, true, false, false, false},
		{"/doc.md?a=%G%20", false, true, false, false, true},
	} {
		text := "Http://acme.example" + tc.tail
		b := []byte(text)
		f := plan.Read(b)
		r := f.Components
		if !r.Active || f.Status != 0 || f.Host.Penultimate != 1 || f.Host.Final != 2 || !f.Host.LDHName ||
			(r.Extension != 0) != tc.extension || r.DotSegment != tc.dotted || r.HeadSpace != tc.space ||
			r.HeadPercent != tc.percent || (r.Escapes&Invalid != 0) != tc.invalid ||
			(r.Terms[1]&(1<<6) != 0) != strings.Contains(text, "entry") ||
			(r.Terms[0]&2 != 0) != strings.Contains(text, "ple/") {
			t.Fatalf("%q facts %+v", tc.tail, f)
		}
		for i := 0; i <= len(b); i++ {
			rd := plan.Start()
			rd.Feed(b[:i], false)
			if strings.HasSuffix(text[:i], "%") && rd.Facts().Components.Escapes&Pending == 0 {
				t.Fatal("pending", i)
			}
			rd.Feed(b[i:], true)
			if rd.Facts() != f {
				t.Fatal(tc.tail, i)
			}
		}
	}
	for _, name := range []string{"ftp://acme.example", "http:/acme.example", "//acme.example", " https://acme.example"} {
		if plan.Read([]byte(name)).Components.Active {
			t.Fatal(name)
		}
	}
	if _, err := CompileReferencePlan(spec); err == nil {
		t.Fatal("accepted empty component plan")
	}
	for _, q := range []struct {
		host               string
		ldh, port, rangeOK bool
	}{
		{"x.example:0", true, true, false}, {"n-z.example:00080", true, true, true}, {"_.example:99999", false, true, false}, {"n.example:", true, false, false}, {"e.example:2a", true, false, false},
	} {
		got := host.Inspect([]byte(q.host))
		if got.LDHName != q.ldh || got.PortDigits != q.port || got.DecimalPort != q.rangeOK {
			t.Errorf("%q %+v", q.host, got)
		}
	}
}

// Compare the compiled product and the independent cursors at every
// byte. The initial component prefix crosses '?' in several spellings.
func TestReferenceJointQuery(t *testing.T) {
	host, err := CompileHostPlan(HostSpec{})
	if err != nil {
		t.Fatal(err)
	}
	a, err := CompileLiteralMask([]LiteralBit{{70, "end?ab"}, {1, "?"}, {12, "cd"}, {94, "b%"}, {12, "abcd"}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := CompileLiteralMask([]LiteralBit{{70, "ab"}, {25, "end?ab"}, {94, "?a"}, {127, "cd"}, {2, "b%"}})
	if err != nil {
		t.Fatal(err)
	}
	spec := ReferenceSpec{Schemes: []string{"(?i:https?)"}, Host: host, MaxSeparators: 12, MaxAuthority: 32, Query: b,
		Components: &ReferenceComponents{Schemes: 1, Terms: a, PercentBytes: [4]uint64{1 << ' '}}}
	p, err := CompileReferencePlan(spec)
	if err != nil || p.query == nil {
		t.Fatal("missing query product", err)
	}
	slow := *p
	slow.query = nil
	check := func(data []byte, joint bool) {
		t.Helper()
		x, y := p.Start(), slow.Start()
		for i := range data {
			if x.Feed(data[i:i+1], false) != y.Feed(data[i:i+1], false) || x.Facts() != y.Facts() {
				t.Fatalf("partial at %d of %q", i, data)
			}
		}
		if (x.phase == referenceQuery) != joint {
			t.Fatalf("phase %d for %q", x.phase, data)
		}
		if x.Feed(nil, true) != y.Feed(nil, true) || x.Facts() != y.Facts() || p.Read(data) != y.Facts() {
			t.Fatalf("final %q", data)
		}
	}
	for _, tail := range []string{"", "aBcd#one=b&tw.o%20+end?ab///", "ab%", "aB%%20#?a\\.|", "cD   .#", "Ab%ab%z%G%4", "z?AB?ABcD"} {
		check([]byte("http://acme.test/end?"+tail), true)
		check([]byte("https://a.test/p#f?"+tail), true)
		check([]byte("http://a.test?"+tail), false)
	}
	all := []byte("http://a.test/end?ab%")
	for i := 0; i < 256; i++ {
		all = append(all, byte(i))
	}
	check(all, true)
	a, err = CompileLiteralMask([]LiteralBit{{0, strings.Repeat("x", 257)}})
	if err != nil {
		t.Fatal(err)
	}
	spec.Components.Terms = a
	unpaired, err := CompileReferencePlan(spec)
	if err != nil || unpaired.query != nil {
		t.Fatal("product budget", err)
	}
	if f := unpaired.Read([]byte("https://a.test/path?ab" + strings.Repeat("x", 257))); f.Components.Terms[0] != 1 || f.Tail.Terms[1]&(1<<6) == 0 {
		t.Fatal("missing independent evidence")
	}
}
