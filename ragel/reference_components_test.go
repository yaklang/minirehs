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
