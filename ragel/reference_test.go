package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func testReferences(t *testing.T) *ReferencePlan {
	host, err := CompileHostPlan(HostSpec{})
	if err != nil {
		t.Fatal(err)
	}
	q, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "marker"}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileReferencePlan(ReferenceSpec{
		Schemes: []string{"(?i:https?)", "(?i:ftp)"}, Tolerant: 1,
		Separators: "／∕", MaxSeparators: 12, MaxAuthority: 384, Host: host, Query: q,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReferenceSplit(t *testing.T) {
	p := testReferences(t)
	for _, tc := range []struct {
		b, host, tail   string
		count           int
		relative, exact bool
	}{
		{"https://a.test:443/path?a=marker#frag", "a.test:443", "/path?a=marker#frag", 2, false, true},
		{"Ht Tp://user@a.test/a", "a.test", "/a", 2, false, false},
		{"//user@one@h.test%2fabc?key=y", "h.test", "%2fabc?key=y", 2, true, true},
		{"//h.test%5C", "h.test", "%5C", 2, true, true},
		{"https:abc.test", "abc.test", "", 0, false, false},
		{"http:s//a.test/b", "a.test", "/b", 2, false, false},
		{" http:∕／a.test/b", "a.test", "/b", 2, false, false},
		{"\t//a.test/b", "a.test", "/b", 2, true, false},
		{"//a.test%2", "a.test%2", "", 2, true, true},
		{"http://name.test:8/./a?x=2", "name.test:8", "/./a?x=2", 2, false, true},
		{"ftp://[::1]:20/aux", "[::1]:20", "/aux", 2, false, true},
		{"///a.test/b", "a.test", "/b", 3, true, false},
		{"\\@a.test", "a.test", "", 1, true, true},
	} {
		b := []byte(tc.b)
		f := p.Read(b)
		if f.Status != 0 || f.Start < 0 || string(b[max(f.At+1, f.Start):f.End]) != tc.host || string(b[f.End:]) != tc.tail || int(f.Count) != tc.count || f.Relative != tc.relative || (f.Direct >= 0) != tc.exact {
			t.Fatalf("%q %+v", b, f)
		}
		if strings.Contains(tc.tail, "marker") != (f.Tail.Terms[0] == 1) {
			t.Fatal(tc)
		}
		if f.NextAt(f.Start) != strings.Index(tc.b, "@") {
			t.Fatalf("separator %q", b)
		}
		if f.NextAt(f.At+1) >= 0 {
			t.Fatalf("beyond final separator %q", b)
		}
		for i := 0; i <= len(b); i++ {
			s := p.Start()
			if s.Feed(b[:i], false)&Partial == 0 {
				t.Fatal("closed before EOS")
			}
			for j := i; j < len(b); j++ {
				s.Feed(nil, false)
				s.Feed(b[j:j+1], false)
			}
			if s.Feed(nil, true) != f.Status || s.Facts() != f {
				t.Fatalf("split %d %q %+v", i, b, s.Facts())
			}
			if s.Feed(nil, true)&Invalid == 0 {
				t.Fatal("accepted second EOS")
			}
		}
	}
}

func TestReferenceBudget(t *testing.T) {
	p := testReferences(t)
	b := []byte("https://" + strings.Repeat("x", 82) + "@test.example/file")
	f := p.Read(b)
	if f.NextAt(0) != 90 || f.NextAt(91) != -1 || f.NextAt(512) != -1 {
		t.Fatal(f)
	}
	if a := testing.AllocsPerRun(100, func() { _ = p.Read(b) }); a != 0 {
		t.Fatal(a)
	}
	for _, s := range []string{"//" + strings.Repeat("a", 388), "https:" + strings.Repeat("/", 14) + "a.b"} {
		if p.Read([]byte(s)).Status&Overflow == 0 {
			t.Fatal("missing overflow")
		}
	}
	if _, err := CompileReferencePlan(ReferenceSpec{}); err == nil {
		t.Fatal("missing scheme plan")
	}
}

func TestReferenceChunkInvariant(t *testing.T) {
	p := testReferences(t)
	rng := rand.New(rand.NewSource(7))
	alphabet := []byte("/@?:#\\%25Cf., \x00☀／∕ab0\t")
	var buf [97]byte
	for n := 0; n < 10000; n++ {
		i := copy(buf[:], []string{"http:", "http://", "//", "ftp:", "/", ""}[n%6])
		b := buf[:i+rng.Intn(len(buf)-i)]
		for j := i; j < len(b); j++ {
			b[j] = alphabet[rng.Intn(len(alphabet))]
		}
		f := p.Read(b)
		s := p.Start()
		for j := 0; j < len(b); {
			end := min(len(b), j+rng.Intn(7)+1)
			s.Feed(b[j:end], false)
			j = end
		}
		s.Feed(nil, true)
		if s.Facts() != f {
			t.Fatalf("%q", b)
		}
		if f.Status == 0 && (f.Start < 0 || f.End < f.Start || f.End > len(b) || f.Direct >= 0 && (f.Limit < f.Direct || f.Limit > len(b))) {
			t.Fatalf("offsets %+v", f)
		}
	}
}
