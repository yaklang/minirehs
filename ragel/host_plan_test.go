package ragel

import (
	"strings"
	"testing"
)

func TestHostReader(t *testing.T) {
	p, err := CompileHostPlan(HostSpec{Labels: []string{"(?i:mid|test)", "(?i:mark-.*)", "(?i:xn--.*)"}, Decoded: []HostRuneRange{{'a', 'z', 0}, {0x00e0, 0x00ff, 1}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		in                             string
		dns, root, port, padded        bool
		final, interior, deep, decoded uint64
	}{
		{"a.mid.mark-b.test:431", true, false, true, false, 1, 3, 1, 0},
		{"test.mid.test.:008", true, true, true, true, 1, 1, 0, 0},
		{"a.mark-b.ab.cd.ef:65536", true, false, false, false, 0, 2, 2, 0},
		{"a.-.unit", false, false, false, false, 0, 0, 0, 0},
		{".a.b", false, false, false, false, 0, 0, 0, 0},
		{"a.b..c", false, false, false, false, 0, 0, 0, 0},
		{"xN--bcher-kva.test:80", true, false, true, false, 1, 0, 0, 3},
		{"unit.Xn--bcher-kva", true, false, false, false, 4, 0, 0, 3},
		{"a." + strings.Repeat("b", 64), false, false, false, false, 0, 0, 0, 0},
		{"[::1]:22", false, false, false, false, 0, 0, 0, 0},
	} {
		b := []byte(tc.in)
		got := p.Inspect(b)
		if got.Qualified != tc.dns || got.Rooted != tc.root || got.DecimalPort != tc.port || got.PaddedPort != tc.padded || got.Final != tc.final || got.Interior != tc.interior || got.Deep != tc.deep || got.Decoded != tc.decoded {
			t.Errorf("%q %+v", tc.in, got)
		}
		for cut := 0; cut <= len(b); cut++ {
			s := p.Start()
			s.Feed(b[:cut])
			for j := cut; j < len(b); j++ {
				s.Feed(b[j : j+1])
				s.Feed(nil)
			}
			if s.Finish() != got {
				t.Fatalf("split %d %q", cut, b)
			}
			s.Feed(b)
			if s.Finish() != got {
				t.Fatal("reader mutated after finish")
			}
		}
	}
	b := []byte("a.b.c.d.:123")
	f := p.Inspect(b)
	if f.Colon != 8 || f.NameEnd != 7 || f.Last != 6 || f.Prev != 4 || f.Third != 2 || !f.AlphaFinal || !f.Simple {
		t.Fatalf("offsets %+v", f)
	}
	if n := testing.AllocsPerRun(100, func() { _ = p.Inspect(b) }); n != 0 {
		t.Fatal(n)
	}
}

func TestHostReaderLimits(t *testing.T) {
	for _, s := range []HostSpec{{Labels: []string{"("}}, {Decoded: []HostRuneRange{{10, 9, 1}}}, {Decoded: []HostRuneRange{{0, 10, 64}}}, {Decoded: make([]HostRuneRange, 257)}} {
		if _, err := CompileHostPlan(s); err == nil {
			t.Fatal("accepted malformed declaration")
		}
	}
}
