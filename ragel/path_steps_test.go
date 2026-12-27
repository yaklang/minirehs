package ragel

import (
	"encoding/base64"
	"math/rand"
	"strings"
	"testing"
)

func TestPathFusedOrigin(t *testing.T) {
	spec := pathDecisionSchema()
	for i := range spec.Tags {
		spec.Tags[i] = uint16(i * 389)
	}
	terms, err := CompileLiteralMask([]LiteralBit{{0, "%2f"}, {96, "%41"}})
	if err != nil {
		t.Fatal(err)
	}
	start, err := CompileStartPlan(StartSpec{Methods: []string{"GET"}, Target: terms, TargetSkip: 1, TargetLimit: 26})
	if err != nil {
		t.Fatal(err)
	}
	for _, window := range []int{0, 3, 7, 19, 128} {
		spec.Window = window
		paths, err := CompilePathSchema(spec)
		if err != nil || !paths.fusedOrigin {
			t.Fatal("missing path specialization", err)
		}
		for _, s := range []string{
			"/cAtalog//tag//cafÉ%41/blue+s/place",
			"/catalog/catalog/tag/car/leaf/path",
			"/01234567-89ab-cdef-0123-456789abcdef/name",
			"/U2Vhc29uYWw=/c%2Ft+/Winter%4",
			"/cat=t/hi+/a==m/catalog///",
			"/" + strings.Repeat("sCATa", 11) + "%2Fitem?name=s",
		} {
			wire := "GET " + s + " HTTP/1.1\r\nX-Test: yes\r\n"
			compareStartPath(t, start, paths, wire)
			for i := 0; i <= len(wire); i++ {
				compareStartPath(t, start, paths, wire, i, i)
			}
		}
	}
}

func TestPathCompiledSpelling(t *testing.T) {
	spec := pathDecisionSchema()
	r := rand.New(rand.NewSource(472))
	for _, on := range []bool{false, true} {
		spec.UUID, spec.Base64 = on, on
		p, err := CompilePathSchema(spec)
		if err != nil {
			t.Fatal(err)
		}
		uuid := []byte("01234567-89ab-cdef-0123-456789abcdef")
		for i, x := range uuid {
			for c := 0; c < 256; c++ {
				uuid[i] = byte(c)
				accept := isHexByte(byte(c))
				if x == '-' {
					accept = c == '-'
				}
				if p.Segment(uuid).UUID != (on && accept) {
					t.Fatalf("UUID byte %d at %d", c, i)
				}
			}
			uuid[i] = x
		}
		for n := 8; n <= 32; n++ {
			var src [40]byte
			_, _ = r.Read(src[:])
			s := base64.URLEncoding.EncodeToString(src[:n])
			got := p.Segment([]byte(s))
			if got.Base64 != on || got.EncodedText != (on && printablePrefix(src[:6])) || got.Padded != (on && n%3 != 0) {
				t.Fatalf("prefix or padding size %d", n)
			}
		}
	}
}
