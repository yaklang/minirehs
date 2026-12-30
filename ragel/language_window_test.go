package ragel

import (
	"math/rand"
	"testing"
)

func TestLanguageWindowAtSourceBoundary(t *testing.T) {
	v := LanguageView{DropOpen: "[[", DropClose: "]]", InputLimit: 6}
	p, err := CompileLanguages(LanguageSpec{Terms: languageWords(t), Views: []LanguageView{v, {DropOpen: "[[", DropClose: "]]"}}})
	if err != nil {
		t.Fatal(err)
	}
	var r languageCursor
	for _, tc := range []struct {
		src   string
		width int
		terms uint64
	}{
		{"ab", 2, 1}, {"1234abcd", 6, 1}, {"12345abcd", 6, 0},
		{"ab[[x]]cd", 2, 1}, {"ab12[[xc]]cd", 4, 1},
		{"ab123[[c]]cd", 6, 1}, {"ab1234[[c]]cd", 6, 1},
		{"12ab34cd", 6, 1}, {"ab[[x]]cd", 2, 1},
	} {
		r.reset(p)
		for i := range tc.src {
			r.push(tc.src[i])
		}
		r.finish()
		z, ok := r.facts(1, len(tc.src))
		if !ok || z.Bytes != tc.width || z.Through != min(len(tc.src), 6) || z.SourceBytes != len(tc.src) || z.Terms[0] != tc.terms {
			t.Fatalf("bounded input length %d: available %t width %d through %d terms %d", len(tc.src), ok, z.Bytes, z.Through, z.Terms[0])
		}
		whole, ok := r.facts(2, len(tc.src))
		if !ok || whole.Through != len(tc.src) || len(tc.src) > 6 && whole.Terms[0]&2 == 0 {
			t.Fatal("source clipping leaked to sibling")
		}
	}
	for _, views := range [][]LanguageView{{{DropOpen: "[[", DropClose: "]]", InputLimit: -1}}, {v, {Parent: 1, Omit: BuildByteSetMask("x")}}} {
		if _, e := CompileLanguages(LanguageSpec{Terms: languageWords(t), Views: views}); e == nil {
			t.Fatal("invalid window accepted")
		}
	}
}

func TestInteriorHeadProjection(t *testing.T) {
	p := RecordInterior{Heads: 1, Window: 8, Alphabet: BuildByteSetMask("abA2/_"), End: BuildByteSetMask("/_"), Unique: BuildByteSetMask("/"),
		Require: [3][4]uint64{BuildByteSetMask("ab"), BuildByteSetMask("A"), BuildByteSetMask("2")}}
	spec := RadixRecords{Widths: [64]uint8{3, 4}, Boundary: &RecordBoundary{Interior: &p}, Records: 2, Views: 1, MaxEncoded: 120, Decode: &BinaryLexicon{}}
	plan, e := compileRadixRecords(spec, 1)
	if e != nil {
		t.Fatal(e)
	}
	window := p.Window
	p.Window = 0
	if _, e = compileRadixRecords(spec, 1); e == nil {
		t.Fatal("empty lookbehind")
	}
	r := rand.New(rand.NewSource(928))
	const alphabet = "abA2/_axA2"
	for n := 0; n < 1200; n++ {
		buf := make([]byte, 1+r.Intn(116))
		var s interiorState
		for j := range buf {
			buf[j] = alphabet[r.Intn(len(alphabet))]
			hits := s.filter(plan.interior, buf[j], 3)
			end := j + 1 - 3
			expect := uint64(3)
			if end >= window && (buf[end-1] == '/' || buf[end-1] == '_') {
				kinds, slashes := 0, 0
				for _, b := range buf[end-window : end] {
					switch b {
					case 'a', 'b':
						kinds |= 1
					case 'A':
						kinds |= 2
					case '2':
						kinds |= 4
					case '/':
						slashes++
					case '_':
					default:
						kinds |= 8
					}
				}
				if kinds == 7 && slashes <= 1 {
					expect = 2
				}
			}
			if hits != expect {
				t.Fatalf("window %d end %d got %d want %d", n, end, hits, expect)
			}
		}
	}
}
