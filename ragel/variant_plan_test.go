package ragel

import (
	"encoding/base64"
	"math/rand"
	"strings"
	"testing"
)

func variantTestPlan(t *testing.T) (*Program, *VariantPlan) {
	t.Helper()
	b := NewBuilder()
	m, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "blue ice"}, {Bit: 1, Text: "blue+ice"}, {Bit: 2, Text: "red"}, {Bit: 3, Text: "ice"}, {Bit: 4, Text: "A%00B"}, {Bit: 5, Text: "%2"}, {Bit: 6, Text: "%+"}})
	if err != nil {
		t.Fatal(err)
	}
	x, err := CompileLiteralMask([]LiteralBit{{Bit: 1, Text: "blue"}, {Bit: 3, Text: "frost"}})
	if err != nil {
		t.Fatal(err)
	}
	form := CompilePercentPlan(PercentOptions{PlusAsSpace: true, AllowMalformed: true, PreserveEscapedNUL: true})
	strict := CompilePercentPlan(PercentOptions{PlusAsSpace: true, RequireUTF8: true})
	literal := CompilePercentPlan(PercentOptions{AllowMalformed: true, PreserveEscapedNUL: true})
	esc, err := CompileEscapePlan(EscapeOptions{Hex8: "x", Hex16: "u", ByteOnly: true, KeepUnknown: true})
	if err != nil {
		t.Fatal(err)
	}
	f := sampleFoldSpec(t)
	f.Limit = 32
	f.Words = nil
	f.Rules = nil
	fold, err := CompileFoldPlan(f)
	if err != nil {
		t.Fatal(err)
	}
	search, err := CompileASCIIClassifier([]string{"[a-z]*42"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	first, err := CompileASCIIClassifier([]string{"[0-9]+"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	def := VariantSpec{Base: m, Extra: x, Form: form, Literal: literal, Fold: fold, Escape: esc, Search: search, First: first,
		Start: [2]byte{'[', '['}, End: [2]byte{']', ']'}, Ident: BuildByteSetMask("abcd"), Quote: '"', OptionalLead: '/',
		MinPrefix: 4, MinWidth: 9, Limit: 256, Window: 20, Tail: 128, Rewrite: 32, SearchLimit: 32, FirstLimit: 16, MinPattern: 2,
		Radix: 96, InnerRadix: 32, MinQuoted: 8, MaxQuoted: 28, MinPrintable: 85}
	spec, err := CompileVariantPlan(def)
	if err != nil {
		t.Fatal(err)
	}
	if b.ObserveVariants(spec) == nil {
		t.Fatal("missing continuation accepted")
	}
	if b.ObserveJSONMasks(128, m) != nil || b.ObservePercentMasks(strict, 256, m) != nil || b.ObservePercentContinuation(form, 80, m) != nil || b.ObserveVariants(spec) != nil {
		t.Fatal("valid subscription rejected")
	}
	bad := def
	bad.Window = bad.Tail + 1
	if _, err := CompileVariantPlan(bad); err == nil {
		t.Fatal("window accepted")
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	return p, spec
}

func TestVariantSpellingBoundaries(t *testing.T) {
	p, z := variantTestPlan(t)
	defer p.Close()
	s, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	spell := []string{"a%00B%20blue+ice", "%0+%20blue+ice", "%2b%2B%25blue+ice", "%00%20blue+ice\\x44", "%2b%20blue%2Bice", "blue+ice", "A%00B", "%0%2520blue+ice", "blue%25252520ice", "blue%2525252520ice", "blue%2Bice", "%0+%20[[4+2]]", "%2542lue%2bice", "red", "X", "%2", "%"}
	for _, n := range []int{3, 4, 8, 9, 16, 32, 35, 79, 80, 81, 127, 128, 129, 253, 255, 256, 257, 311, 1023} {
		for _, token := range []string{"red", "blue+ice", "blue%20ice", "blue%2Bice", "%00%20blue+ice", "%20frost", "bla", "%25%2Bblue%20ice"} {
			spell = append(spell, strings.Repeat("a", n)+"!"+token, token+strings.Repeat("b", n), strings.Repeat("a", n)+"+/blue+ice"+token)
		}
	}
	alpha := "a%+x0fB21e b\x00\\"
	rng := rand.New(rand.NewSource(743))
	for i := 0; i < 2048; i++ {
		q := []byte(spell[rng.Intn(len(spell))])
		for j := 0; j < i%7; j++ {
			q[rng.Intn(len(q))] = alpha[rng.Intn(len(alpha))]
		}
		spell = append(spell, string(q))
	}
	var stale RegionOutput
	for _, inline := range []bool{true, false} {
		n := 0
		err = s.BeginOptionsOutputs(0, StreamOptions{CollectMorphology: true, EnableInlineDecode: inline, MaxDecodeBytes: 4096}, RegionLimits{}, func(o RegionOutput) {
			n++
			stale = o
			orig := []byte(spell[o.Index()])
			for _, isForm := range []bool{true, false} {
				d := z.spec.Literal
				if isForm {
					d = z.spec.Form
				}
				facts, ok := z.Projection(o, TrackRaw, isForm)
				if !ok || facts.Bytes != len(orig) {
					t.Fatalf("row %d length %d", o.Index(), facts.Bytes)
				}
				want := func(b []byte) (uint16, uint16) {
					lo, _ := z.spec.Base.Matches(b)
					hi, _ := z.spec.Extra.Matches(b)
					return uint16(lo), uint16(hi)
				}
				decode := func(b []byte) []byte {
					dec, ok := d.Decode(make([]byte, 0, len(b)), b, nil)
					if !ok {
						t.Fatal("invalid decoder")
					}
					return dec
				}
				if len(orig) > z.spec.Limit {
					tail := orig[len(orig)-z.spec.Window:]
					a, _ := want(orig[:z.spec.Window])
					b, _ := want(tail)
					if facts.Direct.Base != a|b {
						t.Fatalf("row %d oversize edges", o.Index())
					}
					w := decode(tail)
					if facts.Shortened != (len(w) < len(tail)) {
						t.Fatalf("row %d shortened", o.Index())
					}
					if facts.Shortened {
						a, b := want(w)
						if facts.TailDecoded.Base != a || facts.TailDecoded.Extra != b {
							t.Fatalf("row %d suffix %v want %v %v", o.Index(), facts.TailDecoded, a, b)
						}
					}
					continue
				}
				a, b := want(orig)
				if facts.Direct.Base != a || facts.Direct.Extra != b {
					t.Fatalf("row %d direct", o.Index())
				}
				if len(orig) > z.spec.Tail {
					continue
				}
				cur := orig
				for layer, h := range facts.Layers {
					w := decode(cur)
					if len(w) >= len(cur) {
						if h.Bytes != 0 {
							t.Fatalf("row %d form=%v unexpected layer %d len=%d", o.Index(), isForm, layer, h.Bytes)
						}
						break
					}
					a, b := want(w)
					if h.Bytes != len(w) || h.Direct.Base != a || h.Direct.Extra != b {
						t.Fatalf("row %d form=%v layer=%d len=%d bits=%+v want=%d %d %d", o.Index(), isForm, layer, h.Bytes, h.Direct, len(w), a, b)
					}
					cur = w
				}
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		for i, q := range spell {
			if _, err = s.Push(i, []byte(q)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = s.Finish(); err != nil || n != len(spell) {
			t.Fatal(err, n)
		}
		if _, ok := z.Projection(stale, TrackRaw, false); ok {
			t.Fatal("expired projection")
		}
	}
}

func TestVariantSealedResults(t *testing.T) {
	p, z := variantTestPlan(t)
	defer p.Close()
	s, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	enc := func(x string) string { return base64.RawStdEncoding.EncodeToString([]byte(x)) }
	sample := []string{enc("blue ice"), enc(enc("blue ice")), enc("blue ice") + ".", "\"" + enc("blue ice") + "\"", "/" + enc("blue ice"), "blue\\x20ice", "blue\\u0020ice", "blue\x00 ice", "%2541%255B%255B42%255D%255D", "%2541%255B%255Bxx%255D%255D[[42]]", "abcd!blue+ice%21", "abcd!blue+ice%00", "ordinary"}
	raw := make([][]byte, len(sample))
	for i, v := range sample {
		raw[i] = []byte(v)
	}
	var snapshots [13]VariantFacts
	var n int
	visit := func(o RegionOutput) {
		x, ok := z.Projection(o, TrackRaw, true)
		if !ok {
			panic("missing variant stream")
		}
		snapshots[o.Index()] = x
		n++
	}
	read := func() {
		n = 0
		err := s.BeginOptionsOutputs(0, StreamOptions{CollectMorphology: true}, RegionLimits{}, visit)
		if err != nil {
			panic(err)
		}
		for i, q := range raw {
			if _, err := s.Push(i, q); err != nil {
				panic(err)
			}
		}
		if _, err = s.Finish(); err != nil || n != len(sample) {
			panic("commit")
		}
	}
	read()
	for i, v := range raw {
		clear(v)
		raw[i] = []byte("fresh field")
	}
	old := snapshots
	read()
	if old[0].Transfer.Primary.Base&1 == 0 || old[1].Transfer.Nested.Base&1 == 0 || old[2].Transfer.Decoded || old[3].Transfer.Primary.Base&1 == 0 || old[4].WithoutLead.Primary.Base&1 == 0 {
		t.Fatal("radix")
	}
	if old[5].Unescaped.Base&1 == 0 || old[6].Unescaped.Base&1 == 0 || old[7].Elided.Base&1 == 0 {
		t.Fatal("rewrite")
	}
	if old[8].Layers[1].Direct.First != 1 || old[9].Layers[1].Direct.First != 0 {
		t.Fatal("first delimited body")
	}
	if !old[10].Padded || old[10].TailDecoded.Base&1 == 0 || old[11].Shortened {
		t.Fatal("prefix and shortened tail")
	}
	if old[12].Direct.Base != 0 || snapshots[0].Transfer.Decoded {
		t.Fatal("stale")
	}
	if n := testing.AllocsPerRun(100, read); n != 0 {
		t.Fatalf("%.0f allocations", n)
	}
}
