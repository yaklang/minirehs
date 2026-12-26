package ragel

import (
	"bytes"
	"math/rand"
	"net/url"
	"strings"
	"testing"
)

func TestPercentPlan(t *testing.T) {
	for _, tc := range []struct {
		cfg       PercentOptions
		src, want string
		ok        bool
	}{
		{PercentOptions{}, "xy+z%2B%20", "xy+z+ ", true},
		{PercentOptions{PlusAsSpace: true}, "xy+z%2b%20", "xy z+ ", true},
		{PercentOptions{PlusAsSpace: true, EscapedPlusAsSpace: true}, "xy+z%2b%20", "xy z  ", true},
		{PercentOptions{EscapedPlusAsSpace: true}, "+%2b", "+ ", true},
		{PercentOptions{PreserveEscapedNUL: true}, "%00\x00%2500", "%00\x00%00", true},
		{PercentOptions{PreserveEscapedNUL: true, Reject: BuildByteSetMask("%")}, "%00", "", false},
		{PercentOptions{Reject: BuildByteSetMask("a")}, "%61", "", false},
		{PercentOptions{Reject: BuildByteSetMask(" "), PlusAsSpace: true}, "+", "", false},
		{PercentOptions{RequireUTF8: true}, "%E4%B8%AD", "中", true},
		{PercentOptions{RequireUTF8: true}, "%E4%B8", "", false},
		{PercentOptions{}, "xy%a", "", false},
		{PercentOptions{AllowMalformed: true}, "xy%a%41%", "xy%aA%", true},
	} {
		p := CompilePercentPlan(tc.cfg)
		buf := []byte(tc.src)
		var m [4]uint64
		got, ok := p.Decode(buf[:0], buf, &m)
		if ok != tc.ok || ok && (string(got) != tc.want || m != BuildByteSetMask(tc.want)) {
			t.Fatalf("src %q got %q %v mask %x want %q %v", tc.src, got, ok, m, tc.want, tc.ok)
		}
		if ok && len(got) > 0 {
			short := make([]byte, 0, len(got)-1)
			if _, ok := p.Decode(short, []byte(tc.src), nil); ok {
				t.Fatal("short buffer succeeded")
			}
		}
	}
}

func TestBorrowPercentView(t *testing.T) {
	prog := buildMorphemeParityProgram(t, false)
	const hex = "0123456789abcdef"
	for _, pr := range []*Program{prog, prog.PureGoView()} {
		sc, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for _, plus := range []bool{false, true} {
			p := CompilePercentPlan(PercentOptions{PlusAsSpace: plus, RequireUTF8: true})
			unescape := url.PathUnescape
			if plus {
				unescape = url.QueryUnescape
			}
			r := rand.New(rand.NewSource(783))
			borrowed := 0
			for i := 0; i < 1800; i++ {
				var raw []byte
				if i%3 == 0 {
					raw = append(raw, strings.Repeat("test", 41)...)
				}
				const alphabet = "abc123zZ_-.+x8 "
				for k := r.Intn(54); k >= 0; k-- {
					if r.Intn(3) == 0 {
						b := byte(r.Intn(128))
						raw = append(raw, '%', hex[b>>4], hex[b&15])
					} else {
						raw = append(raw, alphabet[r.Intn(len(alphabet))])
					}
				}
				want, err := unescape(string(raw))
				if err != nil {
					t.Fatal(err)
				}
				var buf [256]byte
				var mask [4]uint64
				dec, ok := p.Decode(buf[:0], raw, &mask)
				if !ok || string(dec) != want || mask != BuildByteSetMask(want) {
					t.Fatalf("decode mismatch %q / %q", raw, want)
				}
				if _, err := pr.ScanStream(raw, 0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); err != nil {
					t.Fatal(err)
				}
				if v, ok := p.Borrow(sc); ok {
					borrowed++
					if !bytes.Equal(v, dec) || mask != sc.Stats.NormByteMask {
						t.Fatalf("not equivalent %q: %q vs %q", raw, v, dec)
					}
				}
			}
			if borrowed == 0 {
				t.Fatal("no eligible ordinary URL views")
			}
		}
	}
}

func TestPercentProjectionContracts(t *testing.T) {
	var plans []*PercentPlan
	for bits := 0; bits < 32; bits++ {
		o := PercentOptions{PlusAsSpace: bits&1 != 0, PreserveEscapedNUL: bits&2 != 0, RequireUTF8: bits&4 != 0, AllowMalformed: bits&8 != 0}
		if bits&16 != 0 {
			o.Reject[0] = 1
		}
		plans = append(plans, CompilePercentPlan(o))
	}
	r := rand.New(rand.NewSource(223))
	input := [][]byte{nil, []byte("%00"), []byte("a%2b+B%000"), []byte("a%FF+%00"), []byte("a%"), []byte("%a6%Z0%25"), []byte("%7E%41%5a%4F")}
	for i := 0; i < 120; i++ {
		b := make([]byte, r.Intn(80))
		const abc = "Az0+%1b%2%F\x00\xaf\xfc"
		for j := range b {
			b[j] = abc[r.Intn(len(abc))]
		}
		input = append(input, b)
	}
	var a, b [128]byte
	for _, raw := range input {
		for _, primary := range plans {
			v := primary.Project(a[:0], raw, nil)
			for _, q := range plans {
				out, m, ok, known := v.Read(q)
				if !known {
					if primary == q {
						t.Fatal("own view missing")
					}
					continue
				}
				var wantMask [4]uint64
				want, accepted := q.Decode(b[:0], raw, &wantMask)
				if accepted != ok || ok && (!bytes.Equal(out, want) || m != wantMask || cap(out) != len(out)) || !ok && (out != nil || m != ([4]uint64{})) {
					t.Fatalf("mismatched projection for %q: %#v -> %#v", raw, primary.options, q.options)
				}
			}
		}
	}
	short := plans[0].Project(nil, []byte("a"), nil)
	if _, _, _, known := short.Read(plans[0]); known {
		t.Fatal("insufficient storage should not reject a view")
	}
}
func TestPercentProjectionFieldReuse(t *testing.T) {
	p := CompilePercentPlan(PercentOptions{PreserveEscapedNUL: true, Reject: [4]uint64{1}})
	text := CompilePercentPlan(PercentOptions{RequireUTF8: true, Reject: [4]uint64{1}})
	var b [40]byte
	raw := []byte("B%2b%7A")
	if allocs := testing.AllocsPerRun(100, func() {
		v := p.Project(b[:], raw, nil)
		for _, q := range []*PercentPlan{p, text} {
			d, _, ok, known := v.Read(q)
			if !ok || !known || string(d) != "B+z" {
				t.Fatal("lost original case")
			}
		}
	}); allocs != 0 {
		t.Fatalf("allocs = %v", allocs)
	}
}

func TestPercentFoldedFacts(t *testing.T) {
	b := NewBuilder()
	spec := []LiteralBit{{Text: "banana", Bit: 0}, {Text: "+", Bit: 1}, {Text: " ", Bit: 2}, {Text: "cat", Bit: 63}}
	b.ObserveLiterals(spec...)
	program, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer program.Close()
	reference, err := CompileLiteralMask(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, pr := range []*Program{program, program.PureGoView()} {
		sc, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for _, options := range []PercentOptions{{}, {PlusAsSpace: true}, {EscapedPlusAsSpace: true}, {PreserveEscapedNUL: true}} {
			p := CompilePercentPlan(options)
			r := rand.New(rand.NewSource(7028))
			found := 0
			for i := 0; i < 1200; i++ {
				pieces := []string{"BAN%41na", "CaT", "a%2bb", "a+B", "%20", "%56", "%4A", "%2520", "%00", "c%41t", "%70qr", "space here", "%0d", "Ü"}
				raw := []byte(strings.Repeat("Aa", i%108) + "Ba%4Eana")
				for j := i % 9; j > 0; j-- {
					raw = append(raw, pieces[r.Intn(len(pieces))]...)
				}
				if _, err := pr.ScanStream(raw, 0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); err != nil {
					t.Fatal(err)
				}
				var buf [512]byte
				d, ok := p.Decode(buf[:0], raw, nil)
				if !ok {
					continue
				}
				if facts, known := p.FoldedLiteralFacts(sc, len(d)); known {
					found++
					want, _ := reference.Matches(d)
					if facts != want || !bytes.EqualFold(d, sc.NormBytes()) {
						t.Fatalf("case %d misaligned", i)
					}
					if _, ok := p.FoldedLiteralFacts(sc, len(d)-1); ok {
						t.Fatal("accepted prefix")
					}
				}
			}
			if found < 100 {
				t.Fatal("no folded facts for ordinary views")
			}
		}
	}
}

func TestPercentProjectionIndependentConsumers(t *testing.T) {
	for _, form := range []bool{true, false} {
		base := CompilePercentPlan(PercentOptions{AllowMalformed: true, PlusAsSpace: form})
		for _, raw := range []string{"", "%00%2b", "A%0aB", "x+y%25", "x%2B%20z%", "A\x00%00", "%E6%89%8B", "%F0%80%20", "%zz%00", "a%00z+%2B", "%2b%00%2B"} {
			b := []byte(raw)
			var storage, expanded, reference [80]byte
			v := base.Project(storage[:0], b, nil)
			for _, preserve := range []bool{true, false} {
				for _, strict := range []bool{true, false} {
					policy := PercentOptions{AllowMalformed: !strict, PlusAsSpace: form, RequireUTF8: strict, PreserveEscapedNUL: preserve}
					policy.Reject[0] = 1
					q := CompilePercentPlan(policy)
					data, m, ok, known := v.Read(q)
					if !known {
						a := v.ExpandNUL(expanded[:0])
						data, m, ok, known = a.Read(q)
					}
					var expected [4]uint64
					want, valid := q.Decode(reference[:0], b, &expected)
					if !known || ok != valid || ok && (!bytes.Equal(data, want) || m != expected) || !ok && (data != nil || m != [4]uint64{}) {
						t.Fatalf("%q %+v known %t accepted %t want %t", raw, policy, known, ok, valid)
					}
				}
			}
		}
	}
}

func TestPercentProjectionPlusView(t *testing.T) {
	for _, source := range []string{"a+b%2BC%2b", "%2B+%2B", "MiX%20ed", "%00+", "a%", "%25%2B", "%2b+z", "raw+%2b%00", "a%2B\xff"} {
		for j := 0; j < 4; j++ {
			plan := CompilePercentPlan(PercentOptions{PlusAsSpace: j&1 != 0, EscapedPlusAsSpace: j&2 != 0, AllowMalformed: true})
			var buf, src, cmp [128]byte
			v := plan.ProjectField(src[:0], []byte(source), nil)
			snapshot := src
			for i := 0; i < 32; i++ {
				out := PercentOptions{PlusAsSpace: true, EscapedPlusAsSpace: true, RequireUTF8: i&1 != 0, AllowMalformed: i&2 != 0}
				if i&4 != 0 {
					out.Reject[0] |= 1 << ' '
				}
				if i&8 != 0 {
					out.Reject[0] |= 1 << '+'
				}
				if i&16 != 0 {
					out.Reject[0] |= 1
				}
				target := CompilePercentPlan(out)
				var wantMask [4]uint64
				want, good := target.Decode(cmp[:0], []byte(source), &wantMask)
				got, mask, ok, known := v.ReadInto(target, buf[:])
				if !known || ok != good || ok && (string(want) != string(got) || mask != wantMask || cap(got) != len(got)) || snapshot != src {
					t.Fatalf("case %q (%d,%d) known=%v ok=%v want=%v", source, i, j, known, ok, good)
				}
			}
		}
	}
	p := CompilePercentPlan(PercentOptions{})
	d := CompilePercentPlan(PercentOptions{PlusAsSpace: true, EscapedPlusAsSpace: true})
	var buf [8]byte
	v := p.Project(buf[:0], []byte("a+%2B"), nil)
	if _, _, _, known := v.ReadInto(d, nil); known {
		t.Fatal("short storage supplied a derived spelling")
	}
	u := d.Project(buf[:0], []byte("a+%2B"), nil)
	if _, _, _, known := u.ReadInto(p, make([]byte, 10)); known {
		t.Fatal("inverse mapping invented original spelling")
	}
}
