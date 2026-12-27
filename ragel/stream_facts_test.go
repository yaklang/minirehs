package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func TestPassiveStreamLiterals(t *testing.T) {
	b := NewBuilder()
	ordinary := b.Flag("ordinary")
	b.RuleFlag(ordinary, b.LitI("green"))
	spec := []LiteralBit{{0, "banana"}, {1, "ana"}, {2, "loop"}, {63, "panda"}, {63, "loop"}, {3, "ana"}}
	b.ObserveLiterals(spec[:3]...)
	b.ObserveLiterals(spec[3:]...)
	next := b.Flag("later")
	b.RuleFlag(next, b.LitI("blue"))
	p, e := b.Compile()
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	only := p.DecisionFlags(BuildFlagMask(ordinary, next, 64, 127))
	if only != BuildFlagMask(ordinary, next) {
		t.Fatal("fact range overlaps a decision word")
	}
	m, _ := CompileLiteralMask(spec)
	for _, pr := range []*Program{p, p.PureGoView()} {
		sc, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		opts := StreamOptions{EnableInlineDecode: true}
		r := rand.New(rand.NewSource(9742))
		for n := 0; n < 450; n++ {
			list := []string{"banAna", "Loop", "paNda", "%6cOop", "green", "BLUE", "plain", "mix", "aNa", "%20"}
			var pieces []string
			for j := 0; j < n%17+1; j++ {
				pieces = append(pieces, list[r.Intn(len(list))])
			}
			raw := []byte(strings.Repeat(" ", n%130) + strings.Join(pieces, " "))
			if _, err = pr.ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			hasEffect := false
			for i, v := range [][]byte{raw, sc.NormBytes()} {
				got, known := sc.LiteralFacts(TrackKind(i))
				if len(v) == 0 {
					if known {
						t.Fatal("unused track reported")
					}
					continue
				}
				want, _ := m.Matches(v)
				if !known || got != want {
					t.Fatalf("row=%d track=%d known=%t got=%x want=%x", n, i, known, got, want)
				}
				s := strings.ToLower(string(v))
				hasEffect = hasEffect || strings.Contains(s, "green") || strings.Contains(s, "blue")
				if got != 0 && sc.ZeroTrackEffects() {
					t.Fatal("physical flags missing")
				}
			}
			if sc.ZeroDecisionEffects() == hasEffect {
				t.Fatalf("decision state leaked at row %d", n)
			}
		}
	}
}

func TestStreamMaskBindings(t *testing.T) {
	compile := func(spec []LiteralBit) *LiteralMask {
		m, err := CompileLiteralMask(spec)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	sb := []LiteralBit{{0, "blue"}, {5, "sky"}, {63, "sky"}, {64, "e sky"}, {78, "é"}, {127, "green"}, {4, " \x00 "}}
	small := compile([]LiteralBit{{5, ".."}, {0, "sky"}, {0, "sky"}, {4, "light"}})
	foreign := compile(sb)
	large := compile(sb)
	sb[0] = LiteralBit{12, "changed"}
	for _, base := range []bool{false, true} {
		b := NewBuilder()
		b.ObserveMask(large)
		b.ObserveMask(large)
		real := b.Flag("real")
		b.RuleFlag(real, b.LitI("ordinary"))
		if real != 128 {
			t.Fatalf("repeated binding consumed flag slots: %d", real)
		}
		if base {
			b.ObserveLiterals(LiteralBit{63, "light"})
		}
		b.ObserveMask(small)
		if base {
			b.ObserveLiterals(LiteralBit{1, "blue"})
		}
		p, err := b.Compile()
		if err != nil {
			t.Fatal(err)
		}
		decisions := p.DecisionFlags(BuildFlagMask(0, 64, 127, real, 192, 256))
		expected := BuildFlagMask(real)
		if !base {
			expected = BuildFlagMask(real, 256)
		}
		if decisions != expected {
			t.Fatal("decision mask lost ordinary flags or exposed passive flags")
		}
		for _, pr := range []*Program{p, p.PureGoView()} {
			sc, err := pr.NewScratch()
			if err != nil {
				t.Fatal(err)
			}
			opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, CollectMorphology: true}
			visit := func(s string) {
				raw := []byte(s)
				if _, err = pr.ScanStream(raw, 0, opts, sc); err != nil {
					t.Fatal(err)
				}
				ordinary := false
				for i, view := range [][]byte{raw, sc.NormBytes(), sc.B64Bytes()} {
					tr := TrackKind(i)
					if _, ok := sc.ObservedMask(tr, foreign); ok {
						t.Fatal("unbound dictionary reported")
					}
					for _, m := range []*LiteralMask{small, large} {
						got, ok := sc.ObservedMask(tr, m)
						lo, hi := m.Matches(view)
						if ok != (i == 0 || len(view) > 0) || got != [2]uint64{lo, hi} {
							t.Fatalf("track %d bits %x != %x %x known %v", i, got, lo, hi, ok)
						}
					}
					low := strings.ToLower(string(view))
					var want uint64
					if base && strings.Contains(low, "light") {
						want |= 1 << 63
					}
					if base && strings.Contains(low, "blue") {
						want |= 2
					}
					if v, ok := sc.LiteralFacts(tr); v != want || ok != (base && (i == 0 || len(view) > 0)) {
						t.Fatalf("track %d default bank %#x known %v", i, v, ok)
					}
					ordinary = ordinary || strings.Contains(low, "ordinary")
				}
				if sc.ZeroDecisionEffects() == ordinary {
					t.Fatal("decision changed by passive observations")
				}
			}
			for _, s := range []string{"Ordinary blue Sky", "Green..Blue%20Sky", "LIGHT", "%67Reen ..light", "grey", "blue sky", "light ordinary", "space \x00 and café", "blue%20sKy", strings.Repeat("blue sky.", 300), "Ymx1ZSBza3kgYW5kIGdyZWVuIGxpZ2h0IGF0IGRhd24=", "a"} {
				visit(s)
			}
			if _, ok := sc.ObservedMask(TrackKind(33), large); ok {
				t.Fatal("invalid track")
			}
			if _, ok := sc.ObservedMask(TrackRaw, nil); ok {
				t.Fatal("nil dictionary")
			}
			sc.Stats.ZeroSignalCertified = true
			if _, ok := sc.ObservedMask(TrackRaw, large); ok {
				t.Fatal("deferred result")
			}
			sc.Close()
		}
		p.Close()
	}
}

// The packed layout is private to the program. In particular, a dirty
// flag word cannot turn an empty neighboring mask into positive evidence.
func TestPackedStreamMaskBindings(t *testing.T) {
	compile := func(spec ...LiteralBit) *LiteralMask {
		m, err := CompileLiteralMask(spec)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	a := compile(LiteralBit{0, "tea"}, LiteralBit{60, "cup"})
	b := compile(LiteralBit{1, "cup"}, LiteralBit{0, "teacup"})
	c := compile(LiteralBit{0, "iced"})
	equal, foreign := compile(LiteralBit{0, "iced"}), compile(LiteralBit{0, "iced"})
	outside := compile(LiteralBit{62, "shop"})
	full := compile(LiteralBit{63, "hot"})
	wide := compile(LiteralBit{0, "day"}, LiteralBit{127, "tea"})
	builder := NewBuilder()
	ordinary := builder.Flag("real")
	builder.RuleFlag(ordinary, builder.LitI("separate"))
	masks := []*LiteralMask{c, b, wide, a, c, outside, full, equal}
	builder.ObserveMasks(masks...)
	builder.ObserveMask(c)
	builder.ObserveMasks(a, b, wide, full, equal)
	// 1 partially used decision word + 2 for wide + 1 for full
	// + 63/1 and 61/2 in two further words.
	if n := builder.Flag("after"); n != 6*64 {
		t.Fatalf("bound flag count %d", n)
	}
	p, err := builder.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, pr := range []*Program{p, p.PureGoView()} {
		sc, e := pr.NewScratch()
		if e != nil {
			t.Fatal(e)
		}
		opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true}
		for _, text := range []string{"ICED TEACUP", "%74ea%63up", "shop", "iced", "%49ced", "cup", "hot tea day", "separate", "table", "dGhlIGljZWQgdGVhY3VwIGluIHRoZSBzaG9w", "tea"} {
			raw := []byte(text)
			if _, err := pr.ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			if sc.ZeroDecisionEffects() == (text == "separate") {
				t.Fatal("passive and ordinary flags crossed")
			}
			for i, view := range [][]byte{raw, sc.NormBytes(), sc.B64Bytes()} {
				if _, ok := sc.ObservedMask(TrackKind(i), foreign); ok {
					t.Fatal("unbound alias")
				}
				for j, m := range masks {
					lo, hi := m.Matches(view)
					got, ok := sc.ObservedMask(TrackKind(i), m)
					if ok != (i == 0 || len(view) > 0) || got != [2]uint64{lo, hi} {
						t.Fatalf("view %d group %d got %#x want %#x,%#x", i, j, got, lo, hi)
					}
				}
			}
		}
	}
}

func TestLiteralProjectionIsolatedViews(t *testing.T) {
	b := NewBuilder()
	b.ObserveLiterals(LiteralBit{0, "blue"}, LiteralBit{4, "."})
	dict, err := CompileLiteralMask([]LiteralBit{{3, "blue"}, {8, ".green"}, {72, "+"}, {127, "noon"}})
	if err != nil {
		t.Fatal(err)
	}
	b.ObserveMask(dict)
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	for _, pr := range []*Program{p, p.PureGoView()} {
		sc, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		opts := StreamOptions{EnableInlineDecode: true, CollectMorphology: true, EnableBase64Peek: true}
		for _, str := range []string{"blue%2EGreen+tea", "snow%2E%2BNoon", "room", "中文 笔记", "key\\name.v2", "blue.\\B", "bG9uZyBibHVlIGJvb2sgb25l", "z"} {
			raw := []byte(str)
			if _, err = pr.ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			for j, v := range [][]byte{raw, sc.NormBytes(), sc.B64Bytes()} {
				tr := TrackKind(j)
				src := sc.ProjectLiterals(tr, len(v))
				if _, ok := sc.ProjectLiterals(tr, len(v)-1).Bits(); ok {
					t.Fatal("accepted a prefix")
				}
				if _, ok := sc.ProjectLiterals(tr, len(v)+1).Mask(dict); ok {
					t.Fatal("accepted a larger field")
				}
				got, ok := src.Mask(dict)
				if len(v) == 0 {
					if ok {
						t.Fatal("missing view")
					}
					continue
				}
				want0, want1 := dict.Matches(v)
				if !ok || got != [2]uint64{want0, want1} {
					t.Fatalf("dictionary mismatch on %d", tr)
				}
				f, k := src.Bits()
				if baseline, valid := sc.LiteralFacts(tr); !k || !valid || f != baseline {
					t.Fatal("wrong primary bits")
				}
				for c := 0; c < 256; c++ {
					found, available := src.HasFoldedByte(byte(c))
					if tr == TrackBase64 {
						if available {
							t.Fatal("no base64 alphabet")
						}
						continue
					}
					present := false
					for _, x := range v {
						if asciiLowerLUT[x] == asciiLowerLUT[c] {
							present = true
							break
						}
					}
					if !available || found != present {
						t.Fatalf("alphabet mismatch %d %02x %v %v %v", tr, c, found, available, present)
					}
				}
			}
		}
		if _, err := pr.ScanStream([]byte("plain"), 0, StreamOptions{}, sc); err != nil {
			t.Fatal(err)
		}
		if _, ok := sc.ProjectLiterals(TrackRaw, 5).HasFoldedByte('.'); ok {
			t.Fatal("absent morphology retained alphabet")
		}
		sc.Stats.ZeroSignalCertified = true
		if _, ok := sc.ProjectLiterals(TrackRaw, 5).Bits(); ok {
			t.Fatal("deferred projection")
		}
		sc.Close()
	}
}
