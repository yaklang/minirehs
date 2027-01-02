package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func TestViewTerms(t *testing.T) {
	terms := func(ts ...string) *LiteralMask {
		var spec []LiteralBit
		for i, s := range ts {
			spec = append(spec, LiteralBit{Bit: i, Text: s})
		}
		m, err := CompileLiteralMask(spec)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	a, b := terms("ice", "sail", "blue", "blue lake", "green\tfern", "a\nb", "LIGHT", "😀"), terms("e", "cyan", "\ufffd", "1/3", "雪", "ice")
	v := NewBuilder()
	v.ObserveMasks(a)
	if e := v.ObserveJSONMasks(512, a, b, a); e != nil {
		t.Fatal(e)
	}
	if e := v.ObserveJSONMasks(128, a); e == nil {
		t.Fatal("budget conflict")
	}
	form := CompilePercentPlan(PercentOptions{PlusAsSpace: true, RequireUTF8: true})
	if err := v.ObservePercentMasks(form, 512, a, b); err != nil {
		t.Fatal(err)
	}
	if err := v.ObservePercentMasks(CompilePercentPlan(PercentOptions{}), 512, a); err == nil {
		t.Fatal("different transform shared a lane")
	}
	if len(v.viewTerms.bindings) != 2 {
		t.Fatal("duplicate dictionary")
	}
	p, err := v.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if len(p.machines[0].ac.viewBits) == 0 {
		t.Fatal("missing terms")
	}
	r, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	cases := []string{"blue", "ic\\u0065", "ice \\u0062lue laKE", "blue\\u0020laKe", "ice\\xblue", "a\\nb", "ice\\t", "gReEN\\tFERN", "b\\luE", "a\\ub", "a\\uQ000", "\\x", "\\\\", "\\ud83d\\ude00", "\\ud83d", "\\ude00", "\\ud800\\u0069ce", "\\ud800\\ud800\\udfff", "ice\\u00ff", "\\u96ea", "x\\", "1\\/3", "\xffice", "\xc0\\u0069ce", "ice%20light", "ice%5Cblue"}
	for _, n := range []int{0, 1, 2, 5, 7, 8, 9, 15, 16, 17, 27, 31, 32, 50, 63, 64, 127, 128, 201, 243, 501, 502, 503, 512} {
		cases = append(cases, strings.Repeat("z", n)+"ice BL\\u0055e "+strings.Repeat("q", 17))
	}
	rng := rand.New(rand.NewSource(226))
	parts := []string{"ice", "BLUE", "\\\\", "\\r", "\\u0000", "\\t", "\\q", "\\u00", "\\ud800", "\\udc00", "\\u0065", "\\u0020", " lake", "cy", "AN", "🍎", "\x80", "b", "a", "e", "u", "%20", "\n", "1", "\\/", "3", "li", "gh", "t", "\t"}
	for n := 0; n < 1024; n++ {
		var s strings.Builder
		for j := 0; j < n%29+1; j++ {
			s.WriteString(parts[rng.Intn(len(parts))])
		}
		cases = append(cases, s.String())
	}
	for _, s := range []string{"%", "a%f", "%gg", "%00", "%ff", "%C0%AF", "%E9%9B%AA", "i%63e", "Blue+LaKE", "ice%20lake", "a%0ab", "i%43E%2B%20Ice", "bl%55e", "green%09FERN", "a%2520b", "abc%58deF", "a+%2B", "%f0%9f%98%80", "x%38+\\u00fe", "\xC2%A2", "%C2\xA2", "ice%5c%75\\u0063", "a\n%41\\ud800"} {
		for _, prefix := range []int{0, 1, 7, 22, 80, 154, 512 - len(s), 513 - len(s)} {
			cases = append(cases, strings.Repeat("d", prefix)+s)
		}
	}
	for _, decode := range []bool{false, true} {
		opts := StreamOptions{CollectMorphology: decode, EnableInlineDecode: decode, MaxDecodeBytes: 512}
		count := 0
		err = r.BeginOptionsOutputs(0, opts, RegionLimits{}, func(out RegionOutput) {
			count++
			i := out.Index()
			raw := cases[i]
			for _, m := range []*LiteralMask{a, b} {
				for _, spec := range []ViewSpec{{Kind: ViewRaw}, {Kind: ViewDecoded}, {Kind: ViewJSON, MaxBytes: 512}, {Kind: ViewJSON, MaxBytes: 512, JSONStrict: true}, {Kind: ViewJSON, MaxBytes: 16}, {Kind: ViewPercent, Percent: form, MaxBytes: 512}, {Kind: ViewPercent, Percent: form, MaxBytes: 16}} {
					got, ok := spec.Terms(out, m)
					want, known := out.RescanViews().MatchViewMask(spec, m)
					if spec.Kind == ViewJSON || spec.Kind == ViewPercent {
						var buf [512]byte
						var data []byte
						var tags uint16
						valid := len(raw) <= spec.MaxBytes
						if valid {
							if spec.Kind == ViewJSON {
								data, tags, valid = decodeJSONStringBody([]byte(raw), buf[:0], spec.JSONStrict)
							} else {
								data, valid = form.Decode(buf[:0], []byte(raw), nil)
							}
						}
						actual, mask, actualTags, _, resolved := out.resolveView(spec)
						if valid != resolved || valid && (string(actual) != string(data) || mask != computeFoldedViewMask(data) || tags != actualTags) {
							t.Fatalf("view=%d case=%d decode=%v actual=%x %x tags=%x valid=%v want=%x %x tags=%x valid=%v", spec.Kind, i, decode, actual, mask, actualTags, resolved, data, computeFoldedViewMask(data), tags, valid)
						}
						if valid {
							var independent [2]uint64
							independent[0], independent[1] = m.Matches(data)
							if independent != got || !ok {
								t.Fatalf("view=%d case=%d independent=%v got=%v/%v", spec.Kind, i, independent, got, ok)
							}
							lane, _, _ := p.viewTerms.materialized(out.lane, spec, len(raw))
							if lane != nil && (lane.emitted+lane.prefix != len(data) || len(data) != 0 && &actual[0] != &lane.data[0]) {
								t.Fatal("replayed or copied result", i)
							}
						}
					}
					if known != ok || got != want {
						t.Fatalf("decode=%t case=%d input=%q view=%v got %x/%t want %x/%t fork=%+v", decode, i, raw, spec, got, ok, want, known, out.lane.escaped)
					}
				}
			}
			if _, ok := (ViewSpec{Kind: ViewPercent}).Terms(out, a); ok {
				t.Fatal("undeclared view")
			}
			if _, ok := (ViewSpec{Kind: ViewJSON}).Terms(out, nil); ok {
				t.Fatal("missing mask")
			}
			if len(raw) <= 512 && (strings.IndexByte(raw, '\\') >= 0) != out.lane.escaped.active {
				t.Fatal("wrong activation", i)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		for i, s := range cases {
			if i%3 == 0 {
				_, err = r.PushJSONString(i, []byte(s))
			} else {
				_, err = r.Push(i, []byte(s))
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if _, err = r.Finish(); err != nil || count != len(cases) {
			t.Fatal(err, count)
		}
	}
}

func TestViewTermsLifetime(t *testing.T) {
	b := NewBuilder()
	m, err := CompileLiteralMask([]LiteralBit{{Text: "blue green", Bit: 0}, {Text: "light", Bit: 2}})
	if err != nil {
		t.Fatal(err)
	}
	v := ViewSpec{Kind: ViewPercent, Percent: CompilePercentPlan(PercentOptions{PlusAsSpace: true}), MaxBytes: 128}
	if e := b.ObservePercentMasks(v.Percent, 128, m); e != nil {
		t.Fatal(e)
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	r, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var stale RegionOutput
	wrong := CompilePercentPlan(PercentOptions{})
	raw := []byte("Light BLUE+gre%65n")
	visit := func(out RegionOutput) {
		stale = out
		s := &out.lane.percentTerms
		if !s.active || s.prefix != 10 || s.prefix+s.emitted != len(raw)-2 || out.lane.escaped.active {
			t.Fatal("unexpected fork", s.prefix, s.emitted)
		}
		if got, ok := v.Terms(out, m); !ok || got[0] != 5 {
			t.Fatal(got, ok)
		}
		if _, ok := (ViewSpec{Kind: ViewJSON}).Terms(out, m); ok {
			t.Fatal("inactive decoder")
		}
		if _, ok := (ViewSpec{Kind: ViewPercent, Percent: wrong}).Terms(out, m); ok {
			t.Fatal("wrong decoder")
		}
	}
	run := func() {
		if e := r.BeginOptionsOutputs(0, StreamOptions{}, RegionLimits{}, visit); e != nil {
			t.Fatal(e)
		}
		if _, e := r.Push(0, raw); e != nil {
			t.Fatal(e)
		}
		if _, e := r.Finish(); e != nil {
			t.Fatal(e)
		}
		if _, ok := v.Terms(stale, m); ok {
			t.Fatal("expired view")
		}
	}
	run()
	if got := testing.AllocsPerRun(64, run); got != 0 {
		t.Fatal("allocations", got)
	}
}
