package ragel

import (
	"bytes"
	"slices"
	"testing"
)

func exampleSeries() RunSeriesSpec {
	s := RunSeriesSpec{
		Parts:     []RunPart{{"a", 2, 4}, {"b", 1, 3}, {"", 0, 2}},
		Separator: '.', FrameStart: '[', FrameEnd: "].tag",
		Literals: []LiteralBit{{Bit: 0, Text: "memo "}, {Bit: 62, Text: "note"}},
	}
	for _, c := range []byte("abcxyz1234") {
		s.Alphabet[c] = true
	}
	s.Terminal[' '] = true
	return s
}
func TestRunSeriesOverlappingCuts(t *testing.T) {
	spec := exampleSeries()
	p, err := CompileRunSeries(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Parts[0].Prefix = "c"
	for in, want := range map[string][]string{
		"aa.b.":                              {"aa.b."},
		"MEMO aa.b.x note ax.b23.1 ":         {"aa.b.x", "ax.b23.1"},
		"a.b3.a ax.b.xxy a123.b22.x":         {"a123.b22.x"},
		"abc.b.b.x ax.b.ax.b3.c ":            {"ax.b3.c"},
		"memo aa.b.ax.2.b.x aa.b.c! aa.b.c ": {"aa.b.c"},
		"[[a].TAG aa.b.1 [more].tag aa.b.":   {"aa.b.1", "aa.b."},
		"aab.bb.c\xffax.b3.zz":               {"ax.b3.zz"},
		"bad.aa.b. ":                         {"aa.b."},
		"aa.. ":                              nil,
	} {
		b := []byte(in)
		var whole []RunSeries
		obs := p.Scan(b, func(v RunSeries) bool { whole = append(whole, v); return true })
		if obs.Status != 0 || len(whole) != len(want) {
			t.Fatalf("input %q got %+v want %+v", in, whole, want)
		}
		for i, v := range whole {
			a, z := v.Part(0)
			m, n := v.Part(1)
			start, end := v.Part(2)
			if string(b[a:end]) != want[i] || v.Count != 3 || z+1 != m || n+1 != start ||
				(v.Before&1 != 0) != bytes.Contains(bytes.ToLower(b[:a]), []byte("memo ")) {
				t.Fatal(in, i, v)
			}
		}
		if first := bytes.IndexByte(b, '.'); obs.FirstSeparator != first || first >= 0 && bytes.Count(b, []byte{'.'}) > 1 && obs.SecondSeparator != first+1+bytes.IndexByte(b[first+1:], '.') {
			t.Fatal("separator offsets", in, obs)
		}
		if in[0] == '[' && (obs.Frame != 1 || obs.FirstEnd != 3 || obs.Marker != 3) {
			t.Fatal(obs)
		}
		for i := 0; i <= len(b); i++ {
			r := p.Start()
			var got []RunSeries
			for idx, chunk := range [][]byte{b[:i], b[i:]} {
				for {
					var v RunSeries
					n, ok := r.Next(chunk, idx == 1, &v)
					if !ok {
						break
					}
					got = append(got, v)
					chunk = chunk[n:]
				}
				if idx == 0 && r.Observations().Status != Partial|Pending {
					t.Fatal(r.Observations())
				}
			}
			if !slices.Equal(got, whole) || r.Observations() != obs {
				t.Fatalf("%q cut %d %+v %+v", in, i, got, r.Observations())
			}
		}
	}
}
func TestRunSeriesLimits(t *testing.T) {
	for _, alter := range []func(*RunSeriesSpec){
		func(s *RunSeriesSpec) { s.Alphabet['.'] = true },
		func(s *RunSeriesSpec) { s.Parts = nil },
		func(s *RunSeriesSpec) { s.Parts = make([]RunPart, 9) },
		func(s *RunSeriesSpec) { s.Parts[0].Max = 1 },
		func(s *RunSeriesSpec) { s.Parts[0].Prefix = "A" },
		func(s *RunSeriesSpec) { s.Terminal['a'] = true },
		func(s *RunSeriesSpec) { s.FrameEnd = "[" },
		func(s *RunSeriesSpec) { s.Literals[0].Bit = 63 },
	} {
		s := exampleSeries()
		alter(&s)
		if _, err := CompileRunSeries(s); err == nil {
			t.Fatal("invalid spec accepted")
		}
	}
	s := exampleSeries()
	s.Parts = make([]RunPart, 8)
	for i := range s.Parts {
		s.Parts[i] = RunPart{"", 1, 1}
	}
	p, err := CompileRunSeries(s)
	if err != nil {
		t.Fatal(err)
	}
	hits := 0
	p.Scan([]byte("aa.b.a.a.a.a.a.a.a.a"), func(v RunSeries) bool { hits++; return true })
	if hits != 1 {
		t.Fatal(hits)
	}
}
