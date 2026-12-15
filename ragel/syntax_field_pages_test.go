package ragel

import (
	"bytes"
	"encoding/base64"
	"testing"
)

// Each repetition contains two substitutions one byte apart. The next
// gap is two bytes, so every repetition starts a new run.
func percentRuns(n int) []byte {
	return bytes.Repeat([]byte("%61x%62yz"), n)
}

func checkPercentRuns(t testing.TB, m *FieldSyntax, n, limit int) {
	t.Helper()
	if limit == 0 {
		limit = MaxSyntaxEdits
	}
	kept := min(limit, n)
	if m == nil || m.Mapped != uint32(5*kept) || m.MapLimited != (n > limit) ||
		m.Changes != uint32(2*n) || m.ErrorAt != -1 || m.EditRuns() != kept {
		t.Fatalf("unexpected mapping for %d runs with budget %d", n, limit)
	}
	begin := [...]uint32{0, 3, 4, 7, 8}
	end := [...]uint32{3, 4, 7, 8, 9}
	for i := uint32(0); i < m.Mapped; i++ {
		for _, length := range [...]uint32{1, 2, 17, m.Mapped - i} {
			j := min(m.Mapped, i+length) - 1
			lo, hi, ok := m.RawRange(i, j+1)
			if !ok || lo != i/5*9+begin[i%5] || hi != j/5*9+end[j%5] {
				t.Fatalf("budget %d, [%d,%d) mapped to [%d,%d) (ok %t)", limit, i, j+1, lo, hi, ok)
			}
		}
	}
	if _, _, ok := m.RawRange(0, m.Mapped+1); ok {
		t.Fatal("accepted an unmapped byte")
	}
}

func TestFieldEditBudget(t *testing.T) {
	o := SyntaxOptions{Languages: SyntaxTokens, Field: FieldPercent, MaxBytes: 16384}
	for _, limit := range []int{-1, MaxFieldEditRuns + 1} {
		o.MaxFieldEdits = limit
		if _, err := NewSyntaxState(o, nil); err == nil {
			t.Fatalf("accepted budget %d", limit)
		}
	}
	for _, limit := range []int{0, 1, 63, 64, 65, 127, 128, 129, 512, MaxFieldEditRuns} {
		o.MaxFieldEdits = limit
		s, err := NewSyntaxState(o, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range []int{MaxFieldEditRuns + 1, 1, 64, 65, 128, 129, 257} {
			s.Reset()
			b := percentRuns(n)
			for pos := 0; pos < len(b); pos += 19 {
				s.Push(b[pos:min(pos+19, len(b))])
			}
			s.Finish()
			m := s.FieldSyntax()
			checkPercentRuns(t, m, n, limit)
			if limit <= MaxSyntaxEdits && m.extra != nil {
				t.Fatal("allocated pages within inline budget")
			}
		}
	}
}

func TestFieldEditLateFork(t *testing.T) {
	const n = 131
	const at = 5 * n
	const raw = 9 * n
	prefix := percentRuns(n)
	for _, declared := range []FieldEncoding{FieldIdentity, FieldPercent} {
		s, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxTokens, Field: declared,
			FieldAlternatives: 1<<FieldPercent | 1<<FieldForm | 1<<FieldDoublePercent, MaxFieldEdits: 256}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tail := range []string{"", "+%2541", "%2541+", "%", "%2541+", ""} {
			s.Reset()
			s.Push(prefix)
			for i := range tail {
				s.Push([]byte{tail[i]})
			}
			s.Finish()
			for _, mode := range []FieldEncoding{FieldPercent, FieldForm, FieldDoublePercent} {
				view, ok := s.FieldView(mode)
				if !ok || view.Mapping == nil {
					t.Fatal("missing decoder", mode)
				}
				v := view.Mapping
				if tail == "" {
					checkPercentRuns(t, v, n, 256)
					continue
				}
				if lo, hi, ok := v.RawRange(at-5, at); !ok || lo != raw-9 || hi != raw {
					t.Fatal("changed prefix", mode, lo, hi)
				}
				if tail == "%" {
					if v.ErrorAt != raw || v.Mapped != at || v.MapLimited {
						t.Fatal("lost malformed offset", mode)
					}
					continue
				}
				var i uint32
				if tail[0] == '+' {
					i = 1
				}
				end := uint32(raw + 3)
				if mode == FieldDoublePercent {
					end = raw + 5
				}
				lo, hi, ok := v.RawRange(at+i, at+i+1)
				if !ok || lo != raw+i || hi != end+i || v.MapLimited {
					t.Fatal("crossed decoder mappings", mode, tail, lo, hi)
				}
			}
		}
	}
}

func TestFieldEditRegionReuse(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	limits := []int{132, 0, 1, 65, 256, 64, 130}
	b := percentRuns(132)
	for _, engine := range []*Program{p, p.PureGoView()} {
		s, err := engine.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err = s.SetSyntaxPlan(func(i int) SyntaxOptions {
			return SyntaxOptions{Languages: SyntaxSQL, Field: FieldPercent, MaxFieldEdits: limits[i]}
		}); err != nil {
			t.Fatal(err)
		}
		seen := 0
		if err = s.Begin(0, StreamOptions{SkipLegacyMaterialize: true}, RegionLimits{}, func(i int, _ []byte, sc *Scratch) {
			seen++
			checkPercentRuns(t, sc.FieldSyntax(), 132, limits[i])
		}); err != nil {
			t.Fatal(err)
		}
		for i := range limits {
			if ok, e := s.Push(i, b); !ok || e != nil {
				t.Fatal(i, e)
			}
		}
		if _, err = s.Finish(); err != nil || seen != len(limits) {
			t.Fatal(err, seen)
		}
	}
}

func TestFieldEditBase64(t *testing.T) {
	// Alternate the gaps between escaped base64 symbols so each group
	// of five symbols requires one run. The final raw span for a decoded
	// byte includes its two contributing symbols, even across a page.
	raw := bytes.Repeat([]byte("hello"), 150)
	encoded := base64.StdEncoding.EncodeToString(raw)
	var wire []byte
	var starts []uint32
	const hex = "0123456789ABCDEF"
	for i := 0; i < len(encoded); i++ {
		starts = append(starts, uint32(len(wire)))
		c := encoded[i]
		if i%5 == 0 || i%5 == 2 {
			wire = append(wire, '%', hex[c>>4], hex[c&15])
		} else {
			wire = append(wire, c)
		}
	}
	starts = append(starts, uint32(len(wire)))
	for _, limit := range []int{64, 65, 129, 200, 201} {
		s, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxTokens, Field: FieldPercentBase64, MaxFieldEdits: limit}, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.Push(wire)
		s.Finish()
		m := s.FieldSyntax()
		if m.ErrorAt != -1 || m.MapLimited != (limit < 200) || int(m.Mapped) != min(len(raw), limit*5*3/4) {
			t.Fatal(limit, m.Mapped, m.ErrorAt, m.MapLimited)
		}
		for j := uint32(0); j < m.Mapped; j++ {
			i := j + j/3
			if lo, hi, ok := m.RawRange(j, j+1); !ok || lo != starts[i] || hi != starts[i+2] {
				t.Fatal(limit, j, lo, hi, ok)
			}
		}
	}
}

func TestFieldEditPageReuse(t *testing.T) {
	s, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL, Field: FieldPercent,
		FieldAlternatives: 1<<FieldForm | 1<<FieldDoublePercent, MaxFieldEdits: 512}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := append(percentRuns(280), "+%2541"...)
	replay := func() {
		s.Reset()
		s.Push(b)
		s.Finish()
	}
	replay()
	if allocs := testing.AllocsPerRun(50, replay); allocs != 0 {
		t.Fatalf("warm page reuse allocated %v times per scan", allocs)
	}
}

func TestFieldEditMixedWidths(t *testing.T) {
	// One UTF-8 character can cover both halves of a surrogate pair.
	// Its individual output bytes must all identify the whole source.
	const group = `\uD83D\uDC26\u00e9x\n`
	s, err := NewSyntaxState(SyntaxOptions{
		Languages: SyntaxTokens, Field: FieldJSONString, MaxFieldEdits: 512,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const n = 129
	for i := 0; i < n; i++ {
		s.Push([]byte(group))
	}
	s.Finish()
	m := s.FieldSyntax()
	if m.MapLimited || m.ErrorAt >= 0 || m.Mapped != 8*n || m.EditRuns() != 3*n {
		t.Fatal(m.Mapped, m.ErrorAt, m.EditRuns())
	}
	start := [...]uint32{0, 0, 0, 0, 12, 12, 18, 19}
	end := [...]uint32{12, 12, 12, 12, 18, 18, 19, 21}
	for j := uint32(0); j < m.Mapped; j++ {
		base := j / 8 * uint32(len(group))
		lo, hi, ok := m.RawRange(j, j+1)
		if !ok || lo != base+start[j%8] || hi != base+end[j%8] {
			t.Fatal(j, lo, hi, ok)
		}
	}
}
