package ragel

import "testing"

// A shared counter records actual Step work across branches. A reset
// affects only the local field; forking must not replay the prefix.
type countedUnitFold struct {
	visits *int
	tally  uint64
}

func (s *countedUnitFold) Reset()                 { s.tally = 0 }
func (s *countedUnitFold) Fork(src SymbolReducer) { s.tally = src.(*countedUnitFold).tally }
func (s *countedUnitFold) Step(b byte, src UnitSource) bool {
	(*s.visits)++
	s.tally = s.tally<<8 | uint64(src)
	return b != '!'
}
func (s *countedUnitFold) Seal() uint64 { return s.tally }

func TestSymbolFoldForksOnlyAtDivergence(t *testing.T) {
	steps := 0
	spec := SymbolFoldSpec{
		RawRoles: 1, PercentRoles: 1 | 2, EscapedRoles: 1 | 4,
		Percent: CompilePercentPlan(PercentOptions{PlusAsSpace: true}), MinBytes: 3, MaxBytes: 64,
		New: func() SymbolReducer { return &countedUnitFold{visits: &steps} },
	}
	fold, err := CompileSymbolFold(spec)
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	if err := b.ObserveSymbolFold(fold); err != nil {
		t.Fatal(err)
	}
	other, err := CompileSymbolFold(spec)
	if err != nil {
		t.Fatal(err)
	}
	if b.ObserveSymbolFold(other) == nil {
		t.Fatal("replaced existing subscriber")
	}
	flag := b.Flag("done")
	b.OnMatch(b.Lit("done"), func(c *ActionCtx) { c.SetFlag(flag) })
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	rs, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	const absent = ^uint64(0)
	for _, tc := range []struct {
		role                  FieldRole
		input                 string
		steps                 int
		raw, percent, escaped uint64
	}{
		{0, "shared", 6, 0, 0, 0},
		{0, "abc%31", 7, 0, 3, 0},
		{0, "abc%31\\n", 8 + len("1\\n") + len("\n"), 0, 3 << 16, 2},
		{0, "abc\\n%31", 8 + len("\n%31") + len("1"), 0, 3, 2 << 24},
		{0, "abc!end", 4, 0, 0, 0},
		{0, "a!", 0, absent, absent, absent},
		{1, "abc+%31", 5, absent, 1<<8 | 3, absent},
		{2, "abc\\u0031", 4, absent, absent, 6},
		{2, "abc\\uD800\\uDC00", 7, absent, absent, 0x0c0c0c0c},
		{2, "abc\\uD800\\u0031", 7, absent, absent, 0xffffff06},
		{3, "abc+%31", 0, absent, absent, absent},
	} {
		steps = 0
		deliveries := 0
		err := rs.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: true}, RegionLimits{MaxBytes: 256, MaxRegions: 2}, func(out RegionOutput) {
			deliveries++
			for view, want := range map[ViewKind]uint64{ViewRaw: tc.raw, ViewPercent: tc.percent, ViewJSON: tc.escaped, ViewDecoded: absent} {
				n, ok := fold.Read(out.Facts(), view)
				if ok != (want != absent) || ok && n != want {
					t.Errorf("input %q view %d: got (%x,%t) want %x", tc.input, view, n, ok, want)
				}
				if _, ok := other.Read(out.Facts(), view); ok {
					t.Fatal("unrelated plan supplied a proof")
				}
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		rs.SetNextFieldRole(tc.role)
		if _, err := rs.Push(0, []byte(tc.input)); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Finish(); err != nil {
			t.Fatal(err)
		}
		if deliveries != 1 || steps != tc.steps {
			t.Errorf("input %q deliveries %d steps %d want %d", tc.input, deliveries, steps, tc.steps)
		}
	}
}
