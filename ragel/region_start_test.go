package ragel

import (
	"bytes"
	"reflect"
	"strconv"
	"testing"
)

// Exercise the same native/Go transfers with and without a compiled
// startup. The first byte can require a Go action before any progress.
func regionStartFixture(t testing.TB, action ActionFunc) (*Program, StreamOptions, SubMachineID) {
	t.Helper()
	b := NewBuilder()
	color := b.Flag("color")
	b.RuleFlag(color, b.LitI("blue"))
	b.PrefixFlag(PrefixTrimSOI, true, b.Flag("opening"), "note")
	b.LinePrefixFlag(true, false, b.Flag("line"), "day")
	b.OnMatch(b.Lit("~"), action)
	calls := b.Slot("ends")
	for i := 0; i < 6; i++ {
		ch := byte('a' + i)
		b.DefineParallelDFA("letter"+string(ch), true, func(d *ParallelDFABuilder) {
			seen := d.NewState("seen")
			d.OnByte(d.Start(), ch, seen)
			d.OnDefault(d.Start(), d.Start())
			d.OnAny(seen, seen)
			d.EOFAddSlot(seen, calls, 1<<i)
		})
	}
	id := b.RegisterTrackState("keys", true, func() TrackState { return &testCompactRegionKeys{} })
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	var roles [256]byte
	for i := range roles {
		roles[i] = byte(i % 6)
	}
	return p, StreamOptions{CollectChainPositions: true, EnableSyntaxWindow: true, EnableInlineDecode: true,
		MaxDecodeBytes: 128 << 10, EnableBase64Peek: true, CollectMorphology: true, RoleLUT: &roles,
		EnableWindowEntropy: true, EnableSketch12: true, EnableMorpheme: true, LazyMorpheme: true, SkipLegacyMaterialize: true}, id
}

func TestRegionStartParity(t *testing.T) {
	type event struct {
		track                               TrackKind
		ctx                                 ContextFlag
		start, end, rawStart, rawEnd, depth int
		quote                               byte
	}
	var events []event
	p, opts, keys := regionStartFixture(t, func(c *ActionCtx) {
		events = append(events, event{c.Track(), c.Context(), c.MatchStart(), c.MatchEnd(), c.RawStart(), c.RawEnd(), c.BracketDepth(), c.QuoteState()})
	})
	scanner, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()
	type track struct {
		flags     [FlagWords]uint64
		slot      int32
		state     [6]DFAState
		positions ChainPositions
		valid     bool
		reduction TokenRegisters
		reduced   bool
	}
	type result struct {
		stats             StreamStats
		tracks            [3]track
		norm, b64         string
		rawKeys, normKeys []uint32
		spans             [][2]int
	}
	fields := [][]byte{
		[]byte("  note blue\nday a"), []byte("bl%75e+g%72een"), []byte("colors"), []byte("~ green"),
		[]byte("blue ~ day"), []byte("西湖の朝"), []byte("  "), bytes.Repeat([]byte("day ~ green %20"), 40),
		[]byte("~"), nil, []byte("blue"), []byte("blue%2"), []byte("blue\\u0020lake"), []byte("Ymx1ZSBza3kgYW5kIGdyZWVuIGdyYXNzLg=="),
		bytes.Repeat([]byte("weekly calendar "), 390), []byte("~ note"),
	}
	for pass := 0; pass < 4; pass++ {
		o := opts
		switch pass {
		case 1:
			o.MaxDecodeBytes = 7
			o.EnableSyntaxWindow = false
			o.SkipSubMachines = 1 << keys
		case 2:
			o = StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true}
		case 3:
			o.ContentMinBytes = 6
		}
		plan, err := p.CompileRegionPlan(o)
		if err != nil {
			t.Fatal(err)
		}
		if p.hasC99Fast() && strconv.IntSize == 64 && (plan.kernel.start != nil) != (pass != 3) {
			t.Fatalf("unexpected eligibility for profile %d", pass)
		}
		var tokens func(int) (SyntaxOptions, TokenReducer)
		if pass == 1 || pass == 2 {
			tokens = func(index int) (SyntaxOptions, TokenReducer) {
				if index%3 == 0 {
					return SyntaxOptions{}, nil
				}
				return SyntaxOptions{Languages: SyntaxTokens, FieldProfile: true, MaxBytes: 513, MaxTokens: 45, LocalField: pass == 2}, func(r *TokenRegisters, t SyntaxToken) {
					r[0]++
					r[1] = r[1]*31 + uint64(t.Start())<<32 + uint64(t.End())
				}
			}
		}
		if err := scanner.SetTokenPlan(tokens); err != nil {
			t.Fatal(err)
		}
		ctx := ContextFlag(pass % 2)
		var want []result
		var wantEvents []event
		var wantStats RegionStats
		for attempt := 0; attempt < 3; attempt++ {
			events = nil
			var got []result
			visit := func(i int, data []byte, sc *Scratch) {
				if i != len(got) || !bytes.Equal(data, fields[i]) {
					t.Fatalf("visit order changed at %d", i)
				}
				v := result{stats: sc.Stats, norm: string(sc.NormBytes()), b64: string(sc.B64Bytes())}
				for k := range v.tracks {
					kind := TrackKind(k)
					if tr := sc.trackPtr(kind); tr != nil {
						v.tracks[k].flags = tr.flags
					}
					if regs := sc.TrackReduction(kind); regs != nil {
						v.tracks[k].reduction, v.tracks[k].reduced = *regs, true
					}
					v.tracks[k].slot = sc.TrackSlot(kind, 0)
					v.tracks[k].positions, v.tracks[k].valid = sc.TrackChainPositions(kind)
					for j := range v.tracks[k].state {
						v.tracks[k].state[j] = sc.TrackDFAState(kind, DFAID(j))
					}
				}
				for n := range sc.NormBytes() {
					a, b := sc.NormRawRange(n, n+1)
					v.spans = append(v.spans, [2]int{a, b})
				}
				if len(sc.rawSketchKeys) > 0 {
					r := sc.TrackSubState(TrackRaw, keys).(*testCompactRegionKeys)
					if r.outOfOrder {
						t.Fatal("sketch order")
					}
					v.rawKeys = append(v.rawKeys, r.raw[:(r.rawN+3)/4]...)
					v.normKeys = append(v.normKeys, r.decoded[:(r.decodedN+3)/4]...)
				}
				got = append(got, v)
			}
			limits := RegionLimits{MaxRegions: len(fields)}
			if attempt == 0 {
				err = scanner.Begin(ctx, o, limits, visit)
			} else {
				err = scanner.BeginPlan(ctx, plan, limits, visit)
			}
			if err != nil {
				t.Fatal(err)
			}
			if pass%2 == 0 && !scanner.EnableArena() {
				t.Fatal("arena")
			}
			for i, data := range fields {
				var ok bool
				switch i % 4 {
				case 0:
					ok, err = scanner.PushLiteralPlus(i, data)
				case 1:
					ok, err = scanner.Push(i, data)
				case 2:
					ok, err = scanner.PushNoMorpheme(i, data)
				case 3:
					ok, err = scanner.PushJSONString(i, data)
				}
				if err != nil || !ok {
					t.Fatalf("push %d failed", i)
				}
			}
			if ok, e := scanner.Push(len(fields), nil); ok || e != nil {
				t.Fatal("region limit")
			}
			stats, e := scanner.Finish()
			if e != nil || len(got) != len(fields) || len(events) == 0 {
				t.Fatalf("callback completion %v", e)
			}
			if attempt == 0 {
				want, wantEvents, wantStats = got, events, stats
				continue
			}
			if stats != wantStats || !reflect.DeepEqual(events, wantEvents) {
				t.Fatalf("profile %d callback or budget mismatch", pass)
			}
			for i := range got {
				if !reflect.DeepEqual(want[i], got[i]) {
					t.Fatalf("profile %d attempt %d field %d changed", pass, attempt, i)
				}
			}
		}
	}
}

func BenchmarkRegionStart(b *testing.B) {
	p, o, _ := regionStartFixture(b, func(*ActionCtx) {})
	plan, err := p.CompileRegionPlan(o)
	if err != nil {
		b.Fatal(err)
	}
	if plan.kernel.start == nil {
		b.Skip("requires native startup")
	}
	fields := [][]byte{[]byte("blue"), []byte("  note hello world"), []byte("bl%75e+sky"), []byte("京都の風景"), []byte("red"), []byte("day ~ june"), []byte("postcards"), bytes.Repeat([]byte("weekly colors. "), 6)}
	for _, compiled := range []bool{false, true} {
		choice, name := *plan, "compiled"
		if !compiled {
			choice.kernel.start = nil
			name = "dynamic"
		}
		b.Run(name, func(b *testing.B) {
			s, e := p.NewRegionScanner()
			if e != nil {
				b.Fatal(e)
			}
			defer s.Close()
			visit := func(i int, data []byte, sc *Scratch) {
				if sc.Stats.BytesTotal != len(data) {
					b.Fatal(i)
				}
			}
			batch := func() {
				if err := s.BeginPlan(0, &choice, RegionLimits{}, visit); err != nil {
					b.Fatal(err)
				}
				for i, data := range fields {
					if ok, err := s.Push(i, data); err != nil || !ok {
						b.Fatal(i)
					}
				}
				if _, err := s.Finish(); err != nil {
					b.Fatal(err)
				}
			}
			batch()
			b.ReportAllocs()
			b.ResetTimer()
			for j := 0; j < b.N; j++ {
				batch()
			}
		})
	}
}
