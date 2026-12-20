package ragel

import (
	"strings"
	"testing"
)

// A native span can cross a start, a yield and a re-entry, or enter and
// retire the same DFA before returning to Go. Compare with the callback
// spelling, including inactive states (which are externally observable).
func TestPrefixEnterDFA(t *testing.T) {
	var hit, empty, count, callback SlotID
	var suffix, instant, impure DFAID
	build := func(declarative bool) *Program {
		b := NewBuilder()
		hit, empty, count, callback = b.Slot("suffix"), b.Slot("empty"), b.Slot("count"), b.Slot("callback")
		var err error
		suffix, err = b.DefineASCIIDFA("suffix", false, "a*b", 8, EffectAddSlot(hit, 1))
		if err != nil {
			t.Fatal(err)
		}
		instant, err = b.DefineASCIIDFA("nullable", false, "a*", 8, EffectAddSlot(empty, 1))
		if err != nil {
			t.Fatal(err)
		}
		impure = b.DefineParallelDFA("impure", false, func(d *ParallelDFABuilder) {
			d.OnByte(d.Start(), 'z', DeadDFAState, EffectAction(func(c *ActionCtx) { c.AddSlot(callback, 2) }))
		})
		enter := func(mode PrefixMode, tracks TrackMask, id DFAID, lits ...string) {
			if declarative {
				b.PrefixEnterDFA(mode, tracks, true, id, lits...)
			} else {
				b.OnPrefixTrack(mode, tracks, true, func(c *ActionCtx) { c.EnterDFA(id) }, lits...)
			}
		}
		enter(PrefixTrimSOI, TrackMaskRaw|TrackMaskDecoded, suffix, "q", "qa", "qx", "qxx", "go:")
		enter(PrefixSOI, TrackMaskRaw, instant, "q", "qx")
		enter(PrefixSOI, TrackMaskRaw, impure, "i")
		if declarative {
			b.LinePrefixAfterBreakEnterDFA(TrackMaskDecoded, true, suffix, "r", "ra")
			b.LinePrefixAfterBreakEnterDFA(TrackMaskRaw, false, impure, "!")
		} else {
			b.OnLinePrefixAfterBreakTrack(TrackMaskDecoded, true, func(c *ActionCtx) { c.EnterDFA(suffix) }, "r", "ra")
			b.OnLinePrefixAfterBreakTrack(TrackMaskRaw, false, func(c *ActionCtx) { c.EnterDFA(impure) }, "!")
		}
		b.OnPrefixTrack(PrefixSOI, TrackMaskRaw, false, func(c *ActionCtx) { c.AddSlot(count, 1) }, "go:")
		b.OnMatch(b.Lit("aaaaaa"), func(c *ActionCtx) { c.AddSlot(count, 1) })
		p, err := b.Compile()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Close() })
		return p
	}
	p, ref := build(true), build(false).PureGoView()
	makeLanes := func(p *Program) []*Scratch {
		lanes := make([]*Scratch, 8)
		for i := range lanes {
			sc, err := p.NewScratch()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { sc.Close() })
			lanes[i] = sc
		}
		return lanes
	}
	got, want := makeLanes(p), makeLanes(ref)
	opts := StreamOptions{CollectMorphology: true, EnableInlineDecode: true, MaxDecodeBytes: 256, EnableSketch12: true}
	for _, texts := range [][]string{
		{"q", "qb", "qab", "Qab", "   qab", "qa", "qxaab", "qxxb"},
		{"q%61b", "go:ab", "%71ab", " qaaaaaab", "iz", "qaabx", "q" + strings.Repeat("a", 94) + "b", "qxb"},
		{"%0aRab", "%52ab", "r%61b", "\r\n!z", "%0d%0ara", "a%0Ar%61b%0Arb", "a%0a Rab", "a%0Ar" + strings.Repeat("a", 64) + "b"},
		{"", "  iz", "qz", "ix", "qaaaaaaaaaaa", "qxx", "    GO:aa", "q" + strings.Repeat("a", 32) + "c"},
	} {
		inputs := make([][]byte, len(texts))
		for i, s := range texts {
			inputs[i] = []byte(s)
		}
		if err := p.ScanStreamBatch(inputs, 0, opts, got); err != nil {
			t.Fatal(err)
		}
		if err := ref.ScanStreamBatch(inputs, 0, opts, want); err != nil {
			t.Fatal(err)
		}
		for i, s := range texts {
			for _, tk := range []TrackKind{TrackRaw, TrackDecoded} {
				for _, id := range []DFAID{suffix, instant, impure} {
					if a, b := got[i].TrackDFAState(tk, id), want[i].TrackDFAState(tk, id); a != b {
						t.Fatalf("%q track %d dfa %d: state %d, want %d", s, tk, id, a, b)
					}
				}
				for _, slot := range []SlotID{hit, empty, count, callback} {
					if a, b := got[i].TrackSlot(tk, slot), want[i].TrackSlot(tk, slot); a != b {
						t.Fatalf("%q track %d slot %d: %d, want %d", s, tk, slot, a, b)
					}
				}
			}
		}
	}
}

// A terminal state can remain visible after the DFA leaves the active
// mask. Reuse the same raw and decoded lanes with and without a prefix.
func TestRetiredDFAReset(t *testing.T) {
	b := NewBuilder()
	slot, reg := b.Slot("count"), b.Reg("position")
	auto := b.DefineParallelDFA("automatic", true, func(d *ParallelDFABuilder) {
		d.OnByte(d.Start(), '!', DeadDFAState)
		d.OnDefault(d.Start(), d.Start())
	})
	parked := b.DefineParallelDFA("explicit", false, func(d *ParallelDFABuilder) {
		d.OnByte(d.Start(), '!', DeadDFAState, EffectAddSlot(slot, 1), EffectSetReg(reg, 2))
		d.OnDefault(d.Start(), d.Start())
	})
	b.PrefixEnterDFA(PrefixSOI, TrackMaskRaw|TrackMaskDecoded, false, parked, "x")
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, prog := range []*Program{p, p.PureGoView()} {
		sc, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		opts := StreamOptions{EnableInlineDecode: true}
		for _, pair := range []struct {
			s            string
			raw, decoded bool
		}{
			{"x!%61", true, true}, {"a%62", false, false}, {"%78%21", false, true}, {"%61", false, false}, {"x!%61", true, true}, {"b%63", false, false},
		} {
			if err := prog.ScanStreamBatch([][]byte{[]byte(pair.s)}, 0, opts, []*Scratch{sc}); err != nil {
				t.Fatal(err)
			}
			for tr, hit := range [...]bool{pair.raw, pair.decoded} {
				k := TrackKind(tr)
				want, count := DFAStart, int32(0)
				if hit {
					want, count = DeadDFAState, 1
				}
				if a, b := sc.TrackDFAState(k, auto), sc.TrackDFAState(k, parked); a != want || b != want || sc.TrackSlot(k, slot) != count || sc.TrackReg(k, reg) != 2*count {
					t.Fatalf("%q track %d: automatic %d explicit %d slot %d reg %d, want state %d count %d", pair.s, tr, a, b, sc.TrackSlot(k, slot), sc.TrackReg(k, reg), want, count)
				}
			}
		}
		sc.Close()
	}
}
