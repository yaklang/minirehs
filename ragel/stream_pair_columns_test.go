package ragel

import (
	"bytes"
	"testing"
)

// The first machine adds its two symbols, so many pair columns coincide.
// The second composes two base-17 digits modulo 263. It has at least 263
// distinct columns and needs offsets wider than 16 bits. Both products
// must preserve effect order, including when one of them retires first.
func TestProductPairColumns(t *testing.T) {
	for _, large := range []bool{false, true} {
		b := NewBuilder()
		left, right, calls := b.Slot("left"), b.Slot("right"), b.Slot("calls")
		add := func(name string, n, radix int, stop byte, slot SlotID) DFAID {
			return b.DefineParallelDFA(name, true, func(d *ParallelDFABuilder) {
				states := make([]DFAState, n)
				states[0] = d.Start()
				for i := 1; i < n; i++ {
					states[i] = d.NewState("")
				}
				for i, s := range states {
					for digit := 0; digit < 17; digit++ {
						d.OnByte(s, 'a'+byte(digit), states[(radix*i+digit+1)%n])
					}
					d.OnByte(s, stop, DeadDFAState)
					d.OnByte(s, '!', states[0], EffectAddSlot(slot, int32(i+1)*1000))
					d.OnDefault(s, s)
					d.EOFAddSlot(s, slot, int32(i+1))
				}
			})
		}
		sum := add("sum", 19, 1, 'x', left)
		digits := add("digits", 263, 17, 'y', right)
		b.OnMatch(b.Lit("resume"), func(c *ActionCtx) { c.AddSlot(calls, 1) })
		if large {
			flag := b.Flag("repeat")
			for j := 0; j < 256; j++ {
				b.RuleFlag(flag, b.Lit(string(bytes.Repeat([]byte{byte(j)}, 40))))
			}
		}
		p, err := b.Compile()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Close() })
		ac := &p.machines[0].ac
		if ac.use32 || (len(ac.trans16) >= 1<<21) != large || len(p.prodDFAs) != 2 ||
			p.prodDFAs[0].alphaShift != 5 || p.prodDFAs[1].alphaShift != 5 || p.prodDFAs[1].numStates < 263 {
			t.Fatal("expected two five-bit products with the requested pair plan")
		}
		ref := p.PureGoView()
		ref.plain = nil
		fast, slow := newContentScratch(t, p), newContentScratch(t, ref)
		opt := contentOptions()
		opt.ContentMinBytes = 0
		check := func(raw []byte) {
			t.Helper()
			if _, err := p.ScanStream(raw, 0, opt, fast); err != nil {
				t.Fatal(err)
			}
			if _, err := ref.ScanStream(raw, 0, opt, slow); err != nil {
				t.Fatal(err)
			}
			if fast.Stats != slow.Stats || !bytes.Equal(fast.NormBytes(), slow.NormBytes()) ||
				!bytes.Equal(fast.B64Bytes(), slow.B64Bytes()) {
				t.Fatalf("large=%v input=%q: stream mismatch", large, raw)
			}
			if fast.TrackSlot(TrackRaw, calls) != 1 || fast.TrackSlot(TrackDecoded, calls) != 1 {
				t.Fatalf("large=%v input=%q: expected one callback per text track", large, raw)
			}
			for tr := TrackRaw; tr <= TrackBase64; tr++ {
				for _, id := range []DFAID{sum, digits} {
					if fast.TrackDFAState(tr, id) != slow.TrackDFAState(tr, id) {
						t.Fatalf("large=%v input=%q track=%d dfa=%d: state mismatch", large, raw, tr, id)
					}
				}
				for _, slot := range []SlotID{left, right, calls} {
					if got, want := fast.TrackSlot(tr, slot), slow.TrackSlot(tr, slot); got != want {
						t.Fatalf("large=%v input=%q track=%d slot=%d got %d want %d", large, raw, tr, slot, got, want)
					}
				}
			}
			for j := range fast.NormBytes() {
				a, z := fast.NormRawRange(j, j+1)
				c, d := slow.NormRawRange(j, j+1)
				if a != c || z != d {
					t.Fatalf("large=%v input=%q norm[%d]: span mismatch", large, raw, j)
				}
			}
		}
		// Leave enough bytes after the callback to re-enter the C loop.
		tail := bytes.Repeat([]byte("bcdefghijklmnopq"), 4)
		for _, lead := range []string{"", "x", "y"} {
			for shift := 0; shift < 2; shift++ {
				prefix := lead + "abcdefghijkl"[:11+shift]
				raw := append([]byte(prefix+"aa!resume%41"), tail...)
				for a := byte('a'); a <= 'q'; a++ {
					for b := byte('a'); b <= 'q'; b++ {
						raw[len(prefix)], raw[len(prefix)+1] = a, b
						check(raw)
					}
				}
			}
		}
	}
}
