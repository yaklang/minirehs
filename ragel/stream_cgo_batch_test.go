//go:build cgo

package ragel

import "testing"

// The batch starter and the general marshaller must agree on a fresh
// lane, even when the previous use left every kind of accumulator dirty.
func TestC99InitialBatchState(t *testing.T) {
	var p Program
	sc := new(Scratch)
	tr := &sc.rawTrack
	tr.ctx, tr.prevCatFrom = 17, -1
	tr.inLeadTrim, tr.inLineIndent = true, true
	tr.rawSOIState, tr.solStrictState = uint16(DeadDFAState), uint16(DeadDFAState)
	tr.prodStates = make([]uint16, 2)
	tr.activeProdMask, tr.activeDFAMask = 3, 1<<5
	sc.b64State.reset()
	sc.Stats.MinWinEntropy = 8
	opts := StreamOptions{EnableSyntaxWindow: true, EnableInlineDecode: true, EnableSketch12: true, EnableBase64Peek: true, EnableWindowEntropy: true, CollectMorphology: true}
	lv := scanLoopVars{n: 66, half: 33, decLimit: 48, prevRole: -1, winStep: 12, nextWinEnd: 23, collectMorph: true, needQB: true}
	lv.rawTrimAcc.reset()
	wantMask := p.marshalC99RawIn(sc, 0, &opts, &lv, false)
	st := &sc.cgo.raw.st
	want := *st
	st.pos, st.ac_state, st.num_runners, st.has_pending_trim = 37, 8, 1, 1
	st.dirty_reg_mask[1], st.dirty_slot_mask[0], st.dirty_chain_mask[3] = 1, 2, 4
	st.b64_jwt_matched, st.sketch.acc[11], st.syntax_best, st.raw_byte_mask[3] = 1, 2, 3, 4
	st.prod_states[1], st.dfa_states[5], st.new_dfa_mask = 9, 7, 3
	if mask := p.marshalC99RawIn(sc, 0, &opts, &lv, true); mask != wantMask || *st != want {
		t.Fatal("fresh batch lane differs from full initial state")
	}

	// A resume at zero must still preserve active state and the high words.
	tr.activeProdMask, tr.prodStates[0], tr.dfaStates[5] = 1, 2, 7
	for i := range sc.rawSketch.acc {
		sc.rawSketch.acc[i] = float32(i) - 4.25
	}
	sc.Stats.RawByteMask = [4]uint64{1, 2, 4, 1 << 63}
	tr.dirtyChainMask = [4]uint64{1 << 61, 3, 7, 1 << 62}
	saved, raw, chains := sc.rawSketch.acc, sc.Stats.RawByteMask, tr.dirtyChainMask
	before := p.marshalC99RawIn(sc, 0, &opts, &lv, false)
	clear(sc.rawSketch.acc[:])
	clear(sc.Stats.RawByteMask[:])
	clear(tr.dirtyChainMask[:])
	tr.prodStates[0], tr.dfaStates[5] = 0, 0
	st.pos = 1
	p.unmarshalC99RawOut([]byte("x"), sc, 0, &opts, &lv, before)
	if sc.rawSketch.acc != saved || sc.Stats.RawByteMask != raw || tr.dirtyChainMask != chains || tr.prodStates[0] != 2 || tr.dfaStates[5] != 7 {
		t.Fatal("resumed lane lost sketch, masks or DFA state")
	}
}

// A callback can write counters that the Go decoder finish will replace.
// Moving a short tail into C must not suppress this publication at EOF.
func TestC99BatchTailPublication(t *testing.T) {
	b := NewBuilder()
	b.OnMatch(b.Lit("!"), func(c *ActionCtx) {
		if c.Track() == TrackRaw {
			c.Stats().URLEncBytes = 99
		}
	})
	b.InMachine(MachineMain, func(m *MachineBuilder) {
		m.OnEOF(func(c *ActionCtx) {
			if c.Track() == TrackRaw {
				if c.Stats().URLEncBytes != 99 {
					t.Fatal("decoder counters visible before raw EOF")
				}
				c.Stats().HTMLEntCount = 7
			}
		})
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if !p.hasC99Fast() {
		t.Skip("native scanner unavailable")
	}
	a, z := newContentScratch(t, p), newContentScratch(t, p)
	opts := contentOptions()
	opts.ContentMinBytes = 0
	for _, tail := range []string{"%20green hills", "green hills", "!", "%20green hills"} {
		data := []byte("blue park!" + tail)
		if err := p.ScanStreamBatch([][]byte{data, data}, 0, opts, []*Scratch{a, z}); err != nil {
			t.Fatal(err)
		}
		want := 0
		if tail[0] == '%' {
			want = 3
		}
		for _, sc := range []*Scratch{a, z} {
			if sc.Stats.URLEncBytes != want || sc.Stats.HTMLEntCount != 0 {
				t.Fatalf("URL count %d, HTML count %d, want %d and 0", sc.Stats.URLEncBytes, sc.Stats.HTMLEntCount, want)
			}
		}
	}
}
