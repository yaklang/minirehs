//go:build cgo

package ragel

import (
	"testing"
	"unsafe"
)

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

func TestNativeRegionStartImage(t *testing.T) {
	if !is64BitInt {
		t.Skip("native start uses 64-bit counters")
	}
	p, o, _ := regionStartFixture(t, func(*ActionCtx) {})
	sc, err := p.newScratch(true)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	o.LazyMorpheme = false
	plan, err := p.CompileRegionPlan(o)
	if err != nil {
		t.Fatal(err)
	}
	start := plan.kernel.start
	if start == nil {
		t.Fatal("missing native start")
	}
	snapshot := *start
	t.Logf("template %d bytes including initial masks", unsafe.Sizeof(*start))
	var lv scanLoopVars
	for i, n := range []int{1, 7, 47, 48, 128, 513, 4096, 8} {
		if i == 3 {
			err = sc.SetSyntaxReducer(SyntaxOptions{Languages: SyntaxTokens, FieldProfile: true, MaxBytes: 256}, func(*TokenRegisters, SyntaxToken) {})
		} else if i == 6 {
			err = sc.SetSyntax(SyntaxOptions{})
		}
		if err != nil {
			t.Fatal(err)
		}
		mode := regionAuto
		if i%2 == 0 {
			mode |= regionNoMorpheme
		}
		p.prepareScanStream(make([]byte, n), ContextFlag(i+1), &o, sc, &lv, true, mode)
		expected := p.marshalC99RawIn(sc, 0, &o, &lv, true)
		st := &sc.cgo.raw.st
		want := *st
		st.pos, st.prev_cat_from, st.ac_state, st.num_runners, st.has_pending_trim = 1, 41, 21, 1, 1
		st.b64_jwt_matched, st.sketch.acc[11], st.syntax_best, st.raw_byte_mask[3] = 1, 2, 3, 4
		st.dirty_chain_mask[3], st.new_dfa_mask = 1, 3
		if len(sc.rawTrack.prodStates) > 0 {
			st.prod_states[0] = 1
		}
		if got := start.launch(sc, &lv); got != expected || *st != want || snapshot != *start {
			t.Fatalf("native launch changed on field %d", i)
		}
	}
}
