//go:build cgo

package ragel

/*
#cgo CFLAGS: -O3 -std=c99 -Wall
#cgo minirehs_scalar_stats CFLAGS: -DRAGEL_SCALAR_STATS
#cgo amd64,!minirehs_no_avx2 CFLAGS: -DRAGEL_ENABLE_AVX2_RAW
#include "stream_fast.h"
*/
import "C"

import (
	"math/bits"
	"runtime"
	"sync"
	"unicode"
	"unsafe"

	"golang.org/x/sys/cpu"
)

var c99InitOnce sync.Once

// Compile-time invariants ensuring Go and C99 fixed-array sizes and struct ABIs match identically.
var (
	_ [unsafe.Sizeof(C.uint64_t(0))]byte = [unsafe.Sizeof(uint64(0))]byte{}
	_ [unsafe.Sizeof(C.float(0))]byte    = [unsafe.Sizeof(float32(0))]byte{}

	_ [FlagWords - C.RAGEL_FLAG_WORDS]byte
	_ [C.RAGEL_FLAG_WORDS - FlagWords]byte
	_ [PendingFlagWords - C.RAGEL_PENDING_WORDS]byte
	_ [C.RAGEL_PENDING_WORDS - PendingFlagWords]byte
	_ [MaxSlots - C.RAGEL_MAX_SLOTS]byte
	_ [C.RAGEL_MAX_SLOTS - MaxSlots]byte
	_ [MaxRegs - C.RAGEL_MAX_REGS]byte
	_ [C.RAGEL_MAX_REGS - MaxRegs]byte
	_ [MaxParallelDFAs - C.RAGEL_MAX_PRODS]byte
	_ [C.RAGEL_MAX_PRODS - MaxParallelDFAs]byte
	_ [MaxCategories - C.RAGEL_MAX_CATEGORIES]byte
	_ [C.RAGEL_MAX_CATEGORIES - MaxCategories]byte
	_ [int(CtxCodeFenceMask) - C.RAGEL_CTX_CODE_FENCE_MASK]byte
	_ [C.RAGEL_CTX_CODE_FENCE_MASK - int(CtxCodeFenceMask)]byte
	_ [stepHistSlots - C.RAGEL_STEP_HIST_SLOTS]byte
	_ [C.RAGEL_STEP_HIST_SLOTS - stepHistSlots]byte
	_ [DirtyChainWords - C.RAGEL_DIRTY_CHAIN_WORDS]byte
	_ [C.RAGEL_DIRTY_CHAIN_WORDS - DirtyChainWords]byte
	_ [int(gateExit) - C.RAGEL_GATE_EXIT]byte
	_ [C.RAGEL_GATE_EXIT - int(gateExit)]byte
	_ [decodeStageBufCap - C.RAGEL_DEC_STAGE_CAP]byte
	_ [C.RAGEL_DEC_STAGE_CAP - decodeStageBufCap]byte
	_ [decLookaheadLag - C.RAGEL_DEC_LOOKAHEAD_LAG]byte
	_ [C.RAGEL_DEC_LOOKAHEAD_LAG - decLookaheadLag]byte
	_ [int(zwBeginLine) - C.RAGEL_ZW_BEGIN_LINE]byte
	_ [C.RAGEL_ZW_BEGIN_LINE - int(zwBeginLine)]byte
	_ [int(zwEndLine) - C.RAGEL_ZW_END_LINE]byte
	_ [C.RAGEL_ZW_END_LINE - int(zwEndLine)]byte
	_ [int(zwBeginText) - C.RAGEL_ZW_BEGIN_TEXT]byte
	_ [C.RAGEL_ZW_BEGIN_TEXT - int(zwBeginText)]byte
	_ [int(zwEndText) - C.RAGEL_ZW_END_TEXT]byte
	_ [C.RAGEL_ZW_END_TEXT - int(zwEndText)]byte
	_ [int(zwWordBound) - C.RAGEL_ZW_WORD_BOUND]byte
	_ [C.RAGEL_ZW_WORD_BOUND - int(zwWordBound)]byte
	_ [int(zwNoWordBnd) - C.RAGEL_ZW_NO_WORD_BND]byte
	_ [C.RAGEL_ZW_NO_WORD_BND - int(zwNoWordBnd)]byte
	_ [int(guardTrack) - C.RAGEL_GUARD_TRACK]byte
	_ [C.RAGEL_GUARD_TRACK - int(guardTrack)]byte
	_ [int(guardPrevTrimInSet) - C.RAGEL_GUARD_PREV_TRIM_IN_SET]byte
	_ [C.RAGEL_GUARD_PREV_TRIM_IN_SET - int(guardPrevTrimInSet)]byte

	_ [int(guardTagAttribute) - C.RAGEL_GUARD_TAG_ATTRIBUTE]byte
	_ [C.RAGEL_GUARD_TAG_ATTRIBUTE - int(guardTagAttribute)]byte

	// Struct size & field offset ABI verification
	_ [maxRunners - C.RAGEL_MAX_RUNNERS]byte
	_ [C.RAGEL_MAX_RUNNERS - maxRunners]byte
	_ [unsafe.Sizeof(glushkovRunner{}) - unsafe.Sizeof(C.ragel_c_runner{})]byte
	_ [unsafe.Sizeof(C.ragel_c_runner{}) - unsafe.Sizeof(glushkovRunner{})]byte
	_ [C.RAGEL_RAW_SKETCH_KEYS - (maxWideDeferredBytes - 2)]byte
	_ [unsafe.Sizeof(C.ragel_c_events{}) - C.RAGEL_SYNTAX_BATCH*unsafe.Sizeof(syntaxToken{})]byte
	_ [unsafe.Offsetof(glushkovRunner{}.state) - unsafe.Offsetof(C.ragel_c_runner{}.state)]byte
	_ [unsafe.Offsetof(C.ragel_c_runner{}.state) - unsafe.Offsetof(glushkovRunner{}.state)]byte

	_ [unsafe.Sizeof(trackFixed{}) - unsafe.Sizeof(C.ragel_c_track_fixed{})]byte
	_ [unsafe.Sizeof(C.ragel_c_track_fixed{}) - unsafe.Sizeof(trackFixed{})]byte
	_ [unsafe.Offsetof(trackFixed{}.slots) - unsafe.Offsetof(C.ragel_c_track_fixed{}.slots)]byte
	_ [unsafe.Offsetof(C.ragel_c_track_fixed{}.slots) - unsafe.Offsetof(trackFixed{}.slots)]byte
	_ [unsafe.Offsetof(trackFixed{}.bigram) - unsafe.Offsetof(C.ragel_c_track_fixed{}.bigram)]byte
	_ [unsafe.Offsetof(C.ragel_c_track_fixed{}.bigram) - unsafe.Offsetof(trackFixed{}.bigram)]byte
	_ [unsafe.Offsetof(trackFixed{}.positions) - unsafe.Offsetof(C.ragel_c_track_fixed{}.positions)]byte
	_ [unsafe.Offsetof(C.ragel_c_track_fixed{}.positions) - unsafe.Offsetof(trackFixed{}.positions)]byte
	_ [unsafe.Sizeof(chainPositions{}) - unsafe.Sizeof(C.ragel_c_positions{})]byte
	_ [unsafe.Sizeof(C.ragel_c_positions{}) - unsafe.Sizeof(chainPositions{})]byte
	_ [unsafe.Offsetof(trackFixed{}.lexer) - unsafe.Offsetof(C.ragel_c_track_fixed{}.lexer)]byte
	_ [unsafe.Offsetof(C.ragel_c_track_fixed{}.lexer) - unsafe.Offsetof(trackFixed{}.lexer)]byte
	_ [unsafe.Offsetof(trackFixed{}.fieldLex) - unsafe.Offsetof(C.ragel_c_track_fixed{}.field_lex)]byte
	_ [unsafe.Offsetof(C.ragel_c_track_fixed{}.field_lex) - unsafe.Offsetof(trackFixed{}.fieldLex)]byte
	_ [unsafe.Sizeof(fieldLexer{}) - unsafe.Sizeof(C.ragel_c_field_lexer{})]byte
	_ [unsafe.Sizeof(C.ragel_c_field_lexer{}) - unsafe.Sizeof(fieldLexer{})]byte
	_ [unsafe.Offsetof(fieldLexer{}.only) - unsafe.Offsetof(C.ragel_c_field_lexer{}.only)]byte
	_ [unsafe.Offsetof(C.ragel_c_field_lexer{}.only) - unsafe.Offsetof(fieldLexer{}.only)]byte
	_ [unsafe.Offsetof(fieldLexer{}.profile) - unsafe.Offsetof(C.ragel_c_field_lexer{}.profile)]byte
	_ [unsafe.Offsetof(C.ragel_c_field_lexer{}.profile) - unsafe.Offsetof(fieldLexer{}.profile)]byte
	_ [unsafe.Sizeof(syntaxToken{}) - unsafe.Sizeof(C.ragel_c_syntax_token{})]byte
	_ [unsafe.Sizeof(C.ragel_c_syntax_token{}) - unsafe.Sizeof(syntaxToken{})]byte
	_ [unsafe.Offsetof(chainPositions{}.count) - unsafe.Offsetof(C.ragel_c_positions{}.count)]byte
	_ [unsafe.Offsetof(C.ragel_c_positions{}.count) - unsafe.Offsetof(chainPositions{}.count)]byte

	_ [unsafe.Sizeof(scratchFixed{}) - unsafe.Sizeof(C.ragel_c_scratch_fixed{})]byte
	_ [unsafe.Sizeof(C.ragel_c_scratch_fixed{}) - unsafe.Sizeof(scratchFixed{})]byte
	_ [unsafe.Offsetof(scratchFixed{}.win24Freq) - unsafe.Offsetof(C.ragel_c_scratch_fixed{}.win24_freq256)]byte
	_ [unsafe.Offsetof(C.ragel_c_scratch_fixed{}.win24_freq256) - unsafe.Offsetof(scratchFixed{}.win24Freq)]byte
	_ [unsafe.Offsetof(contentAccum{}.word) - unsafe.Offsetof(C.ragel_c_content{}.word)]byte
	_ [unsafe.Offsetof(C.ragel_c_content{}.word) - unsafe.Offsetof(contentAccum{}.word)]byte
	_ [unsafe.Offsetof(contentAccum{}.rem) - unsafe.Offsetof(C.ragel_c_content{}.rem)]byte
	_ [unsafe.Offsetof(C.ragel_c_content{}.rem) - unsafe.Offsetof(contentAccum{}.rem)]byte
	_ [unsafe.Offsetof(trackFixed{}.layout) - unsafe.Offsetof(C.ragel_c_track_fixed{}.layout)]byte
	_ [unsafe.Offsetof(C.ragel_c_track_fixed{}.layout) - unsafe.Offsetof(trackFixed{}.layout)]byte
	_ [unsafe.Offsetof(layoutAccum{}.limit) - unsafe.Offsetof(C.ragel_c_layout{}.limit)]byte
	_ [unsafe.Offsetof(C.ragel_c_layout{}.limit) - unsafe.Offsetof(layoutAccum{}.limit)]byte

	_ [unsafe.Sizeof(MorphemeSummary{}) - 160]byte
	_ [160 - unsafe.Sizeof(MorphemeSummary{})]byte
	_ [unsafe.Sizeof(MorphemeSummary{}) - unsafe.Sizeof(C.ragel_c_morpheme_summary{})]byte
	_ [unsafe.Sizeof(C.ragel_c_morpheme_summary{}) - unsafe.Sizeof(MorphemeSummary{})]byte
	_ [unsafe.Offsetof(MorphemeSummary{}.IslandStart) - unsafe.Offsetof(C.ragel_c_morpheme_summary{}.island_start)]byte
	_ [unsafe.Offsetof(C.ragel_c_morpheme_summary{}.island_start) - unsafe.Offsetof(MorphemeSummary{}.IslandStart)]byte
	_ [unsafe.Offsetof(MorphemeSummary{}.AtomFamMask) - unsafe.Offsetof(C.ragel_c_morpheme_summary{}.atom_fam_mask)]byte
	_ [unsafe.Offsetof(C.ragel_c_morpheme_summary{}.atom_fam_mask) - unsafe.Offsetof(MorphemeSummary{}.AtomFamMask)]byte
	_ [unsafe.Offsetof(MorphemeSummary{}.TruthMask) - unsafe.Offsetof(C.ragel_c_morpheme_summary{}.truth_mask)]byte
	_ [unsafe.Offsetof(C.ragel_c_morpheme_summary{}.truth_mask) - unsafe.Offsetof(MorphemeSummary{}.TruthMask)]byte
	_ [unsafe.Offsetof(MorphemeSummary{}.IslandView) - unsafe.Offsetof(C.ragel_c_morpheme_summary{}.island_view)]byte
	_ [unsafe.Offsetof(C.ragel_c_morpheme_summary{}.island_view) - unsafe.Offsetof(MorphemeSummary{}.IslandView)]byte
	_ [unsafe.Offsetof(layoutAccum{}.extraDigits) - unsafe.Offsetof(C.ragel_c_layout{}.extra_digits)]byte
	_ [unsafe.Offsetof(C.ragel_c_layout{}.extra_digits) - unsafe.Offsetof(layoutAccum{}.extraDigits)]byte
	_ [unsafe.Sizeof(C.ragel_c_morph_vocab_entry{}) - unsafe.Sizeof(morphVocabEntry{})]byte
	_ [unsafe.Sizeof(morphVocabEntry{}) - unsafe.Sizeof(C.ragel_c_morph_vocab_entry{})]byte
	_ [unsafe.Sizeof(C.ragel_c_morph_step{}) - unsafe.Sizeof(compiledMorphStep{})]byte
	_ [unsafe.Sizeof(compiledMorphStep{}) - unsafe.Sizeof(C.ragel_c_morph_step{})]byte
	_ [unsafe.Sizeof(C.ragel_c_morph_start_mask{}) - unsafe.Sizeof(morphStartMask{})]byte
	_ [unsafe.Sizeof(morphStartMask{}) - unsafe.Sizeof(C.ragel_c_morph_start_mask{})]byte
)

// Use the ordinary Go step for dense tracks until the live set fits.
// The native loop checks the worst-case fanout before every spawn.
const c99RunnerCapacity = C.RAGEL_INLINE_RUNNERS

type cgoScratch struct {
	raw C.ragel_c_cgo_scratch
}

func (sc *Scratch) normHistogram() *[256]uint32 {
	return (*[256]uint32)(unsafe.Pointer(&sc.cgo.raw.sd.norm_freq))
}

func (p *Program) hasC99Fast() bool {
	return p != nil && p.cProg != nil
}

func isPureBinding(b *patBinding) bool {
	return len(b.actions) == 0
}

func isPureLocalPat(binds []patBinding) bool {
	for i := range binds {
		if !isPureBinding(&binds[i]) {
			return false
		}
	}
	return true
}

func convertZWSlice(src []glushkovZW) []C.ragel_c_zw_edge {
	if len(src) == 0 {
		return nil
	}
	out := make([]C.ragel_c_zw_edge, len(src))
	for k := range src {
		out[k].req_mask = C.uint8_t(src[k].reqMask)
		for w := 0; w < 8; w++ {
			out[k].bits[w] = C.uint64_t(src[k].bits[w])
		}
	}
	return out
}

// Probe rows never commit a match. A dead path is the only reason
// to suppress a starter. Any accepting path or exhausted budget sends
// the byte through the normal dispatcher.
const (
	probeFallback       = 1
	probeFirst          = 2
	probeMaxRows        = 256 - probeFirst // one byte per transition, <64 KiB per program
	probeRowsPerPattern = 16
	probeExtended       = 40 // rows and bytes of lookahead for low-overlap paths
)

func (gp *glushkovProg) probeReach(b int) []uint64 {
	if gp.single {
		return gp.reach1[b : b+1]
	}
	return gp.reachFlat[b*gp.nword:][:gp.nword]
}

// Compute the union of the successors of every matching position.
// This is valid only for expressions without zero-width assertions.
func (gp *glushkovProg) probeNext(state *[8]uint64, b int) (next [8]uint64, accept bool) {
	for w, reach := range gp.probeReach(b) {
		live := state[w] & reach
		if live&gp.lastAny[w] != 0 {
			return next, true
		}
		for ; live != 0; live &= live - 1 {
			pos := 64*w + bits.TrailingZeros64(live)
			orBits(&next, &gp.follow[pos], gp.nword)
		}
	}
	return next, false
}

// A longer negative proof removes a runner earlier. Only extend rules
// where the starter byte can occur at most maxSameRunners times along
// any live path. In particular, avoid changing which start is retained
// when overlapping runners of one rule would otherwise be merged.
//
// Count positions admitting any first byte. A backwards edge into or
// before that prefix could revisit one of them, so decline in that case.
func (gp *glushkovProg) boundedRestarts() bool {
	var starts [8]uint64
	for b := 0; b < 256; b++ {
		reach := gp.probeReach(b)
		for w, r := range reach {
			if gp.first[w]&r != 0 {
				for i, m := range reach {
					starts[i] |= m
				}
				break
			}
		}
	}
	count, last := 0, -1
	for w, m := range starts {
		if m != 0 {
			count += bits.OnesCount64(m)
			last = 64*w + bits.Len64(m) - 1
		}
	}
	if count > maxSameRunners {
		return false
	}
	for i, row := range gp.follow {
		for w, m := range row {
			if 64*w > min(i, last) {
				break
			}
			if m != 0 && 64*w+bits.TrailingZeros64(m) <= min(i, last) {
				return false
			}
		}
	}
	return true
}

// Compile a small prefix of each dormant NFA. Each rule has a local
// budget so a large expression cannot monopolize the shared table.
func starterProbes(cm *compiledMachine) (rows [][256]byte, roots, limits []byte) {
	roots = make([]byte, len(cm.glushkovs))
	limits = make([]byte, len(cm.glushkovs))
	for gi := range cm.glushkovs {
		gp := &cm.glushkovs[gi]
		if gp.acTriggered || gp.hasZW || len(rows) >= probeMaxRows {
			continue
		}
		base := len(rows)
		budget := probeRowsPerPattern

		if gp.boundedRestarts() {
			budget = probeExtended
		}
		limits[gi] = byte(budget)
		roots[gi] = byte(base + probeFirst)
		states := [][8]uint64{gp.first}
		index := map[[8]uint64]byte{gp.first: roots[gi]}
		for j := 0; j < len(states); j++ {
			var row [256]byte
			for b := range row {
				next, accept := gp.probeNext(&states[j], b)
				switch {
				case accept:
					row[b] = probeFallback
				case next == [8]uint64{}:
					continue
				case index[next] != 0:
					row[b] = index[next]
				case b >= 128 && budget == probeExtended:
					// Case folding may introduce many UTF-8 side paths.
					// Reserve new rows for ASCII. Any other live edge
					// continues in the full NFA from the original start.
					row[b] = probeFallback
				case len(states) >= budget || base+len(states) >= probeMaxRows:
					row[b] = probeFallback
				default:
					row[b] = byte(base + len(states) + probeFirst)
					index[next] = row[b]
					states = append(states, next)
				}
			}
			rows = append(rows, row)
		}
	}
	return rows, roots, limits
}

// unionStarterProbes determinizes the union of the ordinary lookaheads.
// Each subset contains the live per-rule probe IDs. Any accepting or
// uncompiled edge forces normal dispatch. Only an empty set can rule out
// a start. The union gets its own byte-sized IDs, after the single-rule
// rows in the same allocation.
func unionStarterProbes(cm *compiledMachine, probes [][256]byte, roots []byte) ([][256]byte, [256]byte) {
	type subset [4]uint64
	var front [256]byte
	var rows [][256]byte
	var queue []subset
	// Reserve zero subsets for the front rows. Later rows are shared
	// by subset across all starters, and need no rule identities.
	add := func(part subset) byte {
		if len(rows) >= probeMaxRows {
			return probeFallback
		}
		id := byte(len(rows) + probeFirst)
		rows = append(rows, [256]byte{})
		queue = append(queue, part)
		return id
	}
	index := make(map[subset]byte)
	edge := func(next subset) byte {
		next[0] &^= 1 // state zero is dead
		if next == (subset{}) {
			return 0
		}
		if next[0]&(1<<probeFallback) != 0 {
			return probeFallback
		}
		if id := index[next]; id != 0 {
			return id
		}
		id := add(next)
		if id >= probeFirst {
			index[next] = id
		}
		return id
	}
	// Keep the second-byte masks even for rules without a probe.
	// A one-byte accept may fire before any lookahead.
leads:
	for b, starters := range cm.starters {
		front[b] = probeFallback
		if len(starters) == 0 || cm.starterPairs.first[b] == 0 || len(probes) == 0 || len(queue) >= probeMaxRows {
			continue
		}
		var byByte [256]subset
		for i := range starters {
			t := &starters[i]
			if t.canAccept1 {
				continue leads
			}
			id := byte(probeFallback)
			if root := roots[t.gIdx]; root >= probeFirst {
				id = probes[root-probeFirst][b]
			}
			for c := range byByte {
				if t.nextValid[c>>6]&(uint64(1)<<(c&63)) == 0 {
					continue
				}
				s := id
				if s >= probeFirst {
					s = probes[s-probeFirst][c]
				}
				byByte[c][s>>6] |= uint64(1) << (s & 63)
			}
		}
		front[b] = add(subset{})
		var row [256]byte
		for c, next := range byByte {
			row[c] = edge(next)
		}
		rows[front[b]-probeFirst] = row
	}
	for r := 0; r < len(queue); r++ {
		if queue[r] == (subset{}) {
			continue
		}
		var row [256]byte
		for b := range row {
			var next subset
			for i, word := range queue[r] {
				for ; word != 0; word &= word - 1 {
					s := probes[i*64+bits.TrailingZeros64(word)-probeFirst][b]
					next[s>>6] |= uint64(1) << (s & 63)
				}
			}
			row[b] = edge(next)
		}
		rows[r] = row
	}
	return rows, front
}

func (p *Program) initC99Fast() {
	if p == nil || len(p.machines) == 0 || len(p.prodDFAs) > C.RAGEL_MAX_PRODS {
		return
	}
	cm := &p.machines[MachineMain]
	if cm.onAnyByte != nil {
		return
	}
	if (!cm.ac.use32 && len(cm.ac.trans16) == 0) || (cm.ac.use32 && len(cm.ac.trans32) == 0) {
		return
	}

	c99InitOnce.Do(func() {
		// Seed C classification from the same Go Unicode version once.
		for _, r := range unicode.Letter.R16 {
			C.ragel_sd_add_letter_range(C.uint32_t(r.Lo), C.uint32_t(r.Hi), C.uint32_t(r.Stride))
		}
		for _, r := range unicode.Letter.R32 {
			C.ragel_sd_add_letter_range(C.uint32_t(r.Lo), C.uint32_t(r.Hi), C.uint32_t(r.Stride))
		}
		C.ragel_c_init_tables((*C.uint64_t)(unsafe.Pointer(&syntaxWindowTable[0])))
		C.ragel_c_set_win24_lut(C.double(winEntropyLog2_24), (*C.double)(unsafe.Pointer(&winEntropyCLog2CLUT[0])))
	})

	cp := C.ragel_c_prog_alloc()
	if cp == nil {
		return
	}

	cp.vector_stats = boolToU8(nativeVectorSupport())
	ok := true
	var pureDFAMask uint64
	for si := range p.standaloneDFAs {
		dfa := &p.standaloneDFAs[si]
		if len(dfa.trans) == 0 || int(dfa.id) >= C.RAGEL_MAX_PRODS {
			continue
		}
		allPure := true
		cEffTab := make([]C.ragel_c_dfa_trans_eff, len(dfa.effTable))
		for ei := range dfa.effTable {
			ed := &dfa.effTable[ei]
			for k := ed.effStart; k < ed.effEnd; k++ {
				if dfa.effects[k].op > dfaEffSetRegMax {
					allPure = false
					break
				}
			}
			if !allPure {
				break
			}
			cEffTab[ei] = C.ragel_c_dfa_trans_eff{
				next_state: C.uint16_t(ed.nextState),
				pure_ok:    1,
				eff_start:  C.uint32_t(ed.effStart),
				eff_end:    C.uint32_t(ed.effEnd),
			}
		}
		if !allPure {
			continue
		}
		var cEffs []C.ragel_c_dfa_eff
		if len(dfa.effTable) > 0 && len(dfa.effects) > 0 {
			cEffs = make([]C.ragel_c_dfa_eff, len(dfa.effects))
			for k := range dfa.effects {
				e := &dfa.effects[k]
				cEffs[k] = C.ragel_c_dfa_eff{
					op:  C.uint8_t(e.op),
					id:  C.uint16_t(e.id),
					val: C.int32_t(e.val),
				}
			}
		}
		var etPtr *C.ragel_c_dfa_trans_eff
		var efPtr *C.ragel_c_dfa_eff
		if len(cEffTab) > 0 {
			etPtr = &cEffTab[0]
		}
		if len(cEffs) > 0 {
			efPtr = &cEffs[0]
		}
		if C.ragel_c_prog_set_standalone_dfa(
			cp,
			C.uint32_t(dfa.id),
			C.uint8_t(dfa.alphaShift),
			(*C.uint8_t)(unsafe.Pointer(&dfa.alphaMap[0])),
			(*C.uint32_t)(unsafe.Pointer(&dfa.trans[0])),
			C.uint32_t(len(dfa.trans)),
			etPtr, C.uint32_t(len(cEffTab)),
			efPtr, C.uint32_t(len(cEffs)),
		) == 0 {
			if len(dfa.eofStart) > 0 && len(dfa.eofEnd) == len(dfa.eofStart) {
				_ = C.ragel_c_prog_set_prod_eof(
					cp, 1, C.uint32_t(dfa.id),
					(*C.uint32_t)(unsafe.Pointer(&dfa.eofStart[0])),
					(*C.uint32_t)(unsafe.Pointer(&dfa.eofEnd[0])),
					C.uint32_t(len(dfa.eofStart)),
				)
			}
			pureDFAMask |= uint64(1) << dfa.id
		}
	}
	p.cPureDFAMask = pureDFAMask
	if !cm.ac.use32 {
		if C.ragel_c_prog_set_ac16(
			cp,
			C.uint16_t(cm.ac.stride),
			(*C.uint8_t)(unsafe.Pointer(&cm.ac.alphaMap[0])),
			(*C.uint16_t)(unsafe.Pointer(&cm.ac.trans16[0])),
			C.uint32_t(len(cm.ac.trans16)),
		) != 0 {
			ok = false
		}
	} else {
		if C.ragel_c_prog_set_ac32(
			cp,
			C.uint16_t(cm.ac.stride),
			(*C.uint8_t)(unsafe.Pointer(&cm.ac.alphaMap[0])),
			(*C.uint32_t)(unsafe.Pointer(&cm.ac.trans32[0])),
			C.uint32_t(len(cm.ac.trans32)),
		) != 0 {
			ok = false
		}
	}

	if ok {
		var (
			cOutFlat   []C.ragel_c_ac_out
			cBinds     []C.ragel_c_pure_bind
			cGuards    []C.ragel_c_guard
			cFlags     []C.uint16_t
			cSlots     []C.ragel_c_slot_delta
			cMasks     []C.uint64_t
			cRawPool   []C.uint8_t
			cInitWords []C.uint64_t
		)
		addMask := func(m [4]uint64) C.uint32_t {
			idx := C.uint32_t(len(cMasks) >> 2)
			cMasks = append(cMasks, C.uint64_t(m[0]), C.uint64_t(m[1]), C.uint64_t(m[2]), C.uint64_t(m[3]))
			return idx
		}
		addRaw := func(rb []byte) C.uint32_t {
			off := C.uint32_t(len(cRawPool))
			for _, x := range rb {
				cRawPool = append(cRawPool, C.uint8_t(x))
			}
			return off
		}

		chainCanCompleteAtEntry := func(cid int) bool {
			if cid < 0 || cid >= p.numChains {
				return false
			}
			L := int(p.totalSteps[cid])
			if L <= 1 {
				return true
			}
			reqAfter0 := (uint64(1) << L) - 2
			return (uint64(p.chainOptMask[cid]) & reqAfter0) == reqAfter0
		}
		bindCanCompleteChain := func(b *patBinding) bool {
			if b.advanceStart < b.advanceEnd {
				return true
			}
			for ei := b.entryStart; ei < b.entryEnd; ei++ {
				if chainCanCompleteAtEntry(int(p.entryTable[ei].chainID)) {
					return true
				}
			}
			return false
		}

		// 1. Pre-build deduplicated pattern binding ranges (including guard specs for impure OnMatch rules)
		type patBindRange struct {
			start            C.uint32_t
			end              C.uint32_t
			pureOK           bool
			mutatesFence     bool
			canCompleteChain bool
		}
		patRanges := make([]patBindRange, len(cm.localPatBinds))
		for patIdx := range cm.localPatBinds {
			binds := cm.localPatBinds[patIdx]
			pureOK := isPureLocalPat(binds)
			mutFence := false
			compChain := false
			bs := C.uint32_t(len(cBinds))
			for bi := range binds {
				b := &binds[bi]
				mf := b.gOp != gateNone && (b.gFlag&CtxCodeFenceMask) != 0
				cc := bindCanCompleteChain(b)
				mutFence = mutFence || mf
				compChain = compChain || cc
				var cb C.ragel_c_pure_bind
				cb.has_action = boolToU8(len(b.actions) > 0)
				cb.capture_end = C.uint8_t(b.captureEnd)
				if b.restartDFA != 0 && (p.cPureDFAMask&(uint64(1)<<(b.restartDFA-1))) != 0 {
					cb.restart_dfa = C.uint8_t(b.restartDFA)
				}
				cb.mutates_fence = boolToU8(mf)
				cb.can_complete_chain = boolToU8(cc)
				cb.guard_start = C.uint32_t(len(cGuards))
				for gi := range b.guards {
					g := &b.guards[gi]
					var cg C.ragel_c_guard
					cg.kind = C.uint8_t(g.kind)
					cg.arg_byte = C.uint8_t(g.argByte)
					cg.arg_reg = C.uint16_t(g.argReg)
					cg.arg_limit = C.int32_t(g.argLimit)
					if g.kind == guardPrevInSet || g.kind == guardNextInSet || g.kind == guardPrevBoundary || g.kind == guardNextBoundary || g.kind == guardPrevTrimInSet {
						cg.mask_idx = addMask(g.argMask)
					}
					cGuards = append(cGuards, cg)
				}
				cb.guard_end = C.uint32_t(len(cGuards))
				cb.flag_start = C.uint32_t(len(cFlags))
				if len(b.actions) == 0 {
					for _, f := range b.flags {
						cFlags = append(cFlags, C.uint16_t(f))
					}
				}
				cb.flag_end = C.uint32_t(len(cFlags))
				cb.slot_start = C.uint32_t(len(cSlots))
				if len(b.actions) == 0 {
					for _, sd := range b.slots {
						cSlots = append(cSlots, C.ragel_c_slot_delta{
							slot:  C.uint16_t(sd.slot),
							delta: C.int32_t(sd.delta),
						})
					}
				}
				cb.slot_end = C.uint32_t(len(cSlots))
				cb.adv_start = C.uint32_t(b.advanceStart)
				cb.adv_end = C.uint32_t(b.advanceEnd)
				cb.ent_start = C.uint32_t(b.entryStart)
				cb.ent_end = C.uint32_t(b.entryEnd)
				cb.g_flag = C.uint16_t(b.gFlag)
				cb.g_op = C.uint8_t(b.gOp)
				cb.primary_cat = C.uint8_t(b.primaryCat)
				cBinds = append(cBinds, cb)
			}
			patRanges[patIdx] = patBindRange{
				start:            bs,
				end:              C.uint32_t(len(cBinds)),
				pureOK:           pureOK,
				mutatesFence:     mutFence,
				canCompleteChain: compChain,
			}
		}

		// 2. Upload all Glushkov NFAs (1:1 g_idx, both starter-triggered and AC-triggered) BEFORE AC outputs
		// so ragel_c_prog_set_ac_outputs can mark pure AC-Glushkov states in ac_state_pure[s].
		C.ragel_c_prog_set_starters(
			cp,
			(*C.uint64_t)(unsafe.Pointer(&cm.starterAccept1Mask[0])),
			(*C.uint8_t)(unsafe.Pointer(&cm.starterPairs.first[0])),
			(*C.uint8_t)(unsafe.Pointer(&cm.starterPairs.second[0])),
		)
		var stStart, stEnd [256]C.uint32_t
		var stFlat []C.ragel_c_starter
		probes, roots, limits := starterProbes(cm)
		shared, front := unionStarterProbes(cm, probes, roots)
		cp.starter_base = C.uint8_t(len(probes))
		cp.starter_depth = probeRowsPerPattern
		probes = append(probes, shared...)
		var probePtr *C.uint8_t
		if len(probes) > 0 {
			probePtr = (*C.uint8_t)(unsafe.Pointer(&probes[0][0]))
		}
		for b := 0; b < 256; b++ {
			cp.starter_union[b] = C.uint8_t(front[b])
			cp.soi_starters[b] = boolToU8(cm.soiStarters[b])
			stStart[b] = C.uint32_t(len(stFlat))
			for si := range cm.starters[b] {
				s := &cm.starters[b][si]
				var cs C.ragel_c_starter
				cs.g_idx = C.uint16_t(s.gIdx)
				cs.probe_limit = C.uint8_t(limits[s.gIdx])
				cs.can_accept1 = boolToU8(s.canAccept1)
				if root := roots[s.gIdx]; root >= probeFirst {
					cs.probe = C.uint8_t(probes[root-probeFirst][b])
				} else {
					cs.probe = probeFallback
				}
				cs.has_zw = boolToU8(s.hasZW)
				for w := 0; w < 8; w++ {
					cs.init_bits[w] = C.uint64_t(s.initBits[w])
				}
				for w := 0; w < 4; w++ {
					cs.next_valid[w] = C.uint64_t(s.nextValid[w])
				}
				stFlat = append(stFlat, cs)
			}
			stEnd[b] = C.uint32_t(len(stFlat))
		}
		if len(cm.glushkovs) > 0 || len(stFlat) > 0 {
			var stFlatPtr *C.ragel_c_starter
			if len(stFlat) > 0 {
				stFlatPtr = &stFlat[0]
			}
			if C.ragel_c_prog_set_starter_nfas(
				cp,
				&stStart[0], &stEnd[0],
				stFlatPtr, C.uint32_t(len(stFlat)),
				probePtr, C.uint32_t(len(probes)),
				C.uint32_t(len(cm.glushkovs)),
			) != 0 {
				ok = false
			}
			for gi := range cm.glushkovs {
				if !ok {
					break
				}
				gp := &cm.glushkovs[gi]
				nw := gp.nword
				pr := patRanges[gp.localPat]
				var first8, ct8, em8, la8 [8]C.uint64_t
				for w := 0; w < nw && w < 8; w++ {
					first8[w] = C.uint64_t(gp.first[w])
					la8[w] = C.uint64_t(gp.lastAny[w])
				}
				if gp.single {
					ct8[0] = C.uint64_t(gp.chainTarget1)
					em8[0] = C.uint64_t(gp.excMask1)
				} else {
					for w := 0; w < nw && w < 8; w++ {
						ct8[w] = C.uint64_t(gp.chainTgt[w])
						em8[w] = C.uint64_t(gp.excMask[w])
					}
				}
				reachFlat := make([]C.uint64_t, 256*nw)
				if gp.single {
					for b := 0; b < 256; b++ {
						reachFlat[b] = C.uint64_t(gp.reach1[b])
					}
				} else {
					for k := 0; k < len(gp.reachFlat) && k < len(reachFlat); k++ {
						reachFlat[k] = C.uint64_t(gp.reachFlat[k])
					}
				}
				var excFlat []C.uint64_t
				var excRows int
				if gp.single {
					excRows = len(gp.excFollow1)
					excFlat = make([]C.uint64_t, excRows)
					for r := 0; r < excRows; r++ {
						excFlat[r] = C.uint64_t(gp.excFollow1[r])
					}
				} else {
					excRows = len(gp.excFlw)
					excFlat = make([]C.uint64_t, excRows*nw)
					for r := 0; r < excRows; r++ {
						for w := 0; w < nw; w++ {
							excFlat[r*nw+w] = C.uint64_t(gp.excFlw[r][w])
						}
					}
				}
				var excPtr *C.uint64_t
				if len(excFlat) > 0 {
					excPtr = &excFlat[0]
				}

				cFirst := convertZWSlice(gp.condFirst)
				cAccept := convertZWSlice(gp.condAccept)
				var cfStart, cfEnd []C.uint32_t
				var cfFlat []C.ragel_c_zw_edge
				if len(gp.condFollow) > 0 {
					cfStart = make([]C.uint32_t, len(gp.condFollow))
					cfEnd = make([]C.uint32_t, len(gp.condFollow))
					for pos, edges := range gp.condFollow {
						cfStart[pos] = C.uint32_t(len(cfFlat))
						for k := range edges {
							var ce C.ragel_c_zw_edge
							ce.req_mask = C.uint8_t(edges[k].reqMask)
							for w := 0; w < 8; w++ {
								ce.bits[w] = C.uint64_t(edges[k].bits[w])
							}
							cfFlat = append(cfFlat, ce)
						}
						cfEnd[pos] = C.uint32_t(len(cfFlat))
					}
				}
				var (
					cFirstPtr  *C.ragel_c_zw_edge
					cfStartPtr *C.uint32_t
					cfEndPtr   *C.uint32_t
					cfFlatPtr  *C.ragel_c_zw_edge
					cAcceptPtr *C.ragel_c_zw_edge
				)
				if len(cFirst) > 0 {
					cFirstPtr = &cFirst[0]
				}
				if len(cfStart) > 0 && len(cfFlat) > 0 {
					cfStartPtr = &cfStart[0]
					cfEndPtr = &cfEnd[0]
					cfFlatPtr = &cfFlat[0]
				}
				if len(cAccept) > 0 {
					cAcceptPtr = &cAccept[0]
				}

				// One copy per pattern. Each box contains a length and
				// one inclusive byte range for each byte of the rune.
				var prefix C.uint32_t
				if r := gp.runePrefix; r != nil {
					prefix = C.uint32_t(len(cRawPool)) + 1
					cRawPool = append(cRawPool, C.uint8_t(len(r.boxes)))
					for i, box := range r.boxes {
						cRawPool = append(cRawPool, C.uint8_t(r.widths[i]))
						for _, segment := range box[:r.widths[i]] {
							cRawPool = append(cRawPool, C.uint8_t(segment.lo), C.uint8_t(segment.hi))
						}
					}
				}
				if C.ragel_c_prog_set_glushkov(
					cp, C.uint32_t(gi), C.uint8_t(nw), boolToU8(gp.hasZW),
					boolToU8(pr.pureOK), pr.start, pr.end, prefix,
					&first8[0], &ct8[0], &em8[0], &la8[0],
					&reachFlat[0], C.uint32_t(len(reachFlat)),
					excPtr, C.uint32_t(excRows),
					cFirstPtr, C.uint32_t(len(cFirst)),
					cfStartPtr, cfEndPtr, C.uint32_t(len(cfStart)),
					cfFlatPtr, C.uint32_t(len(cfFlat)),
					cAcceptPtr, C.uint32_t(len(cAccept)),
				) != 0 {
					ok = false
					break
				}
			}
		}

		// 3. Build flat AC output table (including full RAGEL_AC_GLUSHKOV triggers)
		if ok {
			cOutFlat = make([]C.ragel_c_ac_out, len(cm.ac.outFlat))
			for oi := range cm.ac.outFlat {
				ent := &cm.ac.outFlat[oi]
				var co C.ragel_c_ac_out
				co.lit_len = C.uint16_t(ent.litLen)
				if ent.caseExact {
					co.case_exact = 1
					co.raw_off = addRaw(ent.rawBytes)
				}
				switch {
				case ent.isTrimSuffix:
					co.kind = C.RAGEL_AC_TRIM_SUFFIX
					co.suffix_bit = C.uint8_t(ent.suffixBit)
				case ent.isGlushkov:
					co.kind = C.RAGEL_AC_GLUSHKOV
					co.g_idx = C.uint16_t(ent.targetIdx)
					if int(ent.targetIdx) < len(cm.glushkovs) {
						pr := patRanges[cm.glushkovs[ent.targetIdx].localPat]
						co.mutates_fence = boolToU8(pr.mutatesFence)
						co.can_complete_chain = boolToU8(pr.canCompleteChain)
					}
					co.has_pre_class = boolToU8(ent.hasPreClass)
					if ent.hasPreClass {
						co.pre_mask_idx = addMask(ent.preClass)
					}
					co.instant_accept = boolToU8(ent.instantAccept)
					co.has_cond_accept = boolToU8(ent.hasCondAccept)
					co.can_continue = boolToU8(ent.canContinue)
					co.lead_zw = C.uint8_t(ent.leadZW)
					co.nword = C.uint8_t(ent.nword)
					co.init_words_off = C.uint32_t(len(cInitWords))
					for w := 0; w < int(ent.nword) && w < 8; w++ {
						cInitWords = append(cInitWords, C.uint64_t(ent.initWords[w]))
					}
				default:
					pr := patRanges[ent.targetIdx]
					co.bind_start = pr.start
					co.bind_end = pr.end
					co.mutates_fence = boolToU8(pr.mutatesFence)
					co.can_complete_chain = boolToU8(pr.canCompleteChain)
					if pr.pureOK {
						co.kind = C.RAGEL_AC_PURE_LEAF
					} else {
						co.kind = C.RAGEL_AC_YIELD
					}
				}
				cOutFlat[oi] = co
			}

			var (
				outStartPtr  *C.uint32_t
				outEndPtr    *C.uint32_t
				outFlatPtr   *C.ragel_c_ac_out
				bindsPtr     *C.ragel_c_pure_bind
				guardsPtr    *C.ragel_c_guard
				flagsPtr     *C.uint16_t
				slotsPtr     *C.ragel_c_slot_delta
				masksPtr     *C.uint64_t
				rawPtr       *C.uint8_t
				initWordsPtr *C.uint64_t
			)
			numStates := len(cm.ac.outStart)
			if numStates > 0 {
				outStartPtr = (*C.uint32_t)(unsafe.Pointer(&cm.ac.outStart[0]))
				outEndPtr = (*C.uint32_t)(unsafe.Pointer(&cm.ac.outEnd[0]))
			}
			if len(cOutFlat) > 0 {
				outFlatPtr = &cOutFlat[0]
			}
			if len(cBinds) > 0 {
				bindsPtr = &cBinds[0]
			}
			if len(cGuards) > 0 {
				guardsPtr = &cGuards[0]
			}
			if len(cFlags) > 0 {
				flagsPtr = &cFlags[0]
			}
			if len(cSlots) > 0 {
				slotsPtr = &cSlots[0]
			}
			if len(cMasks) > 0 {
				masksPtr = &cMasks[0]
			}
			if len(cRawPool) > 0 {
				rawPtr = &cRawPool[0]
			}
			if len(cInitWords) > 0 {
				initWordsPtr = &cInitWords[0]
			}

			if C.ragel_c_prog_set_ac_outputs(
				cp,
				outStartPtr, outEndPtr, C.uint32_t(numStates),
				outFlatPtr, C.uint32_t(len(cOutFlat)),
				bindsPtr, C.uint32_t(len(cBinds)),
				guardsPtr, C.uint32_t(len(cGuards)),
				flagsPtr, C.uint32_t(len(cFlags)),
				slotsPtr, C.uint32_t(len(cSlots)),
				masksPtr, C.uint32_t(len(cMasks)),
				rawPtr, C.uint32_t(len(cRawPool)),
				initWordsPtr, C.uint32_t(len(cInitWords)),
			) != 0 {
				ok = false
			}
		}

		// 4. Upload multi-step chain tables
		if ok && p.numChains > 0 {
			cChains := make([]C.ragel_c_chain_meta, p.numChains)
			for ci := 0; ci < p.numChains; ci++ {
				cChains[ci] = C.ragel_c_chain_meta{
					step_base:   C.uint32_t(p.chainStepBase[ci]),
					opt_mask:    C.uint32_t(p.chainOptMask[ci]),
					total_steps: C.uint8_t(p.totalSteps[ci]),
				}
			}
			cEntries := make([]C.uint16_t, len(p.entryTable))
			for ei := range p.entryTable {
				cEntries[ei] = C.uint16_t(p.entryTable[ei].chainID)
			}
			cAdvs := make([]C.ragel_c_advance_edge, len(p.advanceTable))
			for ai := range p.advanceTable {
				adv := &p.advanceTable[ai]
				cAdvs[ai] = C.ragel_c_advance_edge{
					chain_id: C.uint16_t(adv.chainID),
					step_idx: C.uint8_t(adv.stepIdx),
					max_gap:  C.int32_t(adv.maxGap),
				}
			}
			var entPtr *C.uint16_t
			var advPtr *C.ragel_c_advance_edge
			if len(cEntries) > 0 {
				entPtr = &cEntries[0]
			}
			if len(cAdvs) > 0 {
				advPtr = &cAdvs[0]
			}
			if C.ragel_c_prog_set_chains(
				cp,
				&cChains[0], C.uint32_t(len(cChains)), C.uint32_t(p.totalStepSlots),
				entPtr, C.uint32_t(len(cEntries)),
				advPtr, C.uint32_t(len(cAdvs)),
			) != 0 {
				ok = false
			}
		}
	}

	tries := [4]*pureTrieDFA{&cm.rawSOITrie, &cm.trimSOITrie, &cm.solStrictTrie, &cm.solIndentTrie}
	for which, tr := range tries {
		if !ok || !tr.enabled || len(tr.trans) == 0 {
			continue
		}
		cTrieOut := make([]C.ragel_c_trie_out, len(tr.outFlat))
		for oi := range tr.outFlat {
			e := &tr.outFlat[oi]
			tm := e.trackMask
			if tm == 0 {
				tm = uint8(TrackMaskAll)
			}
			cTrieOut[oi] = C.ragel_c_trie_out{
				pure_ok:     boolToU8(e.fn == nil),
				enter_dfa:   C.uint8_t(e.enterDFA),
				exact_trim:  boolToU8(e.exactTrim),
				exact_bit:   C.uint8_t(e.exactBit),
				has_flag:    boolToU8(e.hasFlag),
				track_mask:  C.uint8_t(tm),
				after_break: boolToU8(e.afterBreak),
				flag:        C.uint16_t(e.flag),
			}
		}
		var osPtr, oePtr *C.uint32_t
		var ofPtr *C.ragel_c_trie_out
		if len(tr.outStart) > 0 {
			osPtr = (*C.uint32_t)(unsafe.Pointer(&tr.outStart[0]))
			oePtr = (*C.uint32_t)(unsafe.Pointer(&tr.outEnd[0]))
		}
		if len(cTrieOut) > 0 {
			ofPtr = &cTrieOut[0]
		}
		tm := tr.trackMask
		if tm == 0 {
			tm = uint8(TrackMaskAll)
		}
		if C.ragel_c_prog_set_trie(
			cp,
			C.int(which),
			C.uint8_t(tm),
			C.uint8_t(tr.soiTrackMask),
			C.uint8_t(tr.alphaShift),
			(*C.uint8_t)(unsafe.Pointer(&tr.alphaMap[0])),
			(*C.uint32_t)(unsafe.Pointer(&tr.trans[0])),
			C.uint32_t(len(tr.trans)),
			osPtr, oePtr, C.uint32_t(len(tr.outStart)),
			ofPtr, C.uint32_t(len(cTrieOut)),
		) != 0 {
			ok = false
			break
		}
	}

	for pi := range p.prodDFAs {
		if !ok {
			break
		}
		pr := &p.prodDFAs[pi]
		if len(pr.trans) == 0 {
			ok = false
			break
		}
		cEffTab := make([]C.ragel_c_dfa_trans_eff, len(pr.effTable))
		for ei := range pr.effTable {
			ed := &pr.effTable[ei]
			pure := true
			for k := ed.effStart; k < ed.effEnd; k++ {
				op := pr.effects[k].op
				if op > dfaEffSetRegMax {
					pure = false
					break
				}
			}
			cEffTab[ei] = C.ragel_c_dfa_trans_eff{
				next_state: C.uint16_t(ed.nextState),
				pure_ok:    boolToU8(pure),
				eff_start:  C.uint32_t(ed.effStart),
				eff_end:    C.uint32_t(ed.effEnd),
			}
		}
		cEffs := make([]C.ragel_c_dfa_eff, len(pr.effects))
		for k := range pr.effects {
			e := &pr.effects[k]
			cEffs[k] = C.ragel_c_dfa_eff{
				op:  C.uint8_t(e.op),
				id:  C.uint16_t(e.id),
				val: C.int32_t(e.val),
			}
		}
		var etPtr *C.ragel_c_dfa_trans_eff
		var efPtr *C.ragel_c_dfa_eff
		if len(cEffTab) > 0 {
			etPtr = &cEffTab[0]
		}
		if len(cEffs) > 0 {
			efPtr = &cEffs[0]
		}
		if C.ragel_c_prog_add_prod(
			cp,
			C.uint8_t(pr.alphaShift),
			C.uint16_t(pr.deadState),
			(*C.uint8_t)(unsafe.Pointer(&pr.alphaMap[0])),
			(*C.uint32_t)(unsafe.Pointer(&pr.trans[0])),
			C.uint32_t(len(pr.trans)),
			etPtr, C.uint32_t(len(cEffTab)),
			efPtr, C.uint32_t(len(cEffs)),
		) != 0 {
			ok = false
			break
		}
		if len(pr.eofStart) > 0 && len(pr.eofEnd) == len(pr.eofStart) {
			if C.ragel_c_prog_set_prod_eof(
				cp, 0, C.uint32_t(pi),
				(*C.uint32_t)(unsafe.Pointer(&pr.eofStart[0])),
				(*C.uint32_t)(unsafe.Pointer(&pr.eofEnd[0])),
				C.uint32_t(len(pr.eofStart)),
			) != 0 {
				ok = false
				break
			}
		}
	}

	if ok && p.morphProg != nil {
		mp := p.morphProg
		var (
			vtPtr  *C.ragel_c_morph_vocab_entry
			stPtr  *C.ragel_c_morph_step
			vloPtr *C.uint32_t
			vhiPtr *C.uint32_t
			spPtr  *C.ragel_c_morph_start_mask
		)
		if len(mp.vocabTab) > 0 {
			vtPtr = (*C.ragel_c_morph_vocab_entry)(unsafe.Pointer(&mp.vocabTab[0]))
		}
		if len(mp.steps) > 0 {
			stPtr = (*C.ragel_c_morph_step)(unsafe.Pointer(&mp.steps[0]))
		}
		if len(mp.vocabStartLo) > 0 {
			vloPtr = (*C.uint32_t)(unsafe.Pointer(&mp.vocabStartLo[0]))
			vhiPtr = (*C.uint32_t)(unsafe.Pointer(&mp.vocabStartHi[0]))
		}
		if len(mp.startPool) > 0 {
			spPtr = (*C.ragel_c_morph_start_mask)(unsafe.Pointer(&mp.startPool[0]))
		}
		if C.ragel_c_prog_set_morpheme_prog(
			cp,
			C.uint32_t(mp.numRules),
			C.uint32_t(mp.numWords),
			C.uint32_t(mp.vocabMask),
			C.uint16_t(mp.vocabMaxLen),
			vtPtr, C.uint32_t(len(mp.vocabTab)),
			stPtr, C.uint32_t(len(mp.steps)),
			vloPtr, vhiPtr, C.uint32_t(len(mp.vocabStartLo)),
			spPtr, C.uint32_t(len(mp.startPool)),
			(*C.uint64_t)(unsafe.Pointer(&mp.startFirst[0])),
			(*C.uint64_t)(unsafe.Pointer(&mp.startAny[0])),
			(*C.uint32_t)(unsafe.Pointer(&mp.classStartLo[0])),
			(*C.uint32_t)(unsafe.Pointer(&mp.classStartHi[0])),
			(*C.uint32_t)(unsafe.Pointer(&mp.chStartLo[0])),
			(*C.uint32_t)(unsafe.Pointer(&mp.chStartHi[0])),
			(*C.uint64_t)(unsafe.Pointer(&mp.famStart[0][0])),
		) != 0 {
			ok = false
		}
	}

	if !ok {
		p.cPureDFAMask = 0
		C.ragel_c_prog_free(cp)
		return
	}

	var eofProdMask uint64
	for pi := range p.prodDFAs {
		if p.prodDFAs[pi].hasEOF {
			eofProdMask |= uint64(1) << pi
		}
	}
	C.ragel_c_prog_set_zerosig_config(
		cp,
		nil,
		C.uint64_t(p.standaloneAutoMask),
		C.uint64_t(eofProdMask),
		C.uint64_t(p.standaloneAutoMask&p.standaloneEOFMask),
	)
	C.ragel_c_prog_finalize(cp)
	p.cProg = unsafe.Pointer(cp)
	runtime.SetFinalizer(p, (*Program).freeC99Fast)
}

func (p *Program) setC99ZeroSignalRejectFlags(reject *[FlagWords]uint64) {
	if !p.hasC99Fast() {
		return
	}
	var eofProdMask uint64
	for pi := range p.prodDFAs {
		if p.prodDFAs[pi].hasEOF {
			eofProdMask |= uint64(1) << pi
		}
	}
	var rejPtr *C.uint64_t
	if reject != nil {
		rejPtr = (*C.uint64_t)(unsafe.Pointer(&reject[0]))
	}
	C.ragel_c_prog_set_zerosig_config(
		(*C.ragel_c_prog)(p.cProg),
		rejPtr,
		C.uint64_t(p.standaloneAutoMask),
		C.uint64_t(eofProdMask),
		C.uint64_t(p.standaloneAutoMask&p.standaloneEOFMask),
	)
}

func (p *Program) freeC99Fast() {
	if p == nil || p.cProg == nil {
		return
	}
	C.ragel_c_prog_free((*C.ragel_c_prog)(p.cProg))
	p.cProg = nil
	runtime.SetFinalizer(p, nil)
}

func boolToU8(v bool) C.uint8_t {
	if v {
		return 1
	}
	return 0
}

func (p *Program) initC99Decoder(sc *Scratch, rawTotal, decLimit, decCap int, mode regionMode) {
	sd := &sc.cgo.raw.sd
	wasForked := sd.forked != 0 || sd.has_decoded != 0 || sd.used_query_plus != 0 ||
		sd.url_has_upper != 0 || sd.s0_non_url != 0 || sd.single_layer_url != 0
	sd.content_enabled = C.uint32_t(sc.content.enabled)
	sd.seen_space = 0
	sd.seen_plus = 0
	sd.finished = 0
	sd.raw_total = C.int32_t(rawTotal)
	sd.dec_limit = C.int32_t(decLimit)
	sd.norm_cap = C.int32_t(decCap)
	sd.norm_stride = C.int32_t(len(sc.normRawFrom))
	sd.stage_cap = C.int32_t(len(sc.sd.q1.data))
	sd.stage_bytes = C.int32_t(cap(sc.normBuf))
	sd.stage_words = C.int32_t(cap(sc.normSpan) - len(sc.normRawFrom))
	decMode := mode & regionDecodeModeMask
	sd.s0_query_plus_checked = boolToU8(decMode != regionAuto)
	sd.json_string = boolToU8(decMode == regionJSONString)
	sd.s0_convert_query_plus = 0
	sd.s0_short_flags_checked = 0
	sd.s0_strip_json_split = 0
	sd.s0_strip_shell_dbl_bs = 0
	sd.s0_strip_shell_empty_q = 0
	sd.s0_strip_esc_el_braces = 0
	if !wasForked && sd.norm_valid_utf8 == 1 {
		return
	}
	sd.forked = 0
	sd.used_query_plus = 0
	sd.url_has_upper = 0
	sd.s0_non_url = 0
	sd.single_layer_url = 0
	sd.s0_changed = 0
	sd.has_decoded = 0
	sd.norm_valid_utf8 = 1
	sd.s0_next_idx = 0
	sd.norm_out = 0
	sd.url_enc_bytes = 0
	sd.html_ent_count = 0
	sd.hex_uni_esc = 0
	sd.json_ascii_escapes = 0
	sd.html_numeric_ascii = 0
	sd.evasion_unicode_hits = 0
	sd.bidi_mark_hits = 0
	sd.latin_fold_hits = 0
	sd.latin_infix_hits = 0
	sd.comment_hits = 0
	sd.null_bytes = 0
	sd.nested_layers = 0
	sd.sketch.cnt = 0
	sd.sketch.b0 = 0
	sd.sketch.b1 = 0
	sd.sketch.g3 = 0
	clear(sd.sketch.acc[:])
}

func (p *Program) c99NormOut(sc *Scratch) int {
	return int(sc.cgo.raw.sd.norm_out)
}

// Rule out only impossible compound leads, within this field's decode
// budget. The remaining cases still need the native contextual decoder.
func c99LiteralForkByte(b byte, data []byte) bool {
	n := len(data)
	switch b {
	case '0':
		return n < 8 || data[1]|32 != 'x'
	case '/':
		return n < 4 || data[1] != '*'
	case '\'', '"':
		return n < 2 || data[1] != b
	case '$':
		return n < 5 || data[1] != '{'
	case '<':
		return n < 3 || data[2] != '>'
	}
	return false
}

func (p *Program) stepC99DecoderByte(sc *Scratch, data []byte, i int, enableSk bool, decSketchCur *int) int {
	sd := &sc.cgo.raw.sd
	b := data[i]
	if sd.forked == 0 {
		if !escapeCandLUT[b] {
			if b == ' ' {
				sd.seen_space = 1
			} else if b == '+' {
				sd.seen_plus = 1
			}
			return int(sd.norm_out)
		}
		if c99LiteralForkByte(b, data[i:sd.dec_limit]) {
			return int(sd.norm_out)
		}
	} else if *decSketchCur == int(sd.norm_out) {
		// A multi-byte escape owns the whole interval even though
		// raw rules still see each individual byte.
		if i < int(sd.s0_next_idx) {
			return int(sd.norm_out)
		}
		// The native and Go paths share queue storage. A literal that
		// cannot drain q1 has no decoded emission or sketch to commit.
		// Keep the C cursors authoritative through a raw callback.
		queued := sd.q1_tail - sd.q1_head
		if i == int(sd.s0_next_idx) && sd.q1_tail+1 < sd.stage_cap-4 &&
			queued+1 < C.int32_t(sd.q1_drain_at) && queued < C.RAGEL_SD_LOOKAHEAD &&
			(decodeLead[b] == 0 || c99LiteralForkByte(b, data[i:sd.dec_limit])) {
			if decodeLead[b] != 0 {
				// Its neighbor can change in the next layer.
				sd.q1_may_decode |= C.RAGEL_SD_FORK
			}
			q, k := &sc.sd.q1, int(sd.q1_tail)
			lower := asciiLowerLUT[b]
			q.data[k], q.rawFrom[k], q.rawTo[k] = lower, int32(i), int32(i+1)
			sd.q1_tail++
			sd.s0_next_idx = C.int32_t(i + 1)
			sd.url_has_upper |= boolToU8(lower != b)
			sd.s0_in_css_hex = 0
			sd.s0_tag_age = C.int32_t(updateTagAge(int(sd.s0_tag_age), lower))
			return int(sd.norm_out)
		}
	}
	st := &sc.cgo.raw.st
	st.dec_sketch_cursor = C.int32_t(*decSketchCur)
	C.ragel_sd_step_one_and_sketch(
		sd, st,
		(*C.uint8_t)(unsafe.Pointer(&data[0])),
		C.int32_t(i),
		boolToU8(enableSk),
		(*C.uint8_t)(unsafe.Pointer(&sc.normBuf[0])),
		(*C.int32_t)(unsafe.Pointer(&sc.normRawFrom[0])),
		(*C.int32_t)(unsafe.Pointer(&sc.normRawTo[0])),
	)
	*decSketchCur = int(st.dec_sketch_cursor)
	return int(sd.norm_out)
}

func (p *Program) finishC99Decoder(sc *Scratch, enableSk bool, decSketchCur *int, decSketchReady *bool) {
	sd := &sc.cgo.raw.sd
	if sd.finished != 0 && sd.forked == 0 && sd.used_query_plus == 0 {
		sc.Stats.QueryPlusDecoded = false
		sc.Stats.SingleLayerURL = false
		sc.Stats.URLDecodedUpper = false
		sc.Stats.HasDecoded = false
		sc.Stats.NormLen = 0
		sc.Stats.NestedLayers = 0
		sc.Stats.NormTrim = TrackTrimStats{FirstNonWS: -1, LastNonWS: -1}
		sc.Stats.NormValidUTF8 = true
		return
	}
	if sd.finished == 0 {
		st := &sc.cgo.raw.st
		st.dec_sketch_cursor = C.int32_t(*decSketchCur)
		// Same choice as native EOF, including a Go callback on the last byte.
		deferNorm := *decSketchCur == 0 && sc.rawSketchKeys != nil && sc.normKeyOwner != nil
		C.ragel_sd_finish(
			sd, st,
			boolToU8(enableSk && !deferNorm),
			(*C.uint8_t)(unsafe.Pointer(&sc.normBuf[0])),
			(*C.int32_t)(unsafe.Pointer(&sc.normRawFrom[0])),
			(*C.int32_t)(unsafe.Pointer(&sc.normRawTo[0])),
		)
		*decSketchCur = int(st.dec_sketch_cursor)
	}
	sc.Stats.URLEncBytes = int(sd.url_enc_bytes)
	sc.Stats.QueryPlusDecoded = sd.used_query_plus != 0
	sc.Stats.HTMLEntCount = int(sd.html_ent_count)
	sc.Stats.HexUniEsc = int(sd.hex_uni_esc)
	sc.Stats.JSONASCIIEscapes = int(sd.json_ascii_escapes)
	sc.Stats.HTMLNumericASCII = int(sd.html_numeric_ascii)
	sc.Stats.EvasionUnicodeHits = int(sd.evasion_unicode_hits)
	sc.Stats.BidiMarkHits = int(sd.bidi_mark_hits)
	sc.Stats.LatinFoldHits = int(sd.latin_fold_hits)
	sc.Stats.LatinInfixHits = int(sd.latin_infix_hits)
	sc.Stats.CommentHits = int(sd.comment_hits)
	sc.Stats.NullBytes = int(sd.null_bytes)

	if sd.has_decoded != 0 {
		normOut := int(sd.norm_out)
		sc.Stats.HasDecoded = true
		sc.Stats.SingleLayerURL = sd.single_layer_url != 0
		sc.Stats.URLDecodedUpper = sd.url_has_upper != 0
		sc.statsDirtyNorm = true
		sc.Stats.NormLen = normOut
		sc.Stats.NestedLayers = int(sd.nested_layers)
		sc.Stats.NormValidUTF8 = sd.norm_valid_utf8 != 0
		sc.Stats.NormDigits = int(sd.norm_digits)
		sc.Stats.NormAlphas = int(sd.norm_alphas)
		sc.Stats.NormVowels = int(sd.norm_vowels)
		sc.Stats.NormBlanks = int(sd.norm_blanks)
		sc.Stats.NormSpaces = int(sd.norm_spaces)
		sc.Stats.NormNewlines = int(sd.norm_newlines)
		sc.Stats.NormSlashes = int(sd.norm_slashes)
		sc.Stats.NormHighBytes = int(sd.norm_high_bytes)
		sc.Stats.NormLetterBytes = int(sd.norm_letter_bytes)
		sc.Stats.NormOverlongLeads = int(sd.norm_overlong_leads)
		sc.Stats.NormSymbols = int(sd.norm_symbols)
		sc.Stats.NormByteMask = *cgoMask(&sd.norm_byte_mask)
		ta := trimAccum{
			firstNonWS:      int(sd.nt_first_non_ws),
			lastNonWS:       int(sd.nt_last_non_ws),
			firstByte:       byte(sd.nt_first_byte),
			lastByte:        byte(sd.nt_last_byte),
			blanksSeen:      int(sd.nt_blanks_seen),
			blanksCommitted: int(sd.nt_blanks_committed),
			nlSeen:          int(sd.nt_nl_seen),
			nlCommitted:     int(sd.nt_nl_committed),
		}
		sc.Stats.NormTrim = ta.finish(normOut)
		// The decoder cursor can reach EOF before a deferred sketch starts.
		if enableSk && sd.sketch.cnt == 0 {
			*decSketchReady = false
			*decSketchCur = 0
		} else if enableSk {
			sc.decSketch.cnt = int(sd.sketch.cnt)
			sc.decSketch.b0 = byte(sd.sketch.b0)
			sc.decSketch.b1 = byte(sd.sketch.b1)
			sc.decSketch.g3 = uint64(sd.sketch.g3)
			sc.decSketch.acc = *cgoSketch(&sd.sketch.acc)
			*decSketchCur = int(sd.sketch.cnt)
			*decSketchReady = true
		}
	} else {
		sc.Stats.HasDecoded = false
		sc.Stats.SingleLayerURL = false
		sc.Stats.URLDecodedUpper = false
		sc.Stats.NormLen = 0
		sc.Stats.NestedLayers = 0
		sc.Stats.NormTrim = TrackTrimStats{FirstNonWS: -1, LastNonWS: -1}
		sc.Stats.NormValidUTF8 = true
	}
}

func trackArenaPtr(tr *trackRuntime) *C.int32_t {
	if len(tr.chainArena) > 0 {
		return (*C.int32_t)(unsafe.Pointer(&tr.chainArena[0]))
	}
	return nil
}

func setC99Track(st *C.ragel_c_scan_state, tr *trackRuntime) {
	st.track_kind = C.uint8_t(tr.trackKind)
	st.lexer_mode = boolToU8(tr.lexer.limit != 0 && tr.grammar.reduce != nil)
	if tr.localTokens {
		st.lexer_mode = C.RAGEL_LEXER_LOCAL
	}
}

// prepareScanStream resets all live DFA states to zero. Only active
// products and standalone DFAs can be read before a subsequent spawn.
// Keep the fresh-lane stores separate from the resume path so that
// no per-runner, dirty mask or transition state needs to be read back.
func marshalInitialAutomaton(st *C.ragel_c_scan_state, tr *trackRuntime) c99AutoMasks {
	setC99Track(st, tr)
	st.ctx = C.uint16_t(tr.ctx)
	st.prev_cat_from = C.int32_t(tr.prevCatFrom)
	st.raw_soi_state = C.uint16_t(tr.rawSOIState)
	st.trim_soi_state = C.uint16_t(tr.trimSOIState)
	st.in_lead_trim = boolToU8(tr.inLeadTrim)
	st.sol_strict_state = C.uint16_t(tr.solStrictState)
	st.sol_indent_state = C.uint16_t(tr.solIndentState)
	st.in_line_indent = boolToU8(tr.inLineIndent)
	st.active_prod_mask = C.uint64_t(tr.activeProdMask)
	st.active_dfa_mask = C.uint64_t(tr.activeDFAMask)
	clear(st.prod_states[:len(tr.prodStates)])
	st.new_dfa_mask = 0
	if tr.activeDFAMask != 0 {
		clear(st.dfa_states[:])
	}
	return c99AutoMasks{prod: tr.activeProdMask, dfa: tr.activeDFAMask}
}

func marshalTrackAutomatonIn(st *C.ragel_c_scan_state, tr *trackRuntime) c99AutoMasks {
	setC99Track(st, tr)
	st.num_runners = C.uint8_t(len(tr.runners))
	if len(tr.runners) != 0 {
		dst := (*[c99RunnerCapacity]glushkovRunner)(unsafe.Pointer(&st.runners))
		copy(dst[:len(tr.runners)], tr.runners)
	}
	st.ctx = C.uint16_t(tr.ctx)
	st.total_fence_toggles = C.uint16_t(tr.totalFenceToggles)
	st.has_prev_cat = boolToU8(tr.hasPrevCat)
	st.prev_cat = C.uint8_t(tr.prevCat)
	st.prev_cat_from = C.int32_t(tr.prevCatFrom)
	st.dirty_cat_mask = C.uint16_t(tr.dirtyCatMask)
	st.dirty_bigram_row = C.uint16_t(tr.dirtyBigramRow)

	st.has_pending_trim = boolToU8(tr.hasPendingTrim)
	st.dirty_flag_words = C.uint32_t(tr.dirtyFlagWords)
	st.dirty_slot_mask[0] = C.uint64_t(tr.dirtySlotMask[0])
	st.dirty_slot_mask[1] = C.uint64_t(tr.dirtySlotMask[1])
	st.dirty_reg_mask[0] = C.uint64_t(tr.dirtyRegMask[0])
	st.dirty_reg_mask[1] = C.uint64_t(tr.dirtyRegMask[1])
	*cgoMask(&st.dirty_chain_mask) = tr.dirtyChainMask

	st.ac_state = C.int32_t(tr.acState)
	st.raw_soi_state = C.uint16_t(tr.rawSOIState)
	st.trim_soi_state = C.uint16_t(tr.trimSOIState)
	st.in_lead_trim = boolToU8(tr.inLeadTrim)
	st.trim_start_idx = C.int32_t(tr.trimStartIdx)
	st.sol_strict_state = C.uint16_t(tr.solStrictState)
	st.sol_strict_start = C.int32_t(tr.solStrictStart)
	st.sol_indent_state = C.uint16_t(tr.solIndentState)
	st.sol_indent_start = C.int32_t(tr.solIndentStart)
	st.in_line_indent = boolToU8(tr.inLineIndent)
	preProdMask := tr.activeProdMask
	st.active_prod_mask = C.uint64_t(preProdMask)
	for pm := preProdMask; pm != 0; {
		pi := bits.TrailingZeros64(pm)
		pm &= pm - 1
		st.prod_states[pi] = C.uint16_t(tr.prodStates[pi])
	}
	preDFAMask := tr.activeDFAMask
	st.active_dfa_mask = C.uint64_t(preDFAMask)
	st.new_dfa_mask = 0
	for dm := preDFAMask; dm != 0; {
		id := bits.TrailingZeros64(dm)
		dm &= dm - 1
		st.dfa_states[id] = C.uint16_t(tr.dfaStates[id])
	}
	return c99AutoMasks{prod: preProdMask, dfa: preDFAMask}
}

func marshalTrackAutomatonOut(st *C.ragel_c_scan_state, tr *trackRuntime, pre c99AutoMasks) {
	n := int(st.num_runners)
	if n != 0 {
		src := (*[c99RunnerCapacity]glushkovRunner)(unsafe.Pointer(&st.runners))
		tr.reserveRunners(n)
		tr.runners = tr.runners[:n]
		copy(tr.runners, src[:n])
	} else {
		tr.runners = tr.runners[:0]
	}
	tr.ctx = ContextFlag(st.ctx)
	tr.totalFenceToggles = uint16(st.total_fence_toggles)
	tr.hasPrevCat = st.has_prev_cat != 0
	tr.prevCat = CategoryID(st.prev_cat)
	tr.prevCatFrom = int32(st.prev_cat_from)
	tr.dirtyCatMask = uint16(st.dirty_cat_mask)
	tr.dirtyBigramRow = uint16(st.dirty_bigram_row)

	tr.hasPendingTrim = st.has_pending_trim != 0
	tr.dirtyFlagWords = uint32(st.dirty_flag_words)
	tr.dirtySlotMask[0] = uint64(st.dirty_slot_mask[0])
	tr.dirtySlotMask[1] = uint64(st.dirty_slot_mask[1])
	tr.dirtyRegMask[0] = uint64(st.dirty_reg_mask[0])
	tr.dirtyRegMask[1] = uint64(st.dirty_reg_mask[1])
	tr.dirtyChainMask = *cgoMask(&st.dirty_chain_mask)

	tr.acState = int(st.ac_state)
	tr.rawSOIState = uint16(st.raw_soi_state)
	tr.trimSOIState = uint16(st.trim_soi_state)
	tr.inLeadTrim = st.in_lead_trim != 0
	tr.trimStartIdx = int(st.trim_start_idx)
	tr.solStrictState = uint16(st.sol_strict_state)
	tr.solStrictStart = int(st.sol_strict_start)
	tr.solIndentState = uint16(st.sol_indent_state)
	tr.solIndentStart = int(st.sol_indent_start)
	tr.inLineIndent = st.in_line_indent != 0
	tr.activeProdMask = uint64(st.active_prod_mask)
	for pm := pre.prod; pm != 0; {
		pi := bits.TrailingZeros64(pm)
		pm &= pm - 1
		tr.prodStates[pi] = uint16(st.prod_states[pi])
	}
	tr.activeDFAMask = uint64(st.active_dfa_mask)
	// A prefix can start and retire a DFA in one native span. Return
	// those terminal states too, for EOF effects and TrackDFAState.
	entered := uint64(st.new_dfa_mask)
	tr.dfaEnteredMask |= entered
	for dm := pre.dfa | entered; dm != 0; {
		id := bits.TrailingZeros64(dm)
		dm &= dm - 1
		tr.dfaStates[id] = DFAState(st.dfa_states[id])
	}
}

// Only native field decoders need a separate output buffer. Raw bytes
// remain borrowed from this scan, clipped to both commit and syntax limits.
func (tr *trackRuntime) consumeRawSyntax(sc *Scratch, data []byte, start, end int) bool {
	if tr.localTokens {
		if stop := min(end, int(tr.lexer.limit)); start < stop {
			tr.consumeFieldSpan(data[start:stop], uint32(start))
		}
		return false
	}
	if tr.fieldLex.profile == alternativeProfile {
		if stop := min(end, int(tr.lexer.limit)); start < stop {
			if end == len(data) && tr.grammar.alternatives.reusePending != 0 {
				m := &sc.cgo.raw.st.raw_byte_mask
				tr.grammar.finalFieldSpan([4]uint64{uint64(m[0]), uint64(m[1]), uint64(m[2]), uint64(m[3])})
			}
			pushFieldBytes(tr.grammar, data[start:stop], &tr.lexer, &tr.fieldLex)
		}
		return false // This mode never enters the native lexer.
	}
	if tr.fieldLex.profile != 0 && tr.fieldLex.mode == FieldIdentity {
		for i, stop := start, min(end, int(tr.lexer.limit)); i < stop; i++ {
			tr.grammar.profile.push(data[i])
		}
	}
	tr.consumeSyntax(sc)
	return sc.cgo.raw.syntax_yield != 0
}

func (tr *trackRuntime) consumeSyntax(sc *Scratch) {
	b := &sc.cgo.raw
	if b.field_count != 0 {
		for _, x := range b.field_bytes[:b.field_count] {
			tr.grammar.profile.push(byte(x))
		}
		clear(b.field_bytes[:b.field_count])
		b.field_count = 0
	}
	items := (*[C.RAGEL_SYNTAX_BATCH]syntaxToken)(unsafe.Pointer(&b.events[0]))
	for _, t := range items[:b.token_count] {
		switch t.from >> 30 {
		case 0:
			tr.grammar.token(t)
		case 1:
			tr.grammar.forkField()
		case 2:
			t.from &^= 1 << 31
			tr.grammar.fieldTarget().token(t)
		case 3:
			tr.grammar.field.view.edit(t.to, uint8(t.key>>8), uint8(t.key))
		}
	}
}

func (p *Program) runC99TrackFast(trackBuf []byte, cur, limit int, sc *Scratch, tr *trackRuntime) (int, bool) {
	if limit <= cur || len(trackBuf) == 0 {
		return cur, false
	}
	st := &sc.cgo.raw.st
	st.pos = C.int32_t(cur)
	st.scan_limit = C.int32_t(limit)
	st.n = C.int32_t(len(trackBuf))
	st.dec_limit = 0
	st.next_win_end = -1
	st.track_only = 1
	st.collect_morph = 0
	st.has_role_lut = 0
	st.need_quote_bracket = 0
	st.enable_sketch12 = 0
	st.enable_b64 = 0
	st.enable_inline_decode = 0
	st.enable_morpheme = 0
	st.morpheme_done = 0

	preProdMask := marshalTrackAutomatonIn(st, tr)
	chainArena := trackArenaPtr(tr)
	sc.cgo.raw.can_fuse_dec = 0
	sc.cgo.raw.dec_fused = 0

	newCur := int(callScanRawFastChunked(
		(*C.ragel_c_prog)(p.cProg),
		nil,
		(*C.uint8_t)(unsafe.Pointer(&trackBuf[0])),
		&sc.cgo.raw,
		(*C.ragel_c_track_fixed)(unsafe.Pointer(&tr.trackFixed)),
		nil,
		nil,
		chainArena,
		nil, nil, nil, nil,
	))
	if tr.lexer.limit != 0 {
		tr.consumeSyntax(sc)
	}
	if newCur == cur {
		return cur, false
	}
	marshalTrackAutomatonOut(st, tr, preProdMask)
	return newCur, tr.lexer.limit != 0 && sc.cgo.raw.syntax_yield != 0
}

const is64BitInt = unsafe.Sizeof(int(0)) == 8

func (p *Program) marshalC99RawIn(sc *Scratch, startI int, opts *StreamOptions, lv *scanLoopVars, initial bool) c99AutoMasks {
	tr := &sc.rawTrack
	st := &sc.cgo.raw.st
	// Only the first native span of a newly prepared batch lane starts
	// with empty accumulators. A resumed lane can still be at offset zero.
	fresh := initial && is64BitInt
	if fresh {
		// The pointer-free prefix ends before the variable live sets.
		clear(unsafe.Slice((*byte)(unsafe.Pointer(st)), unsafe.Offsetof(st.prod_states)))
	}
	st.pos = C.int32_t(startI)
	st.scan_limit = C.int32_t(lv.n)
	// Preserve callback interleaving across tracks for user reducers.
	// The former field queue yielded after 125 committed raw bytes.
	const callbackBatch = C.RAGEL_REDUCE_BYTES - 3
	if tr.fieldLex.profile != 0 && int(tr.lexer.limit)-startI >= callbackBatch && tr.grammar.reduce != nil &&
		(tr.fieldLex.profile == alternativeProfile || tr.fieldLex.mode == FieldIdentity) {
		st.scan_limit = C.int32_t(min(lv.n, startI+callbackBatch))
	}
	st.n = C.int32_t(lv.n)
	st.half = C.int32_t(lv.half)
	st.dec_limit = C.int32_t(lv.decLimit)
	st.win_step = C.int32_t(lv.winStep)
	st.next_win_end = C.int32_t(lv.nextWinEnd)
	st.enable_syntax = boolToU8(opts.EnableSyntaxWindow)
	st.track_only = 0
	st.collect_morph = boolToU8(lv.collectMorph)
	st.has_role_lut = boolToU8(opts.RoleLUT != nil)
	st.need_quote_bracket = boolToU8(lv.needQB)
	st.enable_sketch12 = boolToU8(opts.EnableSketch12)
	st.enable_b64 = boolToU8(opts.EnableBase64Peek)
	st.enable_inline_decode = boolToU8(opts.EnableInlineDecode)
	st.enable_morpheme = boolToU8(lv.enableMorpheme)
	st.morpheme_done = 0

	st.has_win_entropy = boolToU8(sc.Stats.HasWinEntropy)
	st.min_win_entropy = C.double(sc.Stats.MinWinEntropy)
	st.max_win_entropy = C.double(sc.Stats.MaxWinEntropy)

	if opts.EnableSketch12 {
		st.prefer_norm_sketch = boolToU8(sc.preferNormSketch)
		st.defer_raw_sketch = boolToU8(sc.rawSketchKeys != nil)
		if sc.packedRawKeys {
			st.defer_raw_sketch = 2
		}
		st.defer_norm_sketch = boolToU8(sc.rawSketchKeys != nil && sc.normKeyOwner != nil)
	}
	if fresh {
		st.first_non_ws = C.int32_t(lv.rawTrimAcc.firstNonWS)
		st.last_non_ws = C.int32_t(lv.rawTrimAcc.lastNonWS)
		st.prev_role = C.int32_t(lv.prevRole)
		st.b64_jwt_start = C.int32_t(sc.b64State.jwtStart)
		st.b64_jwt_end = C.int32_t(sc.b64State.jwtEnd)
		st.b64_cur_start = C.int32_t(sc.b64State.curStart)
		return marshalInitialAutomaton(st, tr)
	}
	if opts.EnableSyntaxWindow {
		st.syntax_prev = C.uint64_t(lv.syntax.prev)
		st.syntax_cur = C.uint64_t(lv.syntax.cur)
		st.syntax_best = C.uint64_t(lv.syntax.best)
		st.syntax_end = C.int32_t(lv.syntax.end)
	}
	st.dec_sketch_cursor = C.int32_t(lv.decSketchCur)
	st.dec_track_cursor = C.int32_t(lv.decTrackCur)

	st.first_non_ws = C.int32_t(lv.rawTrimAcc.firstNonWS)
	st.last_non_ws = C.int32_t(lv.rawTrimAcc.lastNonWS)
	st.first_byte = C.uint8_t(lv.rawTrimAcc.firstByte)
	st.last_byte = C.uint8_t(lv.rawTrimAcc.lastByte)
	st.blanks_seen = C.int32_t(lv.rawTrimAcc.blanksSeen)
	st.blanks_committed = C.int32_t(lv.rawTrimAcc.blanksCommitted)
	st.nl_seen = C.int32_t(lv.rawTrimAcc.nlSeen)
	st.nl_committed = C.int32_t(lv.rawTrimAcc.nlCommitted)

	st.prev_role = C.int32_t(lv.prevRole)
	st.prev_case = C.uint8_t(lv.prevCase)
	st.utf8_state = C.uint8_t(lv.utf8State)
	st.cur_quote_byte = C.uint8_t(sc.curQuoteByte)
	st.cur_bracket_depth = C.int32_t(sc.curBracketDepth)
	st.round_depth = C.int32_t(lv.roundDepth)
	st.sq_depth = C.int32_t(lv.sqDepth)
	st.curly_depth = C.int32_t(lv.curlyDepth)
	st.bracket_imb = C.int32_t(lv.bracketImb)
	st.raw_max_nest = C.int32_t(lv.rawMaxNest)
	st.repeat_adj = C.int32_t(lv.repeatAdj)
	st.periodic_adj = C.int32_t(lv.periodicAdj)
	st.ascii_start = C.int32_t(lv.asciiStart)
	st.longest_ascii = C.int32_t(lv.longestASCII)
	st.token_switches = C.int32_t(lv.tokenSwitches)
	st.case_flips = C.int32_t(lv.caseFlips)
	st.alpha_adj = C.int32_t(lv.alphaAdj)

	*cgoMask(&st.raw_byte_mask) = sc.Stats.RawByteMask

	if opts.EnableSketch12 {
		st.sketch.cnt = C.int32_t(sc.rawSketch.cnt)
		st.sketch.b0 = C.uint8_t(sc.rawSketch.b0)
		st.sketch.b1 = C.uint8_t(sc.rawSketch.b1)
		st.sketch.g3 = C.uint64_t(sc.rawSketch.g3)
		*cgoSketch(&st.sketch.acc) = sc.rawSketch.acc
	}

	if opts.EnableBase64Peek {
		st.b64_jwt_pos = C.int32_t(sc.b64State.jwtPos)
		st.b64_jwt_start = C.int32_t(sc.b64State.jwtStart)
		st.b64_jwt_end = C.int32_t(sc.b64State.jwtEnd)
		st.b64_jwt_matched = boolToU8(sc.b64State.jwtMatched)
		st.b64_jwt_active = boolToU8(sc.b64State.jwtActive)
		st.b64_jwt_in_fence = boolToU8(sc.b64State.jwtInFence)
		st.b64_cur_start = C.int32_t(sc.b64State.curStart)
		st.b64_cur_pad = C.int32_t(sc.b64State.curPad)
		st.b64_cur_in_fence = boolToU8(sc.b64State.curInFence)
		st.b64_best_from = C.int32_t(sc.b64State.bestFrom)
		st.b64_best_to = C.int32_t(sc.b64State.bestTo)
		st.b64_best_in_fence = boolToU8(sc.b64State.bestInFence)
	}

	if lv.collectMorph && opts.RoleLUT != nil && !is64BitInt {
		for k := 0; k < 6; k++ {
			sc.cgo.raw.roles48[k] = C.int64_t(sc.Stats.HeadRoles[k])
			sc.cgo.raw.roles48[6+k] = C.int64_t(sc.Stats.TailRoles[k])
		}
		for k := 0; k < 36; k++ {
			sc.cgo.raw.roles48[12+k] = C.int64_t(sc.Stats.Trans[k])
		}
	}

	return marshalTrackAutomatonIn(st, tr)
}

func (p *Program) unmarshalC99RawOut(data []byte, sc *Scratch, startI int, opts *StreamOptions, lv *scanLoopVars, preProdMask c99AutoMasks) int {
	st := &sc.cgo.raw.st
	newI := int(st.pos)
	if tr := &sc.rawTrack; tr.lexer.limit != 0 {
		lv.syntaxYield = tr.consumeRawSyntax(sc, data, startI, newI)
	}
	if newI == startI {
		return startI
	}

	if lv.collectMorph && opts.RoleLUT != nil && !is64BitInt {
		for k := 0; k < 6; k++ {
			sc.Stats.HeadRoles[k] = int(sc.cgo.raw.roles48[k])
			sc.Stats.TailRoles[k] = int(sc.cgo.raw.roles48[6+k])
		}
		for k := 0; k < 36; k++ {
			sc.Stats.Trans[k] = int(sc.cgo.raw.roles48[12+k])
		}
	}

	lv.nextWinEnd = int(st.next_win_end)
	if opts.EnableSyntaxWindow {
		lv.syntax.prev = uint64(st.syntax_prev)
		lv.syntax.cur = uint64(st.syntax_cur)
		lv.syntax.best = uint64(st.syntax_best)
		lv.syntax.end = int(st.syntax_end)
	}
	lv.decSketchCur = int(st.dec_sketch_cursor)

	unmarshalRawTrim(st, lv)
	lv.prevRole = int(st.prev_role)
	lv.prevCase = byte(st.prev_case)
	lv.utf8State = byte(st.utf8_state)
	sc.curQuoteByte = byte(st.cur_quote_byte)
	sc.curBracketDepth = int(st.cur_bracket_depth)
	lv.roundDepth = int(st.round_depth)
	lv.sqDepth = int(st.sq_depth)
	lv.curlyDepth = int(st.curly_depth)
	lv.bracketImb = int(st.bracket_imb)
	lv.rawMaxNest = int(st.raw_max_nest)
	lv.repeatAdj = int(st.repeat_adj)
	lv.periodicAdj = int(st.periodic_adj)
	lv.asciiStart = int(st.ascii_start)
	lv.longestASCII = int(st.longest_ascii)
	lv.tokenSwitches = int(st.token_switches)
	lv.caseFlips = int(st.case_flips)
	lv.alphaAdj = int(st.alpha_adj)

	sc.Stats.HasWinEntropy = st.has_win_entropy != 0
	sc.Stats.MinWinEntropy = float64(st.min_win_entropy)
	sc.Stats.MaxWinEntropy = float64(st.max_win_entropy)
	sc.Stats.RawByteMask = *cgoMask(&st.raw_byte_mask)

	if opts.EnableSketch12 {
		if sc.rawSketchKeys != nil && sc.rawSketch.cnt < int(st.sketch.cnt) {
			// A callback may split a gram anywhere. Copy only newly
			// committed keys. The prefix belongs to the same Go lane.
			src := (*[C.RAGEL_RAW_SKETCH_KEYS]uint32)(unsafe.Pointer(&sc.cgo.raw.events[0]))
			start, end := max(0, sc.rawSketch.cnt-2), max(0, int(st.sketch.cnt)-2)
			if sc.packedRawKeys {
				// The first word can overlap a prior partial group. Its
				// complete prefix travels in the rolling key across calls.
				start = sc.rawSketch.cnt / 4
				end = (int(st.sketch.cnt) + 3) / 4
			}
			copy(sc.rawSketchKeys[start:end], src[start:end])
		}
		sc.rawSketch.cnt = int(st.sketch.cnt)
		sc.rawSketch.b0 = byte(st.sketch.b0)
		sc.rawSketch.b1 = byte(st.sketch.b1)
		sc.rawSketch.g3 = uint64(st.sketch.g3)
		sc.rawSketch.acc = *cgoSketch(&st.sketch.acc)
	}

	if opts.EnableBase64Peek {
		if st.b64_cur_start >= 0 || st.b64_best_to > st.b64_best_from || st.b64_jwt_end > st.b64_jwt_start || st.b64_jwt_matched != 0 || newI < lv.n {
			sc.b64State.jwtPos = int(st.b64_jwt_pos)
			sc.b64State.jwtStart = int(st.b64_jwt_start)
			sc.b64State.jwtEnd = int(st.b64_jwt_end)
			sc.b64State.jwtMatched = st.b64_jwt_matched != 0
			sc.b64State.jwtActive = st.b64_jwt_active != 0
			sc.b64State.jwtInFence = st.b64_jwt_in_fence != 0
			sc.b64State.curStart = int(st.b64_cur_start)
			sc.b64State.curPad = int(st.b64_cur_pad)
			sc.b64State.curInFence = st.b64_cur_in_fence != 0
			sc.b64State.bestFrom = int(st.b64_best_from)
			sc.b64State.bestTo = int(st.b64_best_to)
			sc.b64State.bestInFence = st.b64_best_in_fence != 0
		}
	}

	if lv.enableMorpheme && st.morpheme_done != 0 {
		sc.Morpheme = *(*MorphemeSummary)(unsafe.Pointer(&sc.cgo.raw.morph))
		sc.morphemeDirty = true
	}
	if startI == 0 && sc.cgo.raw.dec_fused != 0 {
		sc.cgo.raw.dec_fused = 0
		sc.cgo.raw.can_fuse_dec = 0
		sc.decTrackClean = false
		sc.decTrack.resetSubs(p, opts.SkipSubMachines)
		lv.decTrackReady = true
		newDecCur := int(sc.cgo.raw.dec_st.pos)
		if newDecCur > 0 {
			marshalTrackAutomatonOut(&sc.cgo.raw.dec_st, sc.decTrack.trackRuntime, c99AutoMasks{
				prod: uint64(sc.cgo.raw.dec_prod_mask),
				dfa:  uint64(sc.cgo.raw.dec_dfa_mask),
			})
			lv.decTrackCur = newDecCur
		}
		if newI == lv.n && lv.decTrackCur == int(sc.cgo.raw.sd.norm_out) {
			lv.decTrackFused = true
		}
	}
	marshalTrackAutomatonOut(st, &sc.rawTrack, preProdMask)
	if sc.cgo.raw.witness_done != 0 {
		sc.cgoWitnessVal = uint32(sc.cgo.raw.zs.witness)
		if sc.cgo.raw.sd.has_decoded != 0 {
			sc.cgoWitnessNormLen = int32(sc.cgo.raw.sd.norm_out)
		} else {
			sc.cgoWitnessNormLen = 0
		}
		sc.cgoWitnessValid = true
		sc.cgo.raw.witness_done = 0
	}
	return newI
}

func (p *Program) prepareFusedDecC99(sc *Scratch, initCtx ContextFlag, opts *StreamOptions) {
	cgo := &sc.cgo.raw
	cgo.can_fuse_dec = 0
	cgo.dec_fused = 0
	if !opts.EnableInlineDecode || opts.CollectDecodedLayout || sc.Stats.BytesTotal > 4096 {
		return
	}
	if (p.subAutoStartMask &^ opts.SkipSubMachines &^ p.subEOFOnlyMask) != 0 {
		return
	}
	if (p.standaloneAutoMask &^ p.cPureDFAMask) != 0 {
		return
	}
	if sc.decTrack.trackRuntime != nil && sc.decTrack.grammar != nil && sc.decTrack.grammar.opts.Languages != 0 {
		return
	}
	sc.decTrack.ensure(p)
	tr := sc.decTrack.trackRuntime
	if tr.grammar != nil && tr.grammar.opts.Languages != 0 {
		return
	}
	if !sc.decTrackClean || sc.decTrackProg != p {
		tr.trackKind = TrackDecoded
		tr.resetCore(p.numChains, p.totalStepSlots, initCtx, p)
		sc.decTrackClean = true
		sc.decTrackProg = p
		tr.positions.reset(opts.CollectChainPositions)
		if tr.layout.limit != 0 || tr.curMachine != MachineMain ||
			(tr.activeDFAMask&^p.cPureDFAMask) != 0 {
			return
		}
		cgo.dec_ctx = C.uint16_t(tr.ctx)
		cgo.dec_raw_soi = C.uint16_t(tr.rawSOIState)
		cgo.dec_trim_soi = C.uint16_t(tr.trimSOIState)
		cgo.dec_in_lead_trim = boolToU8(tr.inLeadTrim)
		cgo.dec_sol_strict = C.uint16_t(tr.solStrictState)
		cgo.dec_sol_indent = C.uint16_t(tr.solIndentState)
		cgo.dec_in_line_indent = boolToU8(tr.inLineIndent)
		cgo.dec_prod_mask = C.uint64_t(tr.activeProdMask)
		cgo.dec_dfa_mask = C.uint64_t(tr.activeDFAMask)
		cgo.can_fuse_dec = 1
		return
	}
	if tr.ctx != initCtx {
		tr.ctx = initCtx
		cgo.dec_ctx = C.uint16_t(initCtx)
	}
	tr.positions.reset(opts.CollectChainPositions)
	if tr.layout.limit != 0 || tr.curMachine != MachineMain ||
		(tr.activeDFAMask&^p.cPureDFAMask) != 0 {
		return
	}
	cgo.can_fuse_dec = 1
}

func rawItemPtrs(data []byte, sc *Scratch, collectMorph, hasRoles, enableDec bool) (
	dataPtr *C.uint8_t,
	cgoPtr *C.ragel_c_cgo_scratch,
	tfPtr *C.ragel_c_track_fixed,
	sfPtr *C.ragel_c_scratch_fixed,
	rolesPtr *C.int64_t,
	caPtr *C.int32_t,
	nbPtr *C.uint8_t,
	nsPtr *C.int32_t,
	dtfPtr *C.ragel_c_track_fixed,
	dcaPtr *C.int32_t,
) {
	dataPtr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
	cgoPtr = &sc.cgo.raw
	tfPtr = (*C.ragel_c_track_fixed)(unsafe.Pointer(&sc.rawTrack.trackFixed))
	sfPtr = (*C.ragel_c_scratch_fixed)(unsafe.Pointer(&sc.scratchFixed))
	if collectMorph && hasRoles {
		if is64BitInt {
			rolesPtr = (*C.int64_t)(unsafe.Pointer(&sc.Stats.HeadRoles[0]))
		} else {
			rolesPtr = &sc.cgo.raw.roles48[0]
		}
	}
	caPtr = trackArenaPtr(&sc.rawTrack)
	if enableDec && len(sc.normBuf) > 0 {
		nbPtr = (*C.uint8_t)(unsafe.Pointer(&sc.normBuf[0]))
		nsPtr = (*C.int32_t)(unsafe.Pointer(&sc.normSpan[0]))
		if sc.cgo.raw.can_fuse_dec != 0 && sc.decTrack.trackRuntime != nil {
			dtfPtr = (*C.ragel_c_track_fixed)(unsafe.Pointer(&sc.decTrack.trackFixed))
			dcaPtr = trackArenaPtr(sc.decTrack.trackRuntime)
		}
	}
	return
}

const (
	maxC99SingleCallBytes     = 6144
	maxC99StructuralCallBytes = 2048
)

func callScanRawFastChunked(
	cProg *C.ragel_c_prog,
	rolePtr *C.uint8_t,
	dP *C.uint8_t,
	cgoP *C.ragel_c_cgo_scratch,
	tfP *C.ragel_c_track_fixed,
	sfP *C.ragel_c_scratch_fixed,
	rP *C.int64_t,
	caP *C.int32_t,
	nbP *C.uint8_t,
	nsP *C.int32_t,
	dtfP *C.ragel_c_track_fixed,
	dcaP *C.int32_t,
) C.int32_t {
	st := &cgoP.st
	targetLimit := int(st.scan_limit)
	chunkCap := maxC99SingleCallBytes
	if tfP != nil && tfP.lexer.limit != 0 {
		chunkCap = maxC99StructuralCallBytes
	}
	if targetLimit-int(st.pos) <= chunkCap {
		return C.ragel_scan_raw_fast(cProg, rolePtr, dP, cgoP, tfP, sfP, rP, caP, nbP, nsP, dtfP, dcaP)
	}
	var lastEnd C.int32_t
	for int(st.pos) < targetLimit {
		prev := st.pos
		step := min(targetLimit, int(prev)+chunkCap)
		st.scan_limit = C.int32_t(step)
		lastEnd = C.ragel_scan_raw_fast(cProg, rolePtr, dP, cgoP, tfP, sfP, rP, caP, nbP, nsP, dtfP, dcaP)
		if st.pos < C.int32_t(step) || st.pos <= prev || cgoP.syntax_yield != 0 {
			break
		}
	}
	st.scan_limit = C.int32_t(targetLimit)
	return lastEnd
}

func (p *Program) runC99RawFast(data []byte, i int, opts *StreamOptions, sc *Scratch, lv *scanLoopVars) int {
	sc.cgo.raw.can_fuse_dec = 0
	sc.cgo.raw.dec_fused = 0
	sc.cgo.raw.try_zerosig = 0
	preProdMask := p.marshalC99RawIn(sc, i, opts, lv, false)
	var rolePtr *C.uint8_t
	if opts.RoleLUT != nil {
		rolePtr = (*C.uint8_t)(unsafe.Pointer(&opts.RoleLUT[0]))
	}
	dP, cgoP, tfP, sfP, rP, caP, nbP, nsP, dtfP, dcaP := rawItemPtrs(
		data, sc, lv.collectMorph, opts.RoleLUT != nil, opts.EnableInlineDecode,
	)
	callScanRawFastChunked(
		(*C.ragel_c_prog)(p.cProg),
		rolePtr,
		dP, cgoP, tfP, sfP, rP, caP, nbP, nsP, dtfP, dcaP,
	)
	return p.unmarshalC99RawOut(data, sc, i, opts, lv, preProdMask)
}

func (p *Program) runC99ArenaFast(bData [][]byte, bSc []*Scratch, bLV []scanLoopVars, opts *StreamOptions) {
	if len(bData) <= 8 {
		p.runC99Batch8Fast(bData, bSc, bLV, nil, opts)
		return
	}
	const maxC99ArenaBatchBytes = 8192
	for off := 0; off < len(bData); {
		end := off + 1
		chunkBytes := len(bData[off])
		batchCap := maxC99ArenaBatchBytes
		if bSc[off].rawTrack.lexer.limit != 0 {
			batchCap = maxC99StructuralCallBytes
		}
		for end < len(bData) && end-off < 24 {
			if bSc[end].rawTrack.lexer.limit != 0 && batchCap > maxC99StructuralCallBytes {
				if chunkBytes > maxC99StructuralCallBytes {
					break
				}
				batchCap = maxC99StructuralCallBytes
			}
			if chunkBytes+len(bData[end]) > batchCap {
				break
			}
			chunkBytes += len(bData[end])
			end++
		}
		subData, subSc, subLV := bData[off:end], bSc[off:end], bLV[off:end]
		off = end
		cnt := len(subData)
		if cnt <= 8 {
			p.runC99Batch8Fast(subData, subSc, subLV, nil, opts)
			continue
		}
		var rolePtr *C.uint8_t
		hasRoles := opts.RoleLUT != nil
		if hasRoles {
			rolePtr = (*C.uint8_t)(unsafe.Pointer(&opts.RoleLUT[0]))
		}
		var (
			d   [24]*C.uint8_t
			cgo [24]*C.ragel_c_cgo_scratch
			tf  [24]*C.ragel_c_track_fixed
			sf  [24]*C.ragel_c_scratch_fixed
			r   [24]*C.int64_t
			ca  [24]*C.int32_t
			nb  [24]*C.uint8_t
			ns  [24]*C.int32_t
			dtf [24]*C.ragel_c_track_fixed
			dca [24]*C.int32_t
		)
		for k := 0; k < cnt; k++ {
			d[k], cgo[k], tf[k], sf[k], r[k], ca[k], nb[k], ns[k], dtf[k], dca[k] = rawItemPtrs(
				subData[k], subSc[k], subLV[k].collectMorph, hasRoles, opts.EnableInlineDecode,
			)
		}
		C.ragel_scan_raw_arena24_fast(
			(*C.ragel_c_prog)(p.cProg),
			rolePtr,
			C.int32_t(cnt),
			d[0], cgo[0], tf[0], sf[0], r[0], ca[0], nb[0], ns[0], dtf[0], dca[0],
			d[1], cgo[1], tf[1], sf[1], r[1], ca[1], nb[1], ns[1], dtf[1], dca[1],
			d[2], cgo[2], tf[2], sf[2], r[2], ca[2], nb[2], ns[2], dtf[2], dca[2],
			d[3], cgo[3], tf[3], sf[3], r[3], ca[3], nb[3], ns[3], dtf[3], dca[3],
			d[4], cgo[4], tf[4], sf[4], r[4], ca[4], nb[4], ns[4], dtf[4], dca[4],
			d[5], cgo[5], tf[5], sf[5], r[5], ca[5], nb[5], ns[5], dtf[5], dca[5],
			d[6], cgo[6], tf[6], sf[6], r[6], ca[6], nb[6], ns[6], dtf[6], dca[6],
			d[7], cgo[7], tf[7], sf[7], r[7], ca[7], nb[7], ns[7], dtf[7], dca[7],
			d[8], cgo[8], tf[8], sf[8], r[8], ca[8], nb[8], ns[8], dtf[8], dca[8],
			d[9], cgo[9], tf[9], sf[9], r[9], ca[9], nb[9], ns[9], dtf[9], dca[9],
			d[10], cgo[10], tf[10], sf[10], r[10], ca[10], nb[10], ns[10], dtf[10], dca[10],
			d[11], cgo[11], tf[11], sf[11], r[11], ca[11], nb[11], ns[11], dtf[11], dca[11],
			d[12], cgo[12], tf[12], sf[12], r[12], ca[12], nb[12], ns[12], dtf[12], dca[12],
			d[13], cgo[13], tf[13], sf[13], r[13], ca[13], nb[13], ns[13], dtf[13], dca[13],
			d[14], cgo[14], tf[14], sf[14], r[14], ca[14], nb[14], ns[14], dtf[14], dca[14],
			d[15], cgo[15], tf[15], sf[15], r[15], ca[15], nb[15], ns[15], dtf[15], dca[15],
			d[16], cgo[16], tf[16], sf[16], r[16], ca[16], nb[16], ns[16], dtf[16], dca[16],
			d[17], cgo[17], tf[17], sf[17], r[17], ca[17], nb[17], ns[17], dtf[17], dca[17],
			d[18], cgo[18], tf[18], sf[18], r[18], ca[18], nb[18], ns[18], dtf[18], dca[18],
			d[19], cgo[19], tf[19], sf[19], r[19], ca[19], nb[19], ns[19], dtf[19], dca[19],
			d[20], cgo[20], tf[20], sf[20], r[20], ca[20], nb[20], ns[20], dtf[20], dca[20],
			d[21], cgo[21], tf[21], sf[21], r[21], ca[21], nb[21], ns[21], dtf[21], dca[21],
			d[22], cgo[22], tf[22], sf[22], r[22], ca[22], nb[22], ns[22], dtf[22], dca[22],
			d[23], cgo[23], tf[23], sf[23], r[23], ca[23], nb[23], ns[23], dtf[23], dca[23],
		)
	}
}

func (p *Program) runC99Batch8Fast(bData [][]byte, bSc []*Scratch, bLV []scanLoopVars, _ []c99AutoMasks, opts *StreamOptions) {
	total := len(bData)
	if total == 0 {
		return
	}
	var rolePtr *C.uint8_t
	hasRoles := opts.RoleLUT != nil
	if hasRoles {
		rolePtr = (*C.uint8_t)(unsafe.Pointer(&opts.RoleLUT[0]))
	}
	if total == 1 {
		d0, cgo0, tf0, sf0, r0, ca0, nb0, ns0, dtf0, dca0 := rawItemPtrs(
			bData[0], bSc[0], bLV[0].collectMorph, hasRoles, opts.EnableInlineDecode,
		)
		callScanRawFastChunked(
			(*C.ragel_c_prog)(p.cProg),
			rolePtr,
			d0, cgo0, tf0, sf0, r0, ca0, nb0, ns0, dtf0, dca0,
		)
		return
	}
	for off := 0; off < total; {
		end := off + 1
		chunkBytes := len(bData[off])
		batchCap := maxC99SingleCallBytes
		if bSc[off].rawTrack.lexer.limit != 0 {
			batchCap = maxC99StructuralCallBytes
		}
		for end < total && end-off < 8 {
			if bSc[end].rawTrack.lexer.limit != 0 && batchCap > maxC99StructuralCallBytes {
				if chunkBytes > maxC99StructuralCallBytes {
					break
				}
				batchCap = maxC99StructuralCallBytes
			}
			if chunkBytes+len(bData[end]) > batchCap {
				break
			}
			chunkBytes += len(bData[end])
			end++
		}
		cnt := end - off
		if cnt == 1 {
			d0, cgo0, tf0, sf0, r0, ca0, nb0, ns0, dtf0, dca0 := rawItemPtrs(
				bData[off], bSc[off], bLV[off].collectMorph, hasRoles, opts.EnableInlineDecode,
			)
			callScanRawFastChunked(
				(*C.ragel_c_prog)(p.cProg),
				rolePtr,
				d0, cgo0, tf0, sf0, r0, ca0, nb0, ns0, dtf0, dca0,
			)
			off = end
			continue
		}
		var (
			d   [8]*C.uint8_t
			cgo [8]*C.ragel_c_cgo_scratch
			tf  [8]*C.ragel_c_track_fixed
			sf  [8]*C.ragel_c_scratch_fixed
			r   [8]*C.int64_t
			ca  [8]*C.int32_t
			nb  [8]*C.uint8_t
			ns  [8]*C.int32_t
			dtf [8]*C.ragel_c_track_fixed
			dca [8]*C.int32_t
		)
		for k := 0; k < cnt; k++ {
			d[k], cgo[k], tf[k], sf[k], r[k], ca[k], nb[k], ns[k], dtf[k], dca[k] = rawItemPtrs(
				bData[off+k], bSc[off+k], bLV[off+k].collectMorph, hasRoles, opts.EnableInlineDecode,
			)
		}
		C.ragel_scan_raw_batch8_fast(
			(*C.ragel_c_prog)(p.cProg),
			rolePtr,
			C.int32_t(cnt),
			d[0], cgo[0], tf[0], sf[0], r[0], ca[0], nb[0], ns[0], dtf[0], dca[0],
			d[1], cgo[1], tf[1], sf[1], r[1], ca[1], nb[1], ns[1], dtf[1], dca[1],
			d[2], cgo[2], tf[2], sf[2], r[2], ca[2], nb[2], ns[2], dtf[2], dca[2],
			d[3], cgo[3], tf[3], sf[3], r[3], ca[3], nb[3], ns[3], dtf[3], dca[3],
			d[4], cgo[4], tf[4], sf[4], r[4], ca[4], nb[4], ns[4], dtf[4], dca[4],
			d[5], cgo[5], tf[5], sf[5], r[5], ca[5], nb[5], ns[5], dtf[5], dca[5],
			d[6], cgo[6], tf[6], sf[6], r[6], ca[6], nb[6], ns[6], dtf[6], dca[6],
			d[7], cgo[7], tf[7], sf[7], r[7], ca[7], nb[7], ns[7], dtf[7], dca[7],
		)
		off = end
	}
}

func (p *Program) runC99TracksBatchFast(bSc []*Scratch, bLV []scanLoopVars, jobs []c99TrackJob) {
	total := len(jobs)
	if total == 0 {
		return
	}
	if total == 1 {
		job := jobs[0]
		idx := int(job.idx)
		sc := bSc[idx]
		if job.isB64 {
			if sc.Stats.B64Len-bLV[idx].b64TrackCur < c99MinChunk {
				return
			}
			b64View := sc.b64Buf[:sc.Stats.B64Len]
			bLV[idx].b64TrackCur, _ = p.runC99TrackFast(b64View, bLV[idx].b64TrackCur, sc.Stats.B64Len, sc, sc.b64Track.trackRuntime)
		} else {
			if sc.Stats.NormLen-bLV[idx].decTrackCur < c99MinChunk {
				return
			}
			normView := sc.normBuf[:sc.Stats.NormLen]
			bLV[idx].decTrackCur, _ = p.runC99TrackFast(normView, bLV[idx].decTrackCur, sc.Stats.NormLen, sc, sc.decTrack.trackRuntime)
		}
		return
	}
	remBytes := 0
	for _, job := range jobs {
		idx := int(job.idx)
		if job.isB64 {
			remBytes += bSc[idx].Stats.B64Len - bLV[idx].b64TrackCur
		} else {
			remBytes += bSc[idx].Stats.NormLen - bLV[idx].decTrackCur
		}
	}
	if remBytes < c99MinChunk {
		return
	}
	var (
		d        [24]*C.uint8_t
		cgo      [24]*C.ragel_c_cgo_scratch
		tf       [24]*C.ragel_c_track_fixed
		ca       [24]*C.int32_t
		preProdM [24]c99AutoMasks
		prevCur  [24]int
		subJobs  [24]c99TrackJob
	)
	flushSub := func(cnt int) {
		if cnt == 0 {
			return
		}
		for k := 0; k < cnt; k++ {
			job := subJobs[k]
			idx := int(job.idx)
			sc := bSc[idx]
			var tr *trackRuntime
			var cur, limit int
			var bufPtr *C.uint8_t
			if job.isB64 {
				tr = sc.b64Track.trackRuntime
				cur = bLV[idx].b64TrackCur
				limit = sc.Stats.B64Len
				bufPtr = (*C.uint8_t)(unsafe.Pointer(&sc.b64Buf[0]))
			} else {
				tr = sc.decTrack.trackRuntime
				cur = bLV[idx].decTrackCur
				limit = sc.Stats.NormLen
				bufPtr = (*C.uint8_t)(unsafe.Pointer(&sc.normBuf[0]))
			}
			prevCur[k] = cur

			st := &sc.cgo.raw.st
			st.pos = C.int32_t(cur)
			st.scan_limit = C.int32_t(limit)
			st.n = C.int32_t(limit)
			st.dec_limit = 0
			st.next_win_end = -1
			st.track_only = 1
			st.collect_morph = 0
			st.has_role_lut = 0
			st.need_quote_bracket = 0
			st.enable_sketch12 = 0
			st.enable_b64 = 0
			st.enable_inline_decode = 0

			preProdM[k] = marshalTrackAutomatonIn(st, tr)
			c := &sc.cgo.raw
			c.can_fuse_dec = 0
			c.dec_fused = 0
			d[k] = bufPtr
			cgo[k] = c
			tf[k] = (*C.ragel_c_track_fixed)(unsafe.Pointer(&tr.trackFixed))
			ca[k] = trackArenaPtr(tr)
		}
		if cnt == 1 {
			callScanRawFastChunked((*C.ragel_c_prog)(p.cProg), nil, d[0], cgo[0], tf[0], nil, nil, ca[0], nil, nil, nil, nil)
		} else if cnt <= 8 {
			C.ragel_scan_raw_batch8_fast(
				(*C.ragel_c_prog)(p.cProg),
				nil,
				C.int32_t(cnt),
				d[0], cgo[0], tf[0], nil, nil, ca[0], nil, nil, nil, nil,
				d[1], cgo[1], tf[1], nil, nil, ca[1], nil, nil, nil, nil,
				d[2], cgo[2], tf[2], nil, nil, ca[2], nil, nil, nil, nil,
				d[3], cgo[3], tf[3], nil, nil, ca[3], nil, nil, nil, nil,
				d[4], cgo[4], tf[4], nil, nil, ca[4], nil, nil, nil, nil,
				d[5], cgo[5], tf[5], nil, nil, ca[5], nil, nil, nil, nil,
				d[6], cgo[6], tf[6], nil, nil, ca[6], nil, nil, nil, nil,
				d[7], cgo[7], tf[7], nil, nil, ca[7], nil, nil, nil, nil,
			)
		} else {
			C.ragel_scan_raw_arena24_fast(
				(*C.ragel_c_prog)(p.cProg),
				nil,
				C.int32_t(cnt),
				d[0], cgo[0], tf[0], nil, nil, ca[0], nil, nil, nil, nil,
				d[1], cgo[1], tf[1], nil, nil, ca[1], nil, nil, nil, nil,
				d[2], cgo[2], tf[2], nil, nil, ca[2], nil, nil, nil, nil,
				d[3], cgo[3], tf[3], nil, nil, ca[3], nil, nil, nil, nil,
				d[4], cgo[4], tf[4], nil, nil, ca[4], nil, nil, nil, nil,
				d[5], cgo[5], tf[5], nil, nil, ca[5], nil, nil, nil, nil,
				d[6], cgo[6], tf[6], nil, nil, ca[6], nil, nil, nil, nil,
				d[7], cgo[7], tf[7], nil, nil, ca[7], nil, nil, nil, nil,
				d[8], cgo[8], tf[8], nil, nil, ca[8], nil, nil, nil, nil,
				d[9], cgo[9], tf[9], nil, nil, ca[9], nil, nil, nil, nil,
				d[10], cgo[10], tf[10], nil, nil, ca[10], nil, nil, nil, nil,
				d[11], cgo[11], tf[11], nil, nil, ca[11], nil, nil, nil, nil,
				d[12], cgo[12], tf[12], nil, nil, ca[12], nil, nil, nil, nil,
				d[13], cgo[13], tf[13], nil, nil, ca[13], nil, nil, nil, nil,
				d[14], cgo[14], tf[14], nil, nil, ca[14], nil, nil, nil, nil,
				d[15], cgo[15], tf[15], nil, nil, ca[15], nil, nil, nil, nil,
				d[16], cgo[16], tf[16], nil, nil, ca[16], nil, nil, nil, nil,
				d[17], cgo[17], tf[17], nil, nil, ca[17], nil, nil, nil, nil,
				d[18], cgo[18], tf[18], nil, nil, ca[18], nil, nil, nil, nil,
				d[19], cgo[19], tf[19], nil, nil, ca[19], nil, nil, nil, nil,
				d[20], cgo[20], tf[20], nil, nil, ca[20], nil, nil, nil, nil,
				d[21], cgo[21], tf[21], nil, nil, ca[21], nil, nil, nil, nil,
				d[22], cgo[22], tf[22], nil, nil, ca[22], nil, nil, nil, nil,
				d[23], cgo[23], tf[23], nil, nil, ca[23], nil, nil, nil, nil,
			)
		}
		for k := 0; k < cnt; k++ {
			job := subJobs[k]
			idx := int(job.idx)
			sc := bSc[idx]
			st := &sc.cgo.raw.st
			newCur := int(st.pos)
			if job.isB64 {
				if sc.b64Track.lexer.limit != 0 {
					sc.b64Track.consumeSyntax(sc)
				}
				if newCur > prevCur[k] {
					marshalTrackAutomatonOut(st, sc.b64Track.trackRuntime, preProdM[k])
					bLV[idx].b64TrackCur = newCur
				}
			} else {
				if sc.decTrack.lexer.limit != 0 {
					sc.decTrack.consumeSyntax(sc)
				}
				if newCur > prevCur[k] {
					marshalTrackAutomatonOut(st, sc.decTrack.trackRuntime, preProdM[k])
					bLV[idx].decTrackCur = newCur
				}
			}
		}
	}

	const maxC99TrackBatchBytes = 6144
	subCnt := 0
	subBytes := 0
	var usedMask uint64
	for _, job := range jobs {
		idx := int(job.idx)
		jb := bSc[idx].Stats.NormLen - bLV[idx].decTrackCur
		hasLex := bSc[idx].decTrack.lexer.limit != 0
		if job.isB64 {
			jb = bSc[idx].Stats.B64Len - bLV[idx].b64TrackCur
			hasLex = bSc[idx].b64Track.lexer.limit != 0
		}
		capBytes := maxC99TrackBatchBytes
		if hasLex {
			capBytes = maxC99StructuralCallBytes
		}
		bit := uint64(1) << job.idx
		if subCnt == 8 || (usedMask&bit) != 0 || (subCnt > 0 && subBytes+jb > capBytes) {
			flushSub(subCnt)
			subCnt = 0
			subBytes = 0
			usedMask = 0
		}
		subJobs[subCnt] = job
		subCnt++
		subBytes += jb
		usedMask |= bit
	}
	flushSub(subCnt)
}

func unmarshalRawTrim(st *C.ragel_c_scan_state, lv *scanLoopVars) {
	lv.rawTrimAcc.firstNonWS = int(st.first_non_ws)
	lv.rawTrimAcc.lastNonWS = int(st.last_non_ws)
	lv.rawTrimAcc.firstByte = byte(st.first_byte)
	lv.rawTrimAcc.lastByte = byte(st.last_byte)
	lv.rawTrimAcc.blanksSeen = int(st.blanks_seen)
	lv.rawTrimAcc.blanksCommitted = int(st.blanks_committed)
	lv.rawTrimAcc.nlSeen = int(st.nl_seen)
	lv.rawTrimAcc.nlCommitted = int(st.nl_committed)

}

func nativeVectorSupport() bool {
	return C.RAGEL_RAW_WIDTH != 0 && (runtime.GOARCH != "amd64" || cpu.X86.HasAVX2 && cpu.X86.HasPOPCNT)
}

// Stop before the first output. The general Go dispatcher owns all
// actions, lookahead guards and newly live runners. The AVX2 build is
// opt-in and still checks the CPU and OS vector support at runtime.
func (p *Program) rawPrefix(data []byte, sc *Scratch, lv *scanLoopVars) int {
	if !nativeVectorSupport() {
		return 0
	}
	st := &sc.cgo.raw.st
	st.need_quote_bracket = boolToU8(lv.needQB)
	pos := C.ragel_raw_prefix((*C.ragel_c_prog)(p.cProg), (*C.uint8_t)(unsafe.Pointer(&data[0])), C.int32_t(len(data)), st)
	unmarshalRawTrim(st, lv)
	sc.curQuoteByte = byte(st.cur_quote_byte)
	sc.curBracketDepth = int(st.cur_bracket_depth)
	sc.rawTrack.acState = int(st.ac_state)
	return int(pos)
}

// The array types fix the element counts. The ABI checks above also
// require matching element widths. Use these views only for synchronous
// value copies, never to retain an address across calls.
func cgoMask(p *[4]C.uint64_t) *[4]uint64 { return (*[4]uint64)(unsafe.Pointer(p)) }

func cgoSketch(p *[12]C.float) *[12]float32 { return (*[12]float32)(unsafe.Pointer(p)) }

func (p *Program) ensureMorphemeC99(sc *Scratch, raw []byte) {
	var rawPtr *C.uint8_t
	if len(raw) > 0 {
		rawPtr = (*C.uint8_t)(unsafe.Pointer(&raw[0]))
	}
	var rawMaskPtr *C.uint64_t
	if sc.statsDirtyMorph {
		rawMaskPtr = (*C.uint64_t)(unsafe.Pointer(&sc.Stats.RawByteMask[0]))
	}
	var normPtr *C.uint8_t
	var normMaskPtr *C.uint64_t
	var normLen C.int32_t
	hasDec := sc.Stats.HasDecoded && sc.Stats.NormLen > 0 && len(sc.normBuf) >= sc.Stats.NormLen
	if hasDec {
		normPtr = (*C.uint8_t)(unsafe.Pointer(&sc.normBuf[0]))
		normLen = C.int32_t(sc.Stats.NormLen)
		normMaskPtr = (*C.uint64_t)(unsafe.Pointer(&sc.Stats.NormByteMask[0]))
	}
	C.ragel_ensure_morpheme_fast(
		(*C.ragel_c_prog)(p.cProg),
		(*C.ragel_c_morpheme_summary)(unsafe.Pointer(&sc.Morpheme)),
		rawPtr, C.int32_t(len(raw)),
		rawMaskPtr,
		normPtr, normLen,
		normMaskPtr,
		boolToU8(hasDec),
		C.uint32_t(sc.Stats.URLEncBytes),
		boolToU8(sc.Stats.QueryPlusDecoded),
		C.uint32_t(sc.Stats.HTMLEntCount),
		C.uint32_t(sc.Stats.HexUniEsc),
	)
	sc.morphemeDirty = true
}

func computeWitness16C99(s []byte) uint32 {
	if len(s) == 0 {
		return 0
	}
	if len(s) > maxWitnessScanBytes {
		return WitnessRawAll
	}
	return uint32(C.ragel_compute_witness16((*C.uint8_t)(unsafe.Pointer(&s[0])), C.int32_t(len(s))))
}

func (p *Program) armC99ZeroSigLane(sc *Scratch, opts *StreamOptions, mode regionMode) {
	cgo := &sc.cgo.raw
	cgo.try_zerosig = 0
	cgo.zs.certified = 0
	if !opts.EnableZeroSignalFast || (mode&regionTryZeroSignal) == 0 ||
		sc.rawTrack.lexer.limit != 0 || sc.rawTrack.layout.limit != 0 || sc.content.enabled != 0 ||
		opts.ContentMinBytes > 0 || opts.CollectRawLayout || opts.CollectDecodedLayout {
		return
	}
	if (p.subAutoStartMask&^opts.SkipSubMachines&^p.subEOFOnlyMask) != 0 ||
		(p.standaloneAutoMask&^p.cPureDFAMask) != 0 {
		return
	}
	// The native program is immutable during scans. Keep a message-specific
	// mask in the lane, without passing any Go pointer into native storage.
	cgo.use_local_reject = 0
	if mask := opts.ZeroSignalRejectFlags; mask != nil && mask != p.zeroSignalReject {
		cgo.use_local_reject = 1
		for i, word := range mask {
			cgo.local_reject_flags[i] = C.uint64_t(word)
		}
	}
	cgo.try_zerosig = 1
	cgo.zerosig_dec_mode = C.uint8_t(mode & regionDecodeModeMask)
}

func (p *Program) tryUnmarshalC99ZeroSig(sc *Scratch, initCtx ContextFlag, opts *StreamOptions) bool {
	cgo := &sc.cgo.raw
	if cgo.zs.certified == 0 {
		return false
	}
	it := &cgo.zs
	cgo.zs.certified = 0
	if cgo.witness_done != 0 {
		sc.cgoWitnessVal = uint32(it.witness)
		if it.has_decoded != 0 {
			sc.cgoWitnessNormLen = int32(it.norm_len)
		} else {
			sc.cgoWitnessNormLen = 0
		}
		sc.cgoWitnessValid = true
	}
	cgo.witness_done = 0
	cgo.can_fuse_dec = 0
	cgo.dec_fused = 0
	n := int(it.len)

	if dirtyRaw := uint32(it.dirty_raw_flags); dirtyRaw != 0 {
		sc.rawTrack.dirtyFlagWords = dirtyRaw
	}

	st := &sc.Stats
	st.ZeroSignalCertified = true
	st.BehaviorWitness = 0
	sc.witnessReady = false
	m0, m1 := uint64(it.raw_byte_mask[0]), uint64(it.raw_byte_mask[1])
	st.RawByteMask = [4]uint64{m0, m1, 0, 0}
	st.Freq['%'] = uint16(it.pct_count)
	sc.statsDirtyMorph = true

	digits := int(it.raw_digits)
	uppers := int(it.raw_uppers)
	lowers := int(it.raw_lowers)
	alphas := uppers + lowers
	spaces := int(it.raw_spaces)
	qs := int(it.raw_quotes_single)
	qd := int(it.raw_quotes_double)

	st.Digits = digits
	st.Uppers = uppers
	st.Lowers = lowers
	st.Alphas = alphas
	st.Spaces = spaces
	st.Slashes = int(it.raw_slashes)
	st.QuotesSingle = qs
	st.QuotesDouble = qd
	st.Symbols = n - (alphas + digits + spaces)
	st.DistinctSyms = bits.OnesCount64(m0&histSymbols[0]) + bits.OnesCount64(m1&histSymbols[1])
	st.RawMaxBracketNest = int(it.raw_max_nest)
	st.RawBracketImb = int(it.raw_bracket_imb)
	st.LexUnclosedQuote = (qs&1) == 1 || (qd&1) == 1
	st.LexBracketImb = st.RawBracketImb
	st.RawTrim = makeFastTrimStats(
		n, int(it.rt_first_non_ws), int(it.rt_last_non_ws), int(it.rt_trim_spaces),
		byte(it.rt_first_byte), byte(it.rt_last_byte),
	)

	if it.has_decoded != 0 {
		sc.decTrack.ensure(p)
		sc.decTrack.trackKind = TrackDecoded
		sc.decTrack.reset(p.numChains, p.totalStepSlots, initCtx, p, opts.SkipSubMachines)
		sc.decTrack.positions.reset(opts.CollectChainPositions)
		dirtyDec := uint32(it.dirty_dec_flags)
		sc.decTrackClean = dirtyDec == 0
		sc.decTrackProg = p
		if dirtyDec != 0 {
			for m := dirtyDec; m != 0; m &= m - 1 {
				w := bits.TrailingZeros32(m)
				val := uint64(it.dec_flags[w])
				sc.decTrack.flags[w] = val
				sc.decTrack.unfFlags[w] = val
			}
			sc.decTrack.dirtyFlagWords = dirtyDec
		}
		normLen := int(it.norm_len)
		normDigits := int(it.norm_digits)
		normAlphas := int(it.norm_alphas)
		normSpaces := int(it.norm_spaces)
		st.HasDecoded = true
		st.SingleLayerURL = true
		st.QueryPlusDecoded = it.query_plus_decoded != 0
		st.URLDecodedUpper = it.url_decoded_upper != 0
		st.NestedLayers = 1
		st.NormLen = normLen
		st.URLEncBytes = 3 * int(it.pct_count)
		st.NormDigits = normDigits
		st.NormAlphas = normAlphas
		st.NormSlashes = int(it.norm_slashes)
		st.NormSpaces = normSpaces
		st.NormBlanks = normSpaces
		st.NormSymbols = normLen - (normAlphas + normDigits + normSpaces)
		st.NormValidUTF8 = true
		st.NormByteMask = [4]uint64{uint64(it.norm_byte_mask[0]), uint64(it.norm_byte_mask[1]), 0, 0}
		st.NormTrim = makeFastTrimStats(
			normLen, int(it.nt_first_non_ws), int(it.nt_last_non_ws), int(it.nt_trim_spaces),
			byte(it.nt_first_byte), byte(it.nt_last_byte),
		)
		sc.statsDirtyNorm = true
	}
	if !opts.SkipLegacyMaterialize {
		p.materializeLegacyOutputs(sc)
	}
	return true
}
