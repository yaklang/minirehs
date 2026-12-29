//go:build cgo

package ragel

/*
#cgo CFLAGS: -O3 -std=c99 -Wall
#cgo minirehs_scalar_stats CFLAGS: -DRAGEL_SCALAR_STATS
#cgo amd64,!minirehs_no_avx2 CFLAGS: -DRAGEL_ENABLE_AVX2_RAW
#cgo noescape ragel_scan_raw_fast
#cgo nocallback ragel_scan_raw_fast
#cgo noescape ragel_scan_raw_batch8_fast
#cgo nocallback ragel_scan_raw_batch8_fast
#cgo noescape ragel_scan_arena4_cgo
#cgo nocallback ragel_scan_arena4_cgo
#cgo noescape ragel_scan_arena8_cgo
#cgo nocallback ragel_scan_arena8_cgo
#cgo noescape ragel_finish_one_arena_job_cgo
#cgo nocallback ragel_finish_one_arena_job_cgo
#cgo noescape ragel_scan_arena16_cgo
#cgo nocallback ragel_scan_arena16_cgo
#cgo noescape ragel_scan_arena64_cgo
#cgo nocallback ragel_scan_arena64_cgo
#cgo noescape ragel_sd_step_one_and_sketch
#cgo nocallback ragel_sd_step_one_and_sketch
#cgo noescape ragel_sd_finish
#cgo nocallback ragel_sd_finish
#cgo noescape ragel_raw_prefix
#cgo nocallback ragel_raw_prefix
#cgo noescape ragel_ensure_morpheme_fast
#cgo nocallback ragel_ensure_morpheme_fast
#cgo noescape ragel_ensure_spectrum_fast
#cgo nocallback ragel_ensure_spectrum_fast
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
	_ [MaxPercentAliases - C.RAGEL_MAX_PCT_ALIASES]byte
	_ [C.RAGEL_MAX_PCT_ALIASES - MaxPercentAliases]byte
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
	_ [int(guardAtEndOrOffset) - C.RAGEL_GUARD_AT_END_OR_OFFSET]byte
	_ [C.RAGEL_GUARD_AT_END_OR_OFFSET - int(guardAtEndOrOffset)]byte
	_ [int(dfaEffPark) - C.RAGEL_DFA_EFF_PARK]byte
	_ [C.RAGEL_DFA_EFF_PARK - int(dfaEffPark)]byte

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
	return len(b.actions) == 0 && !b.edge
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
	var impureEOFDFAMask uint64
	eofAllPure := true
	for si := range p.standaloneDFAs {
		dfa := &p.standaloneDFAs[si]
		if len(dfa.trans) == 0 || int(dfa.id) >= C.RAGEL_MAX_PRODS {
			if len(dfa.eofStart) > 0 {
				if int(dfa.id) < 64 {
					impureEOFDFAMask |= uint64(1) << dfa.id
				} else {
					eofAllPure = false
				}
			}
			continue
		}
		allPure := true
		cEffTab := make([]C.ragel_c_dfa_trans_eff, len(dfa.effTable))
		for ei := range dfa.effTable {
			ed := &dfa.effTable[ei]
			for k := ed.effStart; k < ed.effEnd; k++ {
				op := dfa.effects[k].op
				if op > dfaEffSetRegMax && op != dfaEffPark {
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
			if len(dfa.eofStart) > 0 {
				impureEOFDFAMask |= uint64(1) << dfa.id
			}
			continue
		}
		eofPure := true
		for s := range dfa.eofStart {
			for k := dfa.eofStart[s]; k < dfa.eofEnd[s]; k++ {
				if dfa.effects[k].op > dfaEffSetRegMax {
					eofPure = false
					break
				}
			}
			if !eofPure {
				break
			}
		}
		if len(dfa.eofStart) > 0 && !eofPure {
			impureEOFDFAMask |= uint64(1) << dfa.id
		}
		var cEffs []C.ragel_c_dfa_eff
		if len(dfa.effects) > 0 {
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
			pureDFAMask |= uint64(1) << dfa.id
			if len(dfa.eofStart) > 0 && eofPure {
				if C.ragel_c_prog_set_dfa_eof(
					cp, 0, C.uint32_t(dfa.id),
					(*C.uint32_t)(unsafe.Pointer(&dfa.eofStart[0])),
					(*C.uint32_t)(unsafe.Pointer(&dfa.eofEnd[0])),
					C.uint32_t(len(dfa.eofStart)),
				) != 0 {
					impureEOFDFAMask |= uint64(1) << dfa.id
				}
			}
		} else if len(dfa.eofStart) > 0 {
			impureEOFDFAMask |= uint64(1) << dfa.id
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
				cb.has_action = boolToU8(len(b.actions) > 0 || b.edge)
				cb.capture_end = C.uint8_t(b.captureEnd)
				cb.capture_count = C.uint8_t(b.captureCount)
				cb.capture_cap = C.uint8_t(b.captureCap)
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
		roots, limits := cm.starterRoots, cm.starterLimits
		front := cm.starterUnion
		cp.starter_base = C.uint8_t(len(cm.starterProbes))
		cp.starter_depth = probeRowsPerPattern
		probes := make([][256]byte, 0, len(cm.starterProbes)+len(cm.starterShared))
		probes = append(probes, cm.starterProbes...)
		probes = append(probes, cm.starterShared...)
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
				case ent.viewFork:
					// The source and the derived spelling share the parent AC
					// state up to this uncommitted byte.
					co.kind = C.RAGEL_AC_YIELD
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
				skip_sub:    C.uint8_t(e.skipSub),
				flag:        C.uint16_t(e.flag),
				max_len:     C.int32_t(e.maxLen),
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
		if pr.hasEOF && len(pr.eofStart) > 0 {
			prodEOFPure := true
			for s := range pr.eofStart {
				for k := pr.eofStart[s]; k < pr.eofEnd[s]; k++ {
					if pr.effects[k].op > dfaEffSetRegMax {
						prodEOFPure = false
						break
					}
				}
				if !prodEOFPure {
					break
				}
			}
			if !prodEOFPure || C.ragel_c_prog_set_dfa_eof(
				cp, 1, C.uint32_t(pi),
				(*C.uint32_t)(unsafe.Pointer(&pr.eofStart[0])),
				(*C.uint32_t)(unsafe.Pointer(&pr.eofEnd[0])),
				C.uint32_t(len(pr.eofStart)),
			) != 0 {
				eofAllPure = false
			}
		}
	}

	if ok {
		var exactPtr, suffixPtr *C.uint16_t
		if len(cm.exactFlagMap) > 0 {
			exactPtr = (*C.uint16_t)(unsafe.Pointer(&cm.exactFlagMap[0]))
		}
		if len(cm.suffixFlagMap) > 0 {
			suffixPtr = (*C.uint16_t)(unsafe.Pointer(&cm.suffixFlagMap[0]))
		}
		if len(cm.exactFlagMap) > C.RAGEL_PENDING_WORDS*64 || len(cm.suffixFlagMap) > C.RAGEL_PENDING_WORDS*64 {
			eofAllPure = false
		}
		C.ragel_c_prog_set_eof_tables(
			cp, boolToU8(eofAllPure), C.uint64_t(impureEOFDFAMask),
			exactPtr, C.uint32_t(len(cm.exactFlagMap)),
			suffixPtr, C.uint32_t(len(cm.suffixFlagMap)),
		)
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

	if t := p.prefixTally; t != nil {
		for i, d := range t.delta {
			cp.prefix_delta[i] = C.uint64_t(d)
			cp.prefix_limit[i] = C.uint16_t(t.limit[i])
		}
	}
	if sp := p.splitPrefixes; sp != nil {
		if sp.count > 0 {
			cp.split_prefix_len_mask = C.uint32_t(sp.lenMask)
			cp.split_prefix_count = C.uint8_t(sp.count)
			for i := uint8(0); i < sp.count; i++ {
				for j := 0; j < 16; j++ {
					cp.split_prefixes[i][j] = C.uint8_t(sp.words[i][j])
				}
			}
		}
		if sp.b64PfxLen == 3 {
			cp.b64_pfx_len = 3
			cp.b64_pfx[0] = C.uint8_t(sp.b64Pfx[0])
			cp.b64_pfx[1] = C.uint8_t(sp.b64Pfx[1])
			cp.b64_pfx[2] = C.uint8_t(sp.b64Pfx[2])
		}
		if sp.pctAliases.count > 0 {
			cp.pct_alias_count = C.uint8_t(sp.pctAliases.count)
			for i := uint8(0); i < sp.pctAliases.count; i++ {
				a := sp.pctAliases.entries[i]
				cp.pct_aliases[i] = C.ragel_c_pct_alias{
					p1:     [2]C.uint8_t{C.uint8_t(a.p1[0]), C.uint8_t(a.p1[1])},
					p2:     [2]C.uint8_t{C.uint8_t(a.p2[0]), C.uint8_t(a.p2[1])},
					out:    C.uint8_t(a.out),
					p1_hex: boolToU8(a.p1Hex),
				}
			}
		}
	}
	C.ragel_c_prog_finalize(cp)
	p.cProg = unsafe.Pointer(cp)
	runtime.SetFinalizer(p, (*Program).freeC99Fast)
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
		sd.url_has_upper != 0 || sd.s0_non_url != 0 || sd.single_layer_url != 0 || sd.q1_len != 0
	sd.prefix_program = 0
	if p.prefixTally != nil {
		sd.prefix_program = C.uintptr_t(uintptr(p.cProg))
	}
	sd.split_program = 0
	if p.splitPrefixes != nil && (p.splitPrefixes.count > 0 || p.splitPrefixes.pctAliases.count > 0) {
		sd.split_program = C.uintptr_t(uintptr(p.cProg))
	}
	sd.prefix_sum, sd.prefix_stop = 0, 0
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
	sd.s0_strip_delim_split = 0
	sd.s0_strip_doubled_bs = 0
	sd.s0_strip_empty_quotes = 0
	sd.s0_strip_esc_braces = 0
	sd.raw_decode_flags = 0
	sd.norm_decode_flags = 0
	if !wasForked && sd.norm_valid_utf8 == 1 {
		return
	}
	sd.forked = 0
	sd.q1_len = 0
	sd.q1_nul_count = 0
	sd.q1_byte_mask = [4]C.uint64_t{}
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
	sd.confusable_seq_hits = 0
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
			sd.q1_byte_mask[lower>>6] |= C.uint64_t(1) << (lower & 63)
			sd.q1_len++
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
	sc.Stats.RawDecodeFlags = DecodeFlags(sd.raw_decode_flags & C.RAGEL_DEC_FLAG_PUBLIC_MASK)
	if sd.finished != 0 && sd.forked == 0 && sd.used_query_plus == 0 {
		sc.Stats.NormDecodeFlags = 0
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
	sc.Stats.RawDecodeFlags = DecodeFlags(sd.raw_decode_flags & C.RAGEL_DEC_FLAG_PUBLIC_MASK)
	sc.Stats.NormDecodeFlags = DecodeFlags(sd.norm_decode_flags & C.RAGEL_DEC_FLAG_PUBLIC_MASK)
	sc.Stats.URLEncBytes = int(sd.url_enc_bytes)
	sc.Stats.QueryPlusDecoded = sd.used_query_plus != 0
	sc.Stats.HTMLEntCount = int(sd.html_ent_count)
	sc.Stats.HexUniEsc = int(sd.hex_uni_esc)
	sc.Stats.JSONASCIIEscapes = int(sd.json_ascii_escapes)
	sc.Stats.HTMLNumericASCII = int(sd.html_numeric_ascii)
	sc.Stats.EvasionUnicodeHits = int(sd.confusable_seq_hits)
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
		sc.Stats.NormPrefix = unpackPrefix(uint64(sd.prefix_sum))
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
			maxWSRun:        int(sd.nt_max_ws_run),
			indentedLines:   int(sd.nt_indented_lines),
		}
		sc.Stats.NormTrim = ta.finish(normOut)
		if normOut >= 256 {
			sc.Stats.NormTrim.LeadIdent64 = hasLeadIdent64(sc.normBuf[:normOut])
		}
		sc.Stats.NormMaxWSRun = int(sd.nt_max_ws_run)
		sc.Stats.NormIndentedLines = int(sd.nt_indented_lines)
		sc.Stats.Q1Changed = true
		sc.Stats.Q1Len = int(sd.q1_len)
		sc.Stats.Q1NulCount = int(sd.q1_nul_count)
		sc.Stats.Q1ByteMask = *cgoMask(&sd.q1_byte_mask)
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
		sc.Stats.NormMaxWSRun = 0
		sc.Stats.NormIndentedLines = 0
		sc.Stats.NormValidUTF8 = true
		sc.Stats.Q1Changed = false
		sc.Stats.Q1Len = 0
		sc.Stats.Q1NulCount = 0
		sc.Stats.Q1ByteMask = [4]uint64{}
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
	st.skip_sub_mask = C.uint64_t(tr.skipSubMask)
	st.lexer_mode = boolToU8(tr.lexer.limit != 0 && (tr.grammar.reduce != nil || tr.grammar.lexReduce != nil || tr.grammar.opts.Vocabulary != nil))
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
	masks := c99AutoMasks{prod: tr.activeProdMask, dfa: tr.activeDFAMask}
	resetInitialSets(st, len(tr.prodStates), masks.dfa, tr.dfaEnteredMask)
	return masks
}

func resetInitialSets(st *C.ragel_c_scan_state, products int, dfa, entered uint64) {
	clear(st.prod_states[:products])
	st.active_dfa_mask = C.uint64_t(dfa)
	st.dfa_entered_mask = C.uint64_t(entered)
	st.new_dfa_mask = 0
	if dfa|entered != 0 {
		clear(st.dfa_states[:])
	}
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
	// Marshal every product state, including products that retired or parked
	// during a Go step, so native EOF effects never observe stale C99 states.
	for pi, ps := range tr.prodStates {
		st.prod_states[pi] = C.uint16_t(ps)
	}
	preDFAMask := tr.activeDFAMask
	st.active_dfa_mask = C.uint64_t(preDFAMask)
	st.dfa_entered_mask = C.uint64_t(tr.dfaEnteredMask)
	st.new_dfa_mask = 0
	st.eof_done = 0
	for dm := preDFAMask | tr.dfaEnteredMask; dm != 0; {
		id := bits.TrailingZeros64(dm)
		dm &= dm - 1
		st.dfa_states[id] = C.uint16_t(tr.dfaStates[id])
	}
	return c99AutoMasks{prod: preProdMask, dfa: preDFAMask}
}

// Even a clean EOF exposes the final DFA states to observers and TrackDFAState.
func unmarshalC99TrackResults(st *C.ragel_c_scan_state, tr *trackRuntime, pre c99AutoMasks, skipStates bool) {
	// EOF-only subscriptions use the terminal AC row even when no
	// ongoing runner or DFA states are required after this batch.
	tr.acState = int(st.ac_state)
	tr.ctx = ContextFlag(st.ctx)
	tr.dirtyFlagWords = uint32(st.dirty_flag_words)
	tr.dirtySlotMask[0] = uint64(st.dirty_slot_mask[0])
	tr.dirtySlotMask[1] = uint64(st.dirty_slot_mask[1])
	tr.dirtyRegMask[0] = uint64(st.dirty_reg_mask[0])
	tr.dirtyRegMask[1] = uint64(st.dirty_reg_mask[1])
	entered := uint64(st.new_dfa_mask)
	tr.dfaEnteredMask |= entered
	if skipStates {
		return
	}
	for pm := pre.prod; pm != 0; {
		pi := bits.TrailingZeros64(pm)
		pm &= pm - 1
		tr.prodStates[pi] = uint16(st.prod_states[pi])
	}
	for dm := pre.dfa | entered; dm != 0; {
		id := bits.TrailingZeros64(dm)
		dm &= dm - 1
		tr.dfaStates[id] = DFAState(st.dfa_states[id])
	}
}

func marshalTrackAutomatonOut(st *C.ragel_c_scan_state, tr *trackRuntime, pre c99AutoMasks, complete bool) {
	unmarshalC99TrackResults(st, tr, pre, false)
	tr.totalFenceToggles = uint16(st.total_fence_toggles)
	tr.hasPendingTrim = st.has_pending_trim != 0
	tr.dirtyCatMask = uint16(st.dirty_cat_mask)
	tr.dirtyBigramRow = uint16(st.dirty_bigram_row)
	tr.dirtyChainMask = *cgoMask(&st.dirty_chain_mask)
	if st.eof_done != 0 {
		tr.c99EOFDone = true
		if complete {
			tr.runners = tr.runners[:0]
			tr.activeProdMask = uint64(st.active_prod_mask)
			tr.activeDFAMask = uint64(st.active_dfa_mask)
			return
		}
	}
	n := int(st.num_runners)
	if n != 0 {
		src := (*[c99RunnerCapacity]glushkovRunner)(unsafe.Pointer(&st.runners))
		tr.reserveRunners(n)
		tr.runners = tr.runners[:n]
		copy(tr.runners, src[:n])
	} else {
		tr.runners = tr.runners[:0]
	}
	tr.hasPrevCat = st.has_prev_cat != 0
	tr.prevCat = CategoryID(st.prev_cat)
	tr.prevCatFrom = int32(st.prev_cat_from)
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
	tr.activeDFAMask = uint64(st.active_dfa_mask)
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
	return tr.consumeSyntax(sc, data)
}

func (tr *trackRuntime) consumeSyntax(sc *Scratch, trackBuf []byte) bool {
	b := &sc.cgo.raw
	var batch []byte
	if b.field_count != 0 {
		batch = unsafe.Slice((*byte)(unsafe.Pointer(&b.field_bytes[0])), int(b.field_count))
	}
	needFieldBytes := tr.fieldLex.mode != FieldIdentity && (tr.grammar.lexReduce != nil || tr.grammar.reduce != nil || tr.grammar.opts.Vocabulary != nil)
	if tr.fieldLex.profile != 0 && len(batch) != 0 {
		for _, x := range batch {
			tr.grammar.profile.push(x)
		}
	}
	items := (*[C.RAGEL_SYNTAX_BATCH]syntaxToken)(unsafe.Pointer(&b.events[0]))
	for _, t := range items[:b.token_count] {
		switch t.from >> 30 {
		case 0:
			tr.grammar.setTokenFromBuf(t, trackBuf)
			tr.grammar.token(t)
		case 1:
			tr.grammar.forkField()
		case 2:
			t.from &^= 1 << 31
			dst := tr.grammar.fieldTarget()
			if needFieldBytes {
				dst.setTokenFromBatch(t, batch)
			}
			dst.token(t)
		case 3:
			tr.grammar.field.view.edit(t.to, uint8(t.key>>8), uint8(t.key))
		}
	}
	if len(batch) != 0 {
		if needFieldBytes {
			dst := tr.grammar.fieldTarget()
			dst.pushBatchBytes(batch)
			if dst != tr.grammar {
				tr.grammar.pushBatchBytes(batch)
			}
		}
		clear(b.field_bytes[:b.field_count])
		b.field_count = 0
	}
	// A later field without a lexer skips native queue initialization.
	// Retire this batch here so it cannot block that field's clean EOF.
	yield := b.syntax_yield != 0
	b.token_count, b.syntax_yield = 0, 0
	return yield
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
	yield := tr.lexer.limit != 0 && tr.consumeSyntax(sc, trackBuf)
	if newCur == cur {
		return cur, false
	}
	marshalTrackAutomatonOut(st, tr, preProdMask, newCur == len(trackBuf))
	return newCur, yield
}

const is64BitInt = unsafe.Sizeof(int(0)) == 8

// A native launch snapshots only the pointer-free fixed prefix. The
// variable product/runner sets stay on the lane. No input, lexer, key
// receiver or decoder storage ever belongs to the compiled plan.
type rawStartPrefix [unsafe.Offsetof(C.ragel_c_scan_state{}.prod_states)]byte
type nativeRegionStart struct {
	prefix     rawStartPrefix
	masks      c99AutoMasks
	dfaEntered uint64
}

func (p *Program) compileNativeStart(o *StreamOptions, k *regionKernel) *nativeRegionStart {
	if !is64BitInt {
		return nil
	}
	// Use the ordinary initial marshaller once, without constructing
	// per-track arenas, starting observers, or invoking any user code.
	var sc Scratch
	sc.rawTrack.trackKind = TrackRaw
	sc.rawTrack.resetCore(0, 0, 0, p)
	if o.EnableBase64Peek {
		pfx, pfxLen := p.b64PriorityPrefix()
		sc.b64State.resetWithPrefix(pfx, pfxLen)
	}
	lv := scanLoopVars{prevRole: -1, nextWinEnd: -1, winStep: 12, collectMorph: o.CollectMorphology, needQB: o.CollectMorphology || k.needQB}
	lv.rawTrimAcc.reset()
	seed := new(nativeRegionStart)
	seed.masks = p.marshalC99RawIn(&sc, 0, o, &lv, true)
	seed.dfaEntered = sc.rawTrack.dfaEnteredMask
	seed.prefix = *(*rawStartPrefix)(unsafe.Pointer(&sc.cgo.raw.st))
	return seed
}

func setRawLimits(st *C.ragel_c_scan_state, tr *trackRuntime, startI int, lv *scanLoopVars) {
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
}

func setRawSketchMode(st *C.ragel_c_scan_state, sc *Scratch) {
	st.prefer_norm_sketch = boolToU8(sc.preferNormSketch)
	st.defer_raw_sketch = boolToU8(sc.rawSketchKeys != nil)
	if sc.packedRawKeys {
		st.defer_raw_sketch = 2
	}
	st.defer_norm_sketch = boolToU8(sc.rawSketchKeys != nil && sc.normKeyOwner != nil)
}

// launch is only for a fresh lane. A reducer can yield at offset
// zero, so a resumed scan must always use the full marshaller.
func (seed *nativeRegionStart) launch(sc *Scratch, lv *scanLoopVars) c99AutoMasks {
	st, tr := &sc.cgo.raw.st, &sc.rawTrack
	*(*rawStartPrefix)(unsafe.Pointer(st)) = seed.prefix
	sc.cgo.raw.narrow.done = 0
	sc.cgo.raw.sd.raw_decode_flags = 0
	sc.cgo.raw.sd.norm_decode_flags = 0
	setRawLimits(st, tr, 0, lv)
	setC99Track(st, tr)
	st.ctx = C.uint16_t(tr.ctx)
	st.min_win_entropy = C.double(sc.Stats.MinWinEntropy)
	st.enable_morpheme = boolToU8(lv.enableMorpheme)
	if sc.spectrumPending&specWantSketch != 0 {
		st.enable_sketch12 = 0
	} else if sc.rawSketchKeys != nil || sc.preferNormSketch {
		setRawSketchMode(st, sc)
	}
	resetInitialSets(st, len(tr.prodStates), seed.masks.dfa, seed.dfaEntered)
	return seed.masks
}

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
	if startI == 0 {
		sc.cgo.raw.narrow.done = 0
		sc.cgo.raw.sd.raw_decode_flags = 0
		sc.cgo.raw.sd.norm_decode_flags = 0
	}
	st.pos = C.int32_t(startI)
	setRawLimits(st, tr, startI, lv)
	st.enable_syntax = boolToU8(opts.EnableSyntaxWindow)
	st.track_only = 0
	st.collect_morph = boolToU8(lv.collectMorph)
	st.has_role_lut = boolToU8(opts.RoleLUT != nil)
	st.need_quote_bracket = boolToU8(lv.needQB)
	st.enable_sketch12 = boolToU8(opts.EnableSketch12 && sc.spectrumPending&specWantSketch == 0)
	st.enable_b64 = boolToU8(opts.EnableBase64Peek)
	st.enable_inline_decode = boolToU8(opts.EnableInlineDecode)
	st.enable_morpheme = boolToU8(lv.enableMorpheme)
	st.morpheme_done = 0
	st.eof_done = 0

	st.has_win_entropy = boolToU8(sc.Stats.HasWinEntropy)
	st.min_win_entropy = C.double(sc.Stats.MinWinEntropy)
	st.max_win_entropy = C.double(sc.Stats.MaxWinEntropy)

	if opts.EnableSketch12 && sc.spectrumPending&specWantSketch == 0 {
		setRawSketchMode(st, sc)
	}
	if fresh {
		st.first_non_ws = C.int32_t(lv.rawTrimAcc.firstNonWS)
		st.last_non_ws = C.int32_t(lv.rawTrimAcc.lastNonWS)
		st.prev_role = C.int32_t(lv.prevRole)
		st.b64_pfx_start = C.int32_t(sc.b64State.pfxStart)
		st.b64_pfx_end = C.int32_t(sc.b64State.pfxEnd)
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
	st.ws_run = C.int32_t(lv.rawTrimAcc.curWSRun)
	st.max_ws_run = C.int32_t(lv.rawTrimAcc.maxWSRun)
	st.indented_lines = C.int32_t(lv.rawTrimAcc.indentedLines)
	st.line_state = C.uint8_t(lv.rawTrimAcc.lineState)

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

	if opts.EnableSketch12 && sc.spectrumPending&specWantSketch == 0 {
		st.sketch.cnt = C.int32_t(sc.rawSketch.cnt)
		st.sketch.b0 = C.uint8_t(sc.rawSketch.b0)
		st.sketch.b1 = C.uint8_t(sc.rawSketch.b1)
		st.sketch.g3 = C.uint64_t(sc.rawSketch.g3)
		*cgoSketch(&st.sketch.acc) = sc.rawSketch.acc
	}

	if opts.EnableBase64Peek {
		st.b64_pfx_pos = C.int32_t(sc.b64State.pfxPos)
		st.b64_pfx_start = C.int32_t(sc.b64State.pfxStart)
		st.b64_pfx_end = C.int32_t(sc.b64State.pfxEnd)
		st.b64_pfx_matched = boolToU8(sc.b64State.pfxMatched)
		st.b64_pfx_active = boolToU8(sc.b64State.pfxActive)
		st.b64_pfx_in_fence = boolToU8(sc.b64State.pfxInFence)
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
		sc.cgo.raw.dec_fused = 0
		sc.cgo.raw.can_fuse_dec = 0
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

	complete := newI == lv.n
	if opts.EnableSyntaxWindow {
		lv.syntax.prev = uint64(st.syntax_prev)
		lv.syntax.cur = uint64(st.syntax_cur)
		lv.syntax.best = uint64(st.syntax_best)
		lv.syntax.end = int(st.syntax_end)
	}
	lv.decSketchCur = int(st.dec_sketch_cursor)
	unmarshalRawTrim(st, lv)
	lv.utf8State = byte(st.utf8_state)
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
	lv.prevRole = int(st.prev_role)
	lv.caseFlips = int(st.case_flips)
	lv.alphaAdj = int(st.alpha_adj)
	if !complete {
		lv.nextWinEnd = int(st.next_win_end)
		lv.prevCase = byte(st.prev_case)
		sc.curQuoteByte = byte(st.cur_quote_byte)
		sc.curBracketDepth = int(st.cur_bracket_depth)
	}

	sc.Stats.HasWinEntropy = st.has_win_entropy != 0
	sc.Stats.MinWinEntropy = float64(st.min_win_entropy)
	sc.Stats.MaxWinEntropy = float64(st.max_win_entropy)
	sc.Stats.RawByteMask = *cgoMask(&st.raw_byte_mask)

	if opts.EnableSketch12 && sc.spectrumPending&specWantSketch == 0 {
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
		if st.b64_cur_start >= 0 || st.b64_best_to > st.b64_best_from || st.b64_pfx_end > st.b64_pfx_start || st.b64_pfx_matched != 0 || newI < lv.n {
			sc.b64State.pfxPos = int(st.b64_pfx_pos)
			sc.b64State.pfxStart = int(st.b64_pfx_start)
			sc.b64State.pfxEnd = int(st.b64_pfx_end)
			sc.b64State.pfxMatched = st.b64_pfx_matched != 0
			sc.b64State.pfxActive = st.b64_pfx_active != 0
			sc.b64State.pfxInFence = st.b64_pfx_in_fence != 0
			sc.b64State.curStart = int(st.b64_cur_start)
			sc.b64State.curPad = int(st.b64_cur_pad)
			sc.b64State.curInFence = st.b64_cur_in_fence != 0
			sc.b64State.bestFrom = int(st.b64_best_from)
			sc.b64State.bestTo = int(st.b64_best_to)
			sc.b64State.bestInFence = st.b64_best_in_fence != 0
		}
	}

	if (lv.enableMorpheme || opts.EnableMorpheme) && st.morpheme_done != 0 {
		sc.Morpheme = *(*MorphemeSummary)(unsafe.Pointer(&sc.cgo.raw.morph))
		sc.morphemeDirty = true
	}
	if nw := &sc.cgo.raw.narrow; newI == lv.n && nw.done != 0 {
		sc.cgoNarrowDone = true
		if nw.count > 0 {
			sc.rawTrack.narrowDirty = true
			out := &sc.Stats.Narrowing
			out.Count = int(nw.count)
			out.NulCount = int(nw.nul_count)
			out.CRLFCount = int(nw.crlf_count)
			out.OpCount = int(nw.op_count)
			out.FirstOffset = int(nw.first_off)
			out.LastOffset = int(nw.last_off)
			out.WindowMask = *cgoMask(&nw.win_mask)
			if wl := int(nw.win_len); wl > 0 {
				wb := unsafe.Slice((*byte)(unsafe.Pointer(&nw.win_buf[0])), wl)
				hb := unsafe.Slice((*byte)(unsafe.Pointer(&nw.hi_buf[0])), wl)
				evalNarrowWindows(wb, hb, opts.NarrowingText, opts.NarrowingMask, out)
			}
		}
	}
	if sc.cgo.raw.dec_fused != 0 {
		sc.decTrackPristine = false
		sc.cgo.raw.dec_fused = 0
		sc.cgo.raw.can_fuse_dec = 0
		newDecCur := int(sc.cgo.raw.dec_st.pos)
		if !lv.decTrackReady {
			sc.decTrackClean = false
			sc.decTrack.resetSubs(p, opts.SkipSubMachines)
			lv.decTrackReady = true
			if newDecCur > 0 {
				marshalTrackAutomatonOut(&sc.cgo.raw.dec_st, sc.decTrack.trackRuntime, c99AutoMasks{
					prod: uint64(sc.cgo.raw.dec_prod_mask),
					dfa:  uint64(sc.cgo.raw.dec_dfa_mask),
				}, sc.cgo.raw.dec_st.eof_done != 0)
				lv.decTrackCur = newDecCur
			}
		} else if newDecCur > lv.decTrackCur {
			marshalTrackAutomatonOut(&sc.cgo.raw.dec_st, sc.decTrack.trackRuntime, lv.preDecMask, sc.cgo.raw.dec_st.eof_done != 0)
			lv.decTrackCur = newDecCur
		}
	}
	marshalTrackAutomatonOut(st, &sc.rawTrack, preProdMask, complete)
	return newI
}

func (p *Program) finishArenaCleanC99(data []byte, opts *StreamOptions, sc *Scratch, lv *scanLoopVars) bool {
	cgo := &sc.cgo.raw
	mode := cgo.arena_clean_eof
	if mode == 0 || !lv.collectMorph || opts.EnableZeroSignalFast ||
		!opts.SkipLegacyMaterialize || len(p.windows[TrackRaw]) != 0 ||
		sc.rawSketchKeys != nil || sc.preferNormSketch || lv.enableMorpheme ||
		p.numChains > DirtyChainWords*64 {
		return false
	}
	st := &cgo.st
	n := lv.n
	pfx := opts.EnableBase64Peek && (st.b64_pfx_matched != 0 ||
		(st.b64_pfx_active != 0 && st.b64_pfx_end-st.b64_pfx_start >= 12))
	b64Run := opts.EnableBase64Peek && (st.b64_best_to-st.b64_best_from >= 16 ||
		(st.b64_cur_start >= 0 && n-int(st.b64_cur_start) >= 16))
	hasUpper := uint64(st.raw_byte_mask[1])&(uint64(0x3ffffff)<<('A'-64)) != 0
	// Reject possible extra tracks before committing either fused result.
	if mode == 2 && (!opts.EnableInlineDecode || opts.CollectDecodedLayout ||
		len(p.windows[TrackDecoded]) != 0 || sc.decTrack.trackRuntime == nil ||
		(sc.decTrack.grammar != nil && sc.decTrack.grammar.opts.Languages != 0) ||
		pfx || (hasUpper && b64Run)) {
		return false
	}
	sc.Stats.RawByteMask = *cgoMask(&st.raw_byte_mask)
	sc.finishHistogram(n)
	if st.has_win_entropy != 0 {
		sc.Stats.HasWinEntropy = true
		sc.Stats.MinWinEntropy = float64(st.min_win_entropy)
		sc.Stats.MaxWinEntropy = float64(st.max_win_entropy)
	}
	eagerSketch := opts.EnableSketch12 && sc.spectrumPending&specWantSketch == 0
	if eagerSketch {
		sc.rawSketch.cnt = int(st.sketch.cnt)
		sc.rawSketch.b0 = byte(st.sketch.b0)
		sc.rawSketch.b1 = byte(st.sketch.b1)
		sc.rawSketch.g3 = uint64(st.sketch.g3)
		sc.rawSketch.acc = *cgoSketch(&st.sketch.acc)
		sc.rawSketch.finish(&sc.Stats.RawSketch12)
	}
	ta := trimAccum{
		firstNonWS:      int(st.first_non_ws),
		lastNonWS:       int(st.last_non_ws),
		firstByte:       byte(st.first_byte),
		lastByte:        byte(st.last_byte),
		blanksSeen:      int(st.blanks_seen),
		blanksCommitted: int(st.blanks_committed),
		nlSeen:          int(st.nl_seen),
		nlCommitted:     int(st.nl_committed),
		maxWSRun:        int(st.max_ws_run),
		indentedLines:   int(st.indented_lines),
		lineState:       byte(st.line_state),
	}
	sc.Stats.RawTrim = ta.finish(n)
	if n >= 256 {
		sc.Stats.RawTrim.LeadIdent64 = hasLeadIdent64(data)
	}
	sc.Stats.RawMaxWSRun = int(st.max_ws_run)
	sc.Stats.RawIndentedLines = int(st.indented_lines)
	if opts.EnableSyntaxWindow {
		acc := syntaxWindowAccum{
			prev: uint64(st.syntax_prev),
			cur:  uint64(st.syntax_cur),
			best: uint64(st.syntax_best),
			end:  int(st.syntax_end),
		}
		sc.Stats.SyntaxWindow = acc.finish(n)
	}
	sc.Stats.RepeatAdj = int(st.repeat_adj)
	sc.Stats.PeriodicAdj = int(st.periodic_adj)
	lv.prevRole = int(st.prev_role)
	sc.Stats.TokenSwitches = int(st.token_switches)
	sc.Stats.CaseFlips = int(st.case_flips)
	sc.Stats.AlphaAdj = int(st.alpha_adj)
	sc.Stats.RawMaxBracketNest = int(st.raw_max_nest)
	sc.Stats.ValidUTF8 = st.utf8_state == 0
	sc.longestASCII = max(int(st.longest_ascii), n-int(st.ascii_start))
	sc.Stats.RawBracketImb = int(st.bracket_imb) + int(st.round_depth) + int(st.sq_depth) + int(st.curly_depth)
	sc.Stats.LexUnclosedQuote = (sc.Stats.QuotesSingle&1) == 1 || (sc.Stats.QuotesDouble&1) == 1 || (sc.Stats.QuotesTick&1) == 1
	sc.Stats.LexBracketImb = sc.Stats.RawBracketImb
	sc.Stats.HasFences = (lv.initCtx & CtxCodeFenceMask) != 0
	sc.Stats.RawDecodeFlags = DecodeFlags(cgo.sd.raw_decode_flags & C.RAGEL_DEC_FLAG_PUBLIC_MASK)
	sc.Stats.NormDecodeFlags = 0
	sc.cgoNarrowDone = true
	if !is64BitInt && opts.RoleLUT != nil {
		for k := 0; k < 6; k++ {
			sc.Stats.HeadRoles[k] = int(cgo.roles48[k])
			sc.Stats.TailRoles[k] = int(cgo.roles48[6+k])
		}
		for k := 0; k < 36; k++ {
			sc.Stats.Trans[k] = int(cgo.roles48[12+k])
		}
	}
	sc.rawTrackClean = p.finishArenaTrackC99(sc, &sc.rawTrack, st, data, data)
	if !sc.rawTrackClean && (sc.rawTrack.ctx&CtxCodeFenceMask) != 0 {
		sc.Stats.HasFences = true
	}
	if mode == 2 {
		sc.decTrackPristine = false
		cgo.dec_fused, cgo.can_fuse_dec = 0, 0
		// Native EOF already drained the decoder, including any eager sketch.
		p.finishC99Decoder(sc, eagerSketch, &lv.decSketchCur, &lv.decSketchReady)
		if eagerSketch {
			sc.decSketch.finish(&sc.Stats.NormSketch12)
			sc.statsDirtyNormSketch = true
		}
		dtr := sc.decTrack.trackRuntime
		autoDecSubs := p.subAutoStartMask &^ opts.SkipSubMachines
		liveDecAuto := autoDecSubs &^ p.subEOFOnlyMask
		if dtr.subAccessMask != 0 || dtr.subEnteredMask != autoDecSubs || dtr.activeSubMask != liveDecAuto ||
			dtr.freshSubs != autoDecSubs {
			dtr.activateSubs(autoDecSubs, liveDecAuto)
		}
		normView := sc.normBuf[:sc.Stats.NormLen]
		sc.decTrackClean = p.finishArenaTrackC99(sc, dtr, &cgo.dec_st, data, normView)
		if !sc.decTrackClean && (dtr.ctx&CtxCodeFenceMask) != 0 {
			sc.Stats.HasFences = true
		}
	} else if pfx || (sc.Stats.Uppers > 0 && b64Run) {
		sc.b64State.pfxPos = int(st.b64_pfx_pos)
		sc.b64State.pfxStart = int(st.b64_pfx_start)
		sc.b64State.pfxEnd = int(st.b64_pfx_end)
		sc.b64State.pfxMatched = st.b64_pfx_matched != 0
		sc.b64State.pfxActive = st.b64_pfx_active != 0
		sc.b64State.pfxInFence = st.b64_pfx_in_fence != 0
		sc.b64State.curStart = int(st.b64_cur_start)
		sc.b64State.curPad = int(st.b64_cur_pad)
		sc.b64State.curInFence = st.b64_cur_in_fence != 0
		sc.b64State.bestFrom = int(st.b64_best_from)
		sc.b64State.bestTo = int(st.b64_best_to)
		sc.b64State.bestInFence = st.b64_best_in_fence != 0
		lv.batchStarted = true
		p.prepareB64Stage(data, opts, sc, lv)
		if sc.Stats.B64Len > 0 {
			sc.rawTrackClean = false
		}
	}
	return true
}

// A native EOF can reuse the track if no Go observer survives both filters.
func (p *Program) finishArenaTrackC99(sc *Scratch, tr *trackRuntime, st *C.ragel_c_scan_state, raw, trackBuf []byte) bool {
	tr.c99EOFDone = true
	unmarshalC99TrackResults(st, tr, c99AutoMasks{prod: tr.activeProdMask, dfa: tr.activeDFAMask}, sc.regionOutputsOnly && p.machines[0].onEOF == nil)
	tr.activeProdMask = uint64(st.active_prod_mask)
	tr.activeDFAMask = uint64(st.active_dfa_mask)
	if p.machines[0].onEOF != nil {
		p.finalizeTrackEOF(sc, tr, tr.trackKind, raw, trackBuf)
		return false
	}
	n := len(trackBuf)
	sm := (tr.subEnteredMask &^ p.subNoEOFMask) &^ (sc.roleSkipSubs & p.subEOFOnlyMask)
	if sc.regionLane && sc.lazyEOFSubs != 0 {
		tr.lazyEOFPending = sm & sc.lazyEOFSubs
		sm &^= tr.lazyEOFPending
	}
	if sm&p.subEOFGuardMask != 0 {
		sm = p.filterGuardedSubs(sc, tr, tr.trackKind, n, sm)
	}
	if sm == 0 {
		return true
	}
	sc.actx = ActionCtx{
		sc: sc, tr: tr, trackKind: tr.trackKind, raw: raw, trackBuf: trackBuf,
		mFrom: n, mTo: n, rawFrom: len(raw), rawTo: len(raw),
	}
	if sc.regionLane && p.regionEOF != nil {
		sm &= p.regionEOF(&sc.actx, sm, tr.subAccessMask) | ^p.subEOFOnlyMask
		tr.freshSubs &^= sm
		if sm == 0 {
			return true
		}
	}
	for sm != 0 {
		id := bits.TrailingZeros64(sm)
		sm &= sm - 1
		if id < len(tr.subs) && tr.subs[id] != nil {
			tr.subs[id].OnEOF(&sc.actx)
		}
	}
	return false
}

func (p *Program) prepareFusedDecC99(sc *Scratch, initCtx ContextFlag, opts *StreamOptions, enabled bool) {
	cgo := &sc.cgo.raw
	cgo.can_fuse_dec = 0
	cgo.dec_fused = 0
	if !enabled {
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
	if sc.decTrackPristine && sc.decTrackClean && sc.decTrackProg == p &&
		tr.ctx == initCtx && cgo.dec_ctx == C.uint16_t(initCtx) &&
		sc.decTrackPosOn == opts.CollectChainPositions &&
		!tr.octetsCommitted && len(tr.bounds) == 0 &&
		tr.layout.limit == 0 && tr.curMachine == MachineMain &&
		(tr.activeDFAMask&^p.cPureDFAMask) == 0 {
		cgo.can_fuse_dec = 1
		return
	}
	if !sc.decTrackClean || sc.decTrackProg != p || tr.octetsCommitted || len(tr.bounds) != 0 {
		tr.trackKind = TrackDecoded
		tr.resetCore(p.numChains, p.totalStepSlots, initCtx, p)
		sc.decTrackClean = true
		sc.decTrackProg = p
		sc.decTrackPosOn = opts.CollectChainPositions
		tr.positions.reset(opts.CollectChainPositions)
		if tr.layout.limit != 0 || tr.curMachine != MachineMain ||
			(tr.activeDFAMask&^p.cPureDFAMask) != 0 {
			sc.decTrackPristine = false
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
		sc.decTrackPristine = true
		return
	}
	tr.resetCleanTrack(p)
	if tr.ctx != initCtx || cgo.dec_ctx != C.uint16_t(initCtx) {
		tr.ctx = initCtx
		cgo.dec_ctx = C.uint16_t(initCtx)
	}
	sc.decTrackPosOn = opts.CollectChainPositions
	tr.positions.reset(opts.CollectChainPositions)
	if tr.layout.limit != 0 || tr.curMachine != MachineMain ||
		(tr.activeDFAMask&^p.cPureDFAMask) != 0 {
		sc.decTrackPristine = false
		return
	}
	cgo.can_fuse_dec = 1
	sc.decTrackPristine = true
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

func needsNativeSyntaxQueue(tr *trackRuntime) bool {
	return tr.lexer.limit != 0 && !tr.localTokens && tr.fieldLex.profile != alternativeProfile
}

const (
	maxC99SingleCallBytes     = 4096
	maxC99StructuralCallBytes = 2048
	maxC99DecodedChunkBytes   = 2048
	maxC99ArenaJobsPerCall    = 16
	c99ArenaJobVirtualBytes   = 192
	maxC99ArenaBatchCost      = 5120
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
	if tfP != nil && tfP.lexer.limit != 0 && st.lexer_mode != C.RAGEL_LEXER_LOCAL && tfP.field_lex.profile != C.RAGEL_FIELD_ALTERNATIVES {
		chunkCap = maxC99StructuralCallBytes
	}
	if targetLimit-int(st.pos) <= chunkCap {
		return C.ragel_scan_raw_fast(cProg, rolePtr, dP, cgoP, tfP, sfP, rP, caP, nbP, nsP, dtfP, dcaP)
	}
	var lastEnd C.int32_t
	for int(st.pos) < targetLimit {
		prev := st.pos
		curCap := chunkCap
		if cgoP.sd.forked != 0 && curCap > maxC99DecodedChunkBytes {
			curCap = maxC99DecodedChunkBytes
		}
		step := min(targetLimit, int(prev)+curCap)
		st.scan_limit = C.int32_t(step)
		lastEnd = C.ragel_scan_raw_fast(cProg, rolePtr, dP, cgoP, tfP, sfP, rP, caP, nbP, nsP, dtfP, dcaP)
		if st.pos < C.int32_t(step) || st.pos <= prev || cgoP.syntax_yield != 0 || cgoP.token_count != 0 || cgoP.field_count != 0 {
			if st.pos < C.int32_t(targetLimit) && (cgoP.token_count != 0 || cgoP.field_count != 0) {
				cgoP.syntax_yield = 1
			}
			break
		}
	}
	st.scan_limit = C.int32_t(targetLimit)
	return lastEnd
}

func (p *Program) runC99RawFast(data []byte, i int, opts *StreamOptions, sc *Scratch, lv *scanLoopVars) int {
	sc.cgo.raw.can_fuse_dec = 0
	sc.cgo.raw.dec_fused = 0
	preProdMask := p.marshalC99RawIn(sc, i, opts, lv, false)
	if sc.scopes == nil && sc.envelopes == nil && sc.variants == nil && (sc.references == nil || sc.references.decoded.closed) && opts.EnableInlineDecode && !opts.CollectDecodedLayout && len(sc.normBuf) > 0 {
		if !lv.decTrackReady {
			p.prepareFusedDecC99(sc, lv.initCtx, opts, true)
		} else if tr := sc.decTrack.trackRuntime; tr != nil &&
			(tr.grammar == nil || tr.grammar.opts.Languages == 0) &&
			tr.layout.limit == 0 && tr.curMachine == MachineMain &&
			tr.activeSubMask == 0 && (tr.activeDFAMask&^p.cPureDFAMask) == 0 &&
			len(tr.runners) <= c99RunnerCapacity {
			dst := &sc.cgo.raw.dec_st
			dst.pos = C.int32_t(lv.decTrackCur)
			dst.next_win_end = -1
			dst.track_only = 1
			lv.preDecMask = marshalTrackAutomatonIn(dst, tr)
			sc.cgo.raw.can_fuse_dec = 1
			sc.cgo.raw.dec_fused = 1
		}
	}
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

func (p *Program) prepareC99FastOnly(sc *Scratch, n int, pol FastScalarPolicy, enableSyntax bool) {
	c := &sc.cgo.raw
	c.fast_policy = C.uint16_t(pol)
	c.fast_only = 1
	c.fast_certified = 0
	c.scalar_class = 0
	c.auto_morpheme = 0
	c.fast_syntax = boolToU8(enableSyntax)
	c.fast_len = C.int32_t(n)
	c.fast_win_best = 0
	c.fast_win_end = 0
}

func (p *Program) setC99JobFlags(sc *Scratch, pol FastScalarPolicy, autoMorpheme, enableSyntax bool) {
	_ = autoMorpheme
	c := &sc.cgo.raw
	c.fast_policy = C.uint16_t(pol)
	c.fast_only = 0
	c.fast_certified = 0
	c.scalar_class = 0
	c.auto_morpheme = 0
	c.fast_syntax = boolToU8(enableSyntax)
	c.fast_len = C.int32_t(len(sc.normBuf))
	c.fast_win_best = 0
	c.fast_win_end = 0
}

func (p *Program) checkC99FastCertified(sc *Scratch, enableSyntax bool) (ScalarClass, bool) {
	c := &sc.cgo.raw
	ok := c.fast_certified != 0
	cls := ScalarClass(c.scalar_class)
	if ok && enableSyntax {
		end := int(c.fast_win_end)
		x := uint64(c.fast_win_best)
		start := 0
		if end > 0 {
			start = max(0, ((end-1)/32-1)*32)
		}
		sc.Stats.SyntaxWindow = SyntaxWindow{
			Start: start, End: end,
			Quotes: uint8(x), Brackets: uint8(x >> 8), Escapes: uint8(x >> 16), Operators: uint8(x >> 24),
			Separators: uint8(x >> 32), Spaces: uint8(x >> 40), Controls: uint8(x >> 48), Punctuation: uint8(x >> 56),
		}
	}
	c.fast_policy = 0
	c.fast_only = 0
	c.fast_certified = 0
	c.scalar_class = 0
	c.fast_syntax = 0
	return cls, ok
}

func (p *Program) runC99ArenaFast(bData [][]byte, bSc []*Scratch, bLV []scanLoopVars, bFastOnly []bool, opts *StreamOptions) {
	total := len(bData)
	if total == 0 {
		return
	}
	var rolePtr *C.uint8_t
	hasRoles := opts.RoleLUT != nil
	if hasRoles {
		rolePtr = (*C.uint8_t)(unsafe.Pointer(&opts.RoleLUT[0]))
	}
	var vetoPtr *C.uint64_t
	if opts.FastIdentVetoMasks != nil {
		vetoPtr = (*C.uint64_t)(unsafe.Pointer(&opts.FastIdentVetoMasks[0][0]))
	}
	var p4Ptr *C.uint32_t
	if opts.FastPrefix4Veto != nil {
		p4Ptr = (*C.uint32_t)(unsafe.Pointer(&opts.FastPrefix4Veto[0]))
	}
	for off := 0; off < total; {
		end := off + 1
		chunkCost := len(bData[off]) + c99ArenaJobVirtualBytes
		for end < total && end-off < maxC99ArenaJobsPerCall && chunkCost+len(bData[end])+c99ArenaJobVirtualBytes <= maxC99ArenaBatchCost {
			chunkCost += len(bData[end]) + c99ArenaJobVirtualBytes
			end++
		}
		cnt := end - off
		subData, subSc, subLV, subFast := bData[off:end], bSc[off:end], bLV[off:end], bFastOnly[off:end]
		off = end
		if cnt == 1 && !subFast[0] && len(subData[0]) > maxC99SingleCallBytes {
			d0, cgo0, tf0, sf0, r0, ca0, nb0, ns0, dtf0, dca0 := rawItemPtrs(
				subData[0], subSc[0], subLV[0].collectMorph, hasRoles, opts.EnableInlineDecode,
			)
			cgo0.fast_policy = 0
			cgo0.fast_certified = 0
			cgo0.arena_clean_eof = 0
			cgo0.scalar_class = C.RAGEL_SCALAR_NONE
			callScanRawFastChunked((*C.ragel_c_prog)(p.cProg), rolePtr, d0, cgo0, tf0, sf0, r0, ca0, nb0, ns0, dtf0, dca0)
			C.ragel_finish_one_arena_job_cgo((*C.ragel_c_prog)(p.cProg), d0, cgo0, tf0, sf0, nb0, dtf0)
			continue
		}
		if cnt <= 4 {
			var (
				d   [4]*C.uint8_t
				cgo [4]*C.ragel_c_cgo_scratch
				tf  [4]*C.ragel_c_track_fixed
				sf  [4]*C.ragel_c_scratch_fixed
				r   [4]*C.int64_t
				ca  [4]*C.int32_t
				nb  [4]*C.uint8_t
				ns  [4]*C.int32_t
				dtf [4]*C.ragel_c_track_fixed
				dca [4]*C.int32_t
			)
			for k := 0; k < cnt; k++ {
				if subFast[k] {
					if len(subData[k]) > 0 {
						d[k] = (*C.uint8_t)(unsafe.Pointer(&subData[k][0]))
					}
					cgo[k] = &subSc[k].cgo.raw
				} else {
					d[k], cgo[k], tf[k], sf[k], r[k], ca[k], nb[k], ns[k], dtf[k], dca[k] = rawItemPtrs(
						subData[k], subSc[k], subLV[k].collectMorph, hasRoles, opts.EnableInlineDecode,
					)
				}
			}
			C.ragel_scan_arena4_cgo(
				(*C.ragel_c_prog)(p.cProg), rolePtr, vetoPtr, p4Ptr, C.int32_t(cnt),
				d[0], cgo[0], tf[0], sf[0], r[0], ca[0], nb[0], ns[0], dtf[0], dca[0],
				d[1], cgo[1], tf[1], sf[1], r[1], ca[1], nb[1], ns[1], dtf[1], dca[1],
				d[2], cgo[2], tf[2], sf[2], r[2], ca[2], nb[2], ns[2], dtf[2], dca[2],
				d[3], cgo[3], tf[3], sf[3], r[3], ca[3], nb[3], ns[3], dtf[3], dca[3],
			)
			continue
		}
		if cnt <= 8 {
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
				if subFast[k] {
					if len(subData[k]) > 0 {
						d[k] = (*C.uint8_t)(unsafe.Pointer(&subData[k][0]))
					}
					cgo[k] = &subSc[k].cgo.raw
				} else {
					d[k], cgo[k], tf[k], sf[k], r[k], ca[k], nb[k], ns[k], dtf[k], dca[k] = rawItemPtrs(
						subData[k], subSc[k], subLV[k].collectMorph, hasRoles, opts.EnableInlineDecode,
					)
				}
			}
			C.ragel_scan_arena8_cgo(
				(*C.ragel_c_prog)(p.cProg), rolePtr, vetoPtr, p4Ptr, C.int32_t(cnt),
				d[0], cgo[0], tf[0], sf[0], r[0], ca[0], nb[0], ns[0], dtf[0], dca[0],
				d[1], cgo[1], tf[1], sf[1], r[1], ca[1], nb[1], ns[1], dtf[1], dca[1],
				d[2], cgo[2], tf[2], sf[2], r[2], ca[2], nb[2], ns[2], dtf[2], dca[2],
				d[3], cgo[3], tf[3], sf[3], r[3], ca[3], nb[3], ns[3], dtf[3], dca[3],
				d[4], cgo[4], tf[4], sf[4], r[4], ca[4], nb[4], ns[4], dtf[4], dca[4],
				d[5], cgo[5], tf[5], sf[5], r[5], ca[5], nb[5], ns[5], dtf[5], dca[5],
				d[6], cgo[6], tf[6], sf[6], r[6], ca[6], nb[6], ns[6], dtf[6], dca[6],
				d[7], cgo[7], tf[7], sf[7], r[7], ca[7], nb[7], ns[7], dtf[7], dca[7],
			)
			continue
		}
		if cnt <= 16 {
			var (
				d   [16]*C.uint8_t
				cgo [16]*C.ragel_c_cgo_scratch
				tf  [16]*C.ragel_c_track_fixed
				sf  [16]*C.ragel_c_scratch_fixed
				r   [16]*C.int64_t
				ca  [16]*C.int32_t
				nb  [16]*C.uint8_t
				ns  [16]*C.int32_t
				dtf [16]*C.ragel_c_track_fixed
				dca [16]*C.int32_t
			)
			for k := 0; k < cnt; k++ {
				if subFast[k] {
					if len(subData[k]) > 0 {
						d[k] = (*C.uint8_t)(unsafe.Pointer(&subData[k][0]))
					}
					cgo[k] = &subSc[k].cgo.raw
				} else {
					d[k], cgo[k], tf[k], sf[k], r[k], ca[k], nb[k], ns[k], dtf[k], dca[k] = rawItemPtrs(
						subData[k], subSc[k], subLV[k].collectMorph, hasRoles, opts.EnableInlineDecode,
					)
				}
			}
			C.ragel_scan_arena16_cgo(
				(*C.ragel_c_prog)(p.cProg), rolePtr, vetoPtr, p4Ptr, C.int32_t(cnt),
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
			)
			continue
		}
		var (
			d   [64]*C.uint8_t
			cgo [64]*C.ragel_c_cgo_scratch
			tf  [64]*C.ragel_c_track_fixed
			sf  [64]*C.ragel_c_scratch_fixed
			r   [64]*C.int64_t
			ca  [64]*C.int32_t
			nb  [64]*C.uint8_t
			ns  [64]*C.int32_t
			dtf [64]*C.ragel_c_track_fixed
			dca [64]*C.int32_t
		)
		for k := 0; k < cnt; k++ {
			if subFast[k] {
				if len(subData[k]) > 0 {
					d[k] = (*C.uint8_t)(unsafe.Pointer(&subData[k][0]))
				}
				cgo[k] = &subSc[k].cgo.raw
			} else {
				d[k], cgo[k], tf[k], sf[k], r[k], ca[k], nb[k], ns[k], dtf[k], dca[k] = rawItemPtrs(
					subData[k], subSc[k], subLV[k].collectMorph, hasRoles, opts.EnableInlineDecode,
				)
			}
		}
		C.ragel_scan_arena64_cgo(
			(*C.ragel_c_prog)(p.cProg), rolePtr, vetoPtr, p4Ptr, C.int32_t(cnt),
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
			d[24], cgo[24], tf[24], sf[24], r[24], ca[24], nb[24], ns[24], dtf[24], dca[24],
			d[25], cgo[25], tf[25], sf[25], r[25], ca[25], nb[25], ns[25], dtf[25], dca[25],
			d[26], cgo[26], tf[26], sf[26], r[26], ca[26], nb[26], ns[26], dtf[26], dca[26],
			d[27], cgo[27], tf[27], sf[27], r[27], ca[27], nb[27], ns[27], dtf[27], dca[27],
			d[28], cgo[28], tf[28], sf[28], r[28], ca[28], nb[28], ns[28], dtf[28], dca[28],
			d[29], cgo[29], tf[29], sf[29], r[29], ca[29], nb[29], ns[29], dtf[29], dca[29],
			d[30], cgo[30], tf[30], sf[30], r[30], ca[30], nb[30], ns[30], dtf[30], dca[30],
			d[31], cgo[31], tf[31], sf[31], r[31], ca[31], nb[31], ns[31], dtf[31], dca[31],
			d[32], cgo[32], tf[32], sf[32], r[32], ca[32], nb[32], ns[32], dtf[32], dca[32],
			d[33], cgo[33], tf[33], sf[33], r[33], ca[33], nb[33], ns[33], dtf[33], dca[33],
			d[34], cgo[34], tf[34], sf[34], r[34], ca[34], nb[34], ns[34], dtf[34], dca[34],
			d[35], cgo[35], tf[35], sf[35], r[35], ca[35], nb[35], ns[35], dtf[35], dca[35],
			d[36], cgo[36], tf[36], sf[36], r[36], ca[36], nb[36], ns[36], dtf[36], dca[36],
			d[37], cgo[37], tf[37], sf[37], r[37], ca[37], nb[37], ns[37], dtf[37], dca[37],
			d[38], cgo[38], tf[38], sf[38], r[38], ca[38], nb[38], ns[38], dtf[38], dca[38],
			d[39], cgo[39], tf[39], sf[39], r[39], ca[39], nb[39], ns[39], dtf[39], dca[39],
			d[40], cgo[40], tf[40], sf[40], r[40], ca[40], nb[40], ns[40], dtf[40], dca[40],
			d[41], cgo[41], tf[41], sf[41], r[41], ca[41], nb[41], ns[41], dtf[41], dca[41],
			d[42], cgo[42], tf[42], sf[42], r[42], ca[42], nb[42], ns[42], dtf[42], dca[42],
			d[43], cgo[43], tf[43], sf[43], r[43], ca[43], nb[43], ns[43], dtf[43], dca[43],
			d[44], cgo[44], tf[44], sf[44], r[44], ca[44], nb[44], ns[44], dtf[44], dca[44],
			d[45], cgo[45], tf[45], sf[45], r[45], ca[45], nb[45], ns[45], dtf[45], dca[45],
			d[46], cgo[46], tf[46], sf[46], r[46], ca[46], nb[46], ns[46], dtf[46], dca[46],
			d[47], cgo[47], tf[47], sf[47], r[47], ca[47], nb[47], ns[47], dtf[47], dca[47],
			d[48], cgo[48], tf[48], sf[48], r[48], ca[48], nb[48], ns[48], dtf[48], dca[48],
			d[49], cgo[49], tf[49], sf[49], r[49], ca[49], nb[49], ns[49], dtf[49], dca[49],
			d[50], cgo[50], tf[50], sf[50], r[50], ca[50], nb[50], ns[50], dtf[50], dca[50],
			d[51], cgo[51], tf[51], sf[51], r[51], ca[51], nb[51], ns[51], dtf[51], dca[51],
			d[52], cgo[52], tf[52], sf[52], r[52], ca[52], nb[52], ns[52], dtf[52], dca[52],
			d[53], cgo[53], tf[53], sf[53], r[53], ca[53], nb[53], ns[53], dtf[53], dca[53],
			d[54], cgo[54], tf[54], sf[54], r[54], ca[54], nb[54], ns[54], dtf[54], dca[54],
			d[55], cgo[55], tf[55], sf[55], r[55], ca[55], nb[55], ns[55], dtf[55], dca[55],
			d[56], cgo[56], tf[56], sf[56], r[56], ca[56], nb[56], ns[56], dtf[56], dca[56],
			d[57], cgo[57], tf[57], sf[57], r[57], ca[57], nb[57], ns[57], dtf[57], dca[57],
			d[58], cgo[58], tf[58], sf[58], r[58], ca[58], nb[58], ns[58], dtf[58], dca[58],
			d[59], cgo[59], tf[59], sf[59], r[59], ca[59], nb[59], ns[59], dtf[59], dca[59],
			d[60], cgo[60], tf[60], sf[60], r[60], ca[60], nb[60], ns[60], dtf[60], dca[60],
			d[61], cgo[61], tf[61], sf[61], r[61], ca[61], nb[61], ns[61], dtf[61], dca[61],
			d[62], cgo[62], tf[62], sf[62], r[62], ca[62], nb[62], ns[62], dtf[62], dca[62],
			d[63], cgo[63], tf[63], sf[63], r[63], ca[63], nb[63], ns[63], dtf[63], dca[63],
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
		if needsNativeSyntaxQueue(&bSc[off].rawTrack) {
			batchCap = maxC99StructuralCallBytes
		}
		for end < total && end-off < 8 {
			if needsNativeSyntaxQueue(&bSc[end].rawTrack) && batchCap > maxC99StructuralCallBytes {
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
		minTrack := min(16, c99MinChunk)
		job := jobs[0]
		idx := int(job.idx)
		sc := bSc[idx]
		if job.isB64 {
			if sc.Stats.B64Len-bLV[idx].b64TrackCur < minTrack {
				return
			}
			b64View := sc.b64Buf[:sc.Stats.B64Len]
			bLV[idx].b64TrackCur, _ = p.runC99TrackFast(b64View, bLV[idx].b64TrackCur, sc.Stats.B64Len, sc, sc.b64Track.trackRuntime)
		} else {
			if sc.Stats.NormLen-bLV[idx].decTrackCur < minTrack {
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
	if remBytes < min(16, c99MinChunk) {
		return
	}
	var (
		d        [64]*C.uint8_t
		cgo      [64]*C.ragel_c_cgo_scratch
		tf       [64]*C.ragel_c_track_fixed
		ca       [64]*C.int32_t
		preProdM [64]c99AutoMasks
		prevCur  [64]int
		subJobs  [64]c99TrackJob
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
			c.fast_policy = 0
			c.fast_only = 0
			c.fast_certified = 0
			c.auto_morpheme = 0
			d[k] = bufPtr
			cgo[k] = c
			tf[k] = (*C.ragel_c_track_fixed)(unsafe.Pointer(&tr.trackFixed))
			ca[k] = trackArenaPtr(tr)
		}
		if cnt == 1 {
			callScanRawFastChunked((*C.ragel_c_prog)(p.cProg), nil, d[0], cgo[0], tf[0], nil, nil, ca[0], nil, nil, nil, nil)
		} else if cnt <= 4 {
			C.ragel_scan_arena4_cgo(
				(*C.ragel_c_prog)(p.cProg), nil, nil, nil, C.int32_t(cnt),
				d[0], cgo[0], tf[0], nil, nil, ca[0], nil, nil, nil, nil,
				d[1], cgo[1], tf[1], nil, nil, ca[1], nil, nil, nil, nil,
				d[2], cgo[2], tf[2], nil, nil, ca[2], nil, nil, nil, nil,
				d[3], cgo[3], tf[3], nil, nil, ca[3], nil, nil, nil, nil,
			)
		} else if cnt <= 8 {
			C.ragel_scan_arena8_cgo(
				(*C.ragel_c_prog)(p.cProg), nil, nil, nil, C.int32_t(cnt),
				d[0], cgo[0], tf[0], nil, nil, ca[0], nil, nil, nil, nil,
				d[1], cgo[1], tf[1], nil, nil, ca[1], nil, nil, nil, nil,
				d[2], cgo[2], tf[2], nil, nil, ca[2], nil, nil, nil, nil,
				d[3], cgo[3], tf[3], nil, nil, ca[3], nil, nil, nil, nil,
				d[4], cgo[4], tf[4], nil, nil, ca[4], nil, nil, nil, nil,
				d[5], cgo[5], tf[5], nil, nil, ca[5], nil, nil, nil, nil,
				d[6], cgo[6], tf[6], nil, nil, ca[6], nil, nil, nil, nil,
				d[7], cgo[7], tf[7], nil, nil, ca[7], nil, nil, nil, nil,
			)
		} else if cnt <= 16 {
			C.ragel_scan_arena16_cgo(
				(*C.ragel_c_prog)(p.cProg), nil, nil, nil, C.int32_t(cnt),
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
			)
		} else {
			C.ragel_scan_arena64_cgo(
				(*C.ragel_c_prog)(p.cProg), nil, nil, nil, C.int32_t(cnt),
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
				d[24], cgo[24], tf[24], nil, nil, ca[24], nil, nil, nil, nil,
				d[25], cgo[25], tf[25], nil, nil, ca[25], nil, nil, nil, nil,
				d[26], cgo[26], tf[26], nil, nil, ca[26], nil, nil, nil, nil,
				d[27], cgo[27], tf[27], nil, nil, ca[27], nil, nil, nil, nil,
				d[28], cgo[28], tf[28], nil, nil, ca[28], nil, nil, nil, nil,
				d[29], cgo[29], tf[29], nil, nil, ca[29], nil, nil, nil, nil,
				d[30], cgo[30], tf[30], nil, nil, ca[30], nil, nil, nil, nil,
				d[31], cgo[31], tf[31], nil, nil, ca[31], nil, nil, nil, nil,
				d[32], cgo[32], tf[32], nil, nil, ca[32], nil, nil, nil, nil,
				d[33], cgo[33], tf[33], nil, nil, ca[33], nil, nil, nil, nil,
				d[34], cgo[34], tf[34], nil, nil, ca[34], nil, nil, nil, nil,
				d[35], cgo[35], tf[35], nil, nil, ca[35], nil, nil, nil, nil,
				d[36], cgo[36], tf[36], nil, nil, ca[36], nil, nil, nil, nil,
				d[37], cgo[37], tf[37], nil, nil, ca[37], nil, nil, nil, nil,
				d[38], cgo[38], tf[38], nil, nil, ca[38], nil, nil, nil, nil,
				d[39], cgo[39], tf[39], nil, nil, ca[39], nil, nil, nil, nil,
				d[40], cgo[40], tf[40], nil, nil, ca[40], nil, nil, nil, nil,
				d[41], cgo[41], tf[41], nil, nil, ca[41], nil, nil, nil, nil,
				d[42], cgo[42], tf[42], nil, nil, ca[42], nil, nil, nil, nil,
				d[43], cgo[43], tf[43], nil, nil, ca[43], nil, nil, nil, nil,
				d[44], cgo[44], tf[44], nil, nil, ca[44], nil, nil, nil, nil,
				d[45], cgo[45], tf[45], nil, nil, ca[45], nil, nil, nil, nil,
				d[46], cgo[46], tf[46], nil, nil, ca[46], nil, nil, nil, nil,
				d[47], cgo[47], tf[47], nil, nil, ca[47], nil, nil, nil, nil,
				d[48], cgo[48], tf[48], nil, nil, ca[48], nil, nil, nil, nil,
				d[49], cgo[49], tf[49], nil, nil, ca[49], nil, nil, nil, nil,
				d[50], cgo[50], tf[50], nil, nil, ca[50], nil, nil, nil, nil,
				d[51], cgo[51], tf[51], nil, nil, ca[51], nil, nil, nil, nil,
				d[52], cgo[52], tf[52], nil, nil, ca[52], nil, nil, nil, nil,
				d[53], cgo[53], tf[53], nil, nil, ca[53], nil, nil, nil, nil,
				d[54], cgo[54], tf[54], nil, nil, ca[54], nil, nil, nil, nil,
				d[55], cgo[55], tf[55], nil, nil, ca[55], nil, nil, nil, nil,
				d[56], cgo[56], tf[56], nil, nil, ca[56], nil, nil, nil, nil,
				d[57], cgo[57], tf[57], nil, nil, ca[57], nil, nil, nil, nil,
				d[58], cgo[58], tf[58], nil, nil, ca[58], nil, nil, nil, nil,
				d[59], cgo[59], tf[59], nil, nil, ca[59], nil, nil, nil, nil,
				d[60], cgo[60], tf[60], nil, nil, ca[60], nil, nil, nil, nil,
				d[61], cgo[61], tf[61], nil, nil, ca[61], nil, nil, nil, nil,
				d[62], cgo[62], tf[62], nil, nil, ca[62], nil, nil, nil, nil,
				d[63], cgo[63], tf[63], nil, nil, ca[63], nil, nil, nil, nil,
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
					sc.b64Track.consumeSyntax(sc, sc.b64Buf[:sc.Stats.B64Len])
				}
				if newCur > prevCur[k] {
					marshalTrackAutomatonOut(st, sc.b64Track.trackRuntime, preProdM[k], newCur == sc.Stats.B64Len)
					bLV[idx].b64TrackCur = newCur
				}
			} else {
				if sc.decTrack.lexer.limit != 0 {
					sc.decTrack.consumeSyntax(sc, sc.normBuf[:sc.Stats.NormLen])
				}
				if newCur > prevCur[k] {
					marshalTrackAutomatonOut(st, sc.decTrack.trackRuntime, preProdM[k], newCur == sc.Stats.NormLen)
					bLV[idx].decTrackCur = newCur
				}
			}
		}
	}

	const maxC99TrackBatchCost = 4096
	subCnt := 0
	subCost := 0
	var usedMask uint64
	for _, job := range jobs {
		idx := int(job.idx)
		jb := bSc[idx].Stats.NormLen - bLV[idx].decTrackCur
		if job.isB64 {
			jb = bSc[idx].Stats.B64Len - bLV[idx].b64TrackCur
		}
		bit := uint64(1) << job.idx
		if subCnt == maxC99ArenaJobsPerCall || (usedMask&bit) != 0 || (subCnt > 0 && subCost+jb+c99ArenaJobVirtualBytes > maxC99TrackBatchCost) {
			flushSub(subCnt)
			subCnt = 0
			subCost = 0
			usedMask = 0
		}
		subJobs[subCnt] = job
		subCnt++
		subCost += jb + c99ArenaJobVirtualBytes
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
	lv.rawTrimAcc.curWSRun = int(st.ws_run)
	lv.rawTrimAcc.maxWSRun = int(st.max_ws_run)
	lv.rawTrimAcc.indentedLines = int(st.indented_lines)
	lv.rawTrimAcc.lineState = uint8(st.line_state)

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

func (p *Program) ensureSpectrumC99(sc *Scratch, raw []byte, pending uint8) {
	n := len(raw)
	var rawPtr *C.uint8_t
	if n > 0 {
		rawPtr = (*C.uint8_t)(unsafe.Pointer(&raw[0]))
	}
	wantWin := pending&specWantWin != 0 && n >= 48
	var winSt *C.ragel_c_scan_state
	var winFreq *C.uint8_t
	if wantWin {
		winSt = &sc.cgo.raw.st
		winFreq = (*C.uint8_t)(unsafe.Pointer(&sc.win24Freq[0]))
	}
	wantSk := pending&specWantSketch != 0
	wantB64Sk := pending&(specWantSketch|specWantB64Sketch) != 0
	var rawSk, normSk, b64Sk C.ragel_c_sketch
	var rawSkPtr, normSkPtr, b64SkPtr *C.ragel_c_sketch
	var normPtr, b64Ptr *C.uint8_t
	var normLen, b64Len C.int32_t
	if wantSk {
		if n > 0 {
			rawSkPtr = &rawSk
		}
		if sc.Stats.HasDecoded && sc.Stats.NormLen > 0 && sc.Stats.NormLen <= len(sc.normBuf) {
			normPtr = (*C.uint8_t)(unsafe.Pointer(&sc.normBuf[0]))
			normLen = C.int32_t(sc.Stats.NormLen)
			normSkPtr = &normSk
		}
	}
	if wantB64Sk && sc.Stats.B64Len > 0 && sc.Stats.B64Len <= len(sc.b64Buf) {
		b64Ptr = (*C.uint8_t)(unsafe.Pointer(&sc.b64Buf[0]))
		b64Len = C.int32_t(sc.Stats.B64Len)
		b64SkPtr = &b64Sk
	}
	if !wantWin && rawSkPtr == nil && normSkPtr == nil && b64SkPtr == nil {
		return
	}
	C.ragel_ensure_spectrum_fast(
		rawPtr, C.int32_t(n),
		boolToU8(wantWin), winSt, winFreq,
		boolToU8(rawSkPtr != nil), rawSkPtr,
		normPtr, normLen, normSkPtr,
		b64Ptr, b64Len, b64SkPtr,
	)
	if wantWin {
		sc.Stats.HasWinEntropy = winSt.has_win_entropy != 0
		sc.Stats.MinWinEntropy = float64(winSt.min_win_entropy)
		sc.Stats.MaxWinEntropy = float64(winSt.max_win_entropy)
	}
	if rawSkPtr != nil {
		sc.rawSketch.cnt = int(rawSk.cnt)
		sc.rawSketch.b0 = byte(rawSk.b0)
		sc.rawSketch.b1 = byte(rawSk.b1)
		sc.rawSketch.g3 = uint64(rawSk.g3)
		sc.rawSketch.acc = *cgoSketch(&rawSk.acc)
		sc.rawSketch.finish(&sc.Stats.RawSketch12)
		sc.statsDirtySketch = true
	}
	if normSkPtr != nil {
		sc.decSketch.cnt = int(normSk.cnt)
		sc.decSketch.b0 = byte(normSk.b0)
		sc.decSketch.b1 = byte(normSk.b1)
		sc.decSketch.g3 = uint64(normSk.g3)
		sc.decSketch.acc = *cgoSketch(&normSk.acc)
		sc.decSketch.finish(&sc.Stats.NormSketch12)
		sc.statsDirtyNormSketch = true
	}
	if b64SkPtr != nil {
		sc.b64Sketch.cnt = int(b64Sk.cnt)
		sc.b64Sketch.b0 = byte(b64Sk.b0)
		sc.b64Sketch.b1 = byte(b64Sk.b1)
		sc.b64Sketch.g3 = uint64(b64Sk.g3)
		sc.b64Sketch.acc = *cgoSketch(&b64Sk.acc)
		sc.b64Sketch.finish(&sc.Stats.B64Sketch12)
		sc.statsDirtyB64Sketch = true
	}
}
