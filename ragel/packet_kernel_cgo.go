//go:build cgo

package ragel

/*
#cgo CFLAGS: -O3 -std=c99
#cgo !windows,!darwin LDFLAGS: -lm
#include "packet_kernel.h"
*/
import "C"
import (
	"math/bits"
	"runtime"
	"unsafe"
)

func init() {
	if unsafe.Sizeof(CompactScalar{}) != C.sizeof_pk_scalar_out ||
		unsafe.Offsetof(CompactScalar{}.SketchKeyOff) != 100 ||
		unsafe.Offsetof(CompactScalar{}.AdmitKind) != 97 {
		panic("ragel: CompactScalar ABI layout mismatch")
	}
}

type pkPlanNative struct {
	cp         *C.pk_plan
	actionPlan *FlowActionPlan
}

type pkWorkerNative struct {
	cw               *C.pk_worker
	lastSrc          []byte
	res              C.pk_run_result
	eres             C.pk_exec_result
	execLane         *Scratch
	zeroLane         *Scratch
	execOwner        *Program
	execClean        bool
	zeroPrevDirty    uint32
	zeroDecPrevDirty uint32
	zeroEOFSubs      uint64
	zeroDecEOFSubs   uint64
	zeroFreqFull     bool
	compactZero      CompactZeroStats
	compactDecZero   CompactDecZeroStats
	sampleBands      [16]C.pk_sample_band
	sampleBandCnt    C.int32_t
	sketchTmp        [12]float32
}

func (w *pkWorkerNative) clearLastSrc() {
	if w != nil {
		w.lastSrc = nil
	}
}

func (w *pkWorkerNative) ensureLanes(ap *FlowActionPlan) bool {
	if w == nil || ap == nil || ap.prog == nil {
		return false
	}
	p := ap.prog
	if w.execLane == nil || w.execOwner != p || w.execLane.filterEOF != ap.filterEOF {
		el, err := p.newScratchOpts(false, ap.filterEOF)
		if err != nil || el == nil {
			return false
		}
		zl, err := p.newScratchOpts(false, ap.filterEOF)
		if err != nil || zl == nil {
			return false
		}
		w.execLane = el
		w.zeroLane = zl
		w.execOwner = p
		w.execClean = false
		w.zeroPrevDirty = 0
		w.zeroDecPrevDirty = 0
		el.actionEntropy = ap.histogramEntropy
		zl.actionEntropy = ap.histogramEntropy
		zl.rawTrack.trackKind = TrackRaw
		zl.rawTrack.resetCore(p.numChains, p.totalStepSlots, 0, p)
		zl.decTrack.ensure(p)
		zl.decTrack.trackKind = TrackDecoded
		zl.decTrack.resetCore(p.numChains, p.totalStepSlots, 0, p)
		zl.b64Track.ensure(p)
		zl.b64Track.trackKind = TrackBase64
		zl.b64Track.resetCore(p.numChains, p.totalStepSlots, 0, p)
		zl.Stats.HasDecoded = false
		zl.Stats.NormValidUTF8 = true
		zl.Stats.NormTrim = TrackTrimStats{FirstNonWS: -1, LastNonWS: -1}
		zl.Stats.B64Len = 0
		zl.Stats.HasFences = false
		ensureStreamDecodeBufs(el, ap.loop.decodeCap, ap.options.CompactLargeOffsets)
		if ap.options.EnableBase64Peek {
			el.b64State.resetWithPrefix(ap.b64Pfx, ap.b64PfxLen)
		}
		el.rawTrack.trackKind = TrackRaw
		el.resetStats(0, &ap.options)
		el.rawTrack.resetCore(p.numChains, p.totalStepSlots, 0, p)
		el.rawTrack.positions.reset(ap.options.CollectChainPositions)
		p.prepareFusedDecC99(el, 0, &ap.options, true)
		w.execClean = true
		return true
	}
	if !w.execClean {
		w.resetExecLane(ap)
	}
	return true
}

func (w *pkWorkerNative) resetExecLane(ap *FlowActionPlan) {
	el := w.execLane
	p := ap.prog
	el.actionEntropy = ap.histogramEntropy
	el.resetStats(0, &ap.options)
	el.rawSketch.reset()
	el.curQuoteByte = 0
	el.curBracketDepth = 0
	if ap.options.EnableBase64Peek {
		el.b64State.resetWithPrefix(ap.b64Pfx, ap.b64PfxLen)
	}
	el.rawTrack.trackKind = TrackRaw
	el.rawTrack.resetCore(p.numChains, p.totalStepSlots, 0, p)
	el.rawTrack.positions.reset(ap.options.CollectChainPositions)
	p.prepareFusedDecC99(el, 0, &ap.options, true)
	w.execClean = true
}

func (w *pkWorkerNative) populateZeroLane(cp *C.pk_plan, ap *FlowActionPlan, z *C.pk_action_zero_out, evalSlice []byte) {
	zl := w.zeroLane
	tr := &zl.rawTrack
	st := &zl.Stats
	if z.pending_eof_subs != 0 {
		for ri := 0; ri < int(cp.act.num_region_eof_regs); ri++ {
			tr.regs[cp.act.region_eof_regs[ri]] = int32(z.region_eof_reg_vals[ri])
		}
	}
	zl.statsDirtyMorph = true
	if pf := w.zeroPrevDirty; pf != 0 {
		for pf != 0 {
			wi := bits.TrailingZeros32(pf)
			pf &= pf - 1
			tr.flags[wi] = 0
			tr.unfFlags[wi] = 0
		}
	}
	dfw := uint32(z.dirty_flag_words)
	tr.dirtyFlagWords = dfw
	for fw := dfw; fw != 0; {
		wi := bits.TrailingZeros32(fw)
		fw &= fw - 1
		v := uint64(z.flags[wi])
		tr.flags[wi] = v
		tr.unfFlags[wi] = v
	}
	w.zeroPrevDirty = dfw

	st.BytesTotal = int(z.bytes_total)
	st.RawByteMask[0] = uint64(z.raw_byte_mask[0])
	st.RawByteMask[1] = uint64(z.raw_byte_mask[1])
	st.RawByteMask[2] = uint64(z.raw_byte_mask[2])
	st.RawByteMask[3] = uint64(z.raw_byte_mask[3])
	st.RawTrim = TrackTrimStats{
		FirstNonWS:   int(z.first_non_ws),
		LastNonWS:    int(z.last_non_ws),
		TrimLen:      int(z.trim_len),
		LeadWS:       int(z.lead_ws),
		TrailWS:      int(z.trail_ws),
		FirstByte:    byte(z.first_byte),
		LastByte:     byte(z.last_byte),
		TrimSpaces:   int(z.trim_spaces),
		TrimNewlines: int(z.trim_newlines),
		LeadIdent64:  z.lead_ident64 != 0,
	}
	st.ValidUTF8 = z.valid_utf8 != 0
	st.HighBytes = int(z.high_bytes)
	st.Ctrls = int(z.ctrls)
	st.RawDecodeFlags = DecodeFlags(z.raw_decode_flags)
	st.NullBytes = 0
	st.CommentHits = 0
	st.HexUniEsc = 0
	st.URLEncBytes = 0
	st.HTMLEntCount = 0
	st.EvasionUnicodeHits = 0
	st.BidiMarkHits = 0
	st.LatinFoldHits = 0
	st.NestedLayers = 0
	st.HasDecoded = false
	st.B64Len = 0
	st.HasFences = false
	zl.rawSketchKeys = nil
	zl.rawSketchBytes = nil
	zl.packedRawKeys = false
	zl.actionSketchKeyOff = 0
	zl.actionSketchPacked = 0
	zl.actionSketchArena = false
	zl.actionSketchByteRef = 0
	zl.rawSketch.cnt = 0

	st.Freq['>'] = uint16(z.freq_gt)
	if z.track_only != 0 {
		st.Freq['.'] = 0
		st.Freq['-'] = 0
		st.Spaces = int(z.spaces)
		st.RawMaxWSRun = int(z.max_ws_run)
		zl.hasRawEntropy = false
		zl.cachedRawEntropy = 0
		return
	}
	st.Freq['.'] = uint16(z.freq_dot)
	st.Freq['-'] = uint16(z.freq_dash)
	st.RawMaxWSRun = int(z.max_ws_run)
	st.RawIndentedLines = int(z.indented_lines)
	st.Digits = int(z.digits)
	st.Uppers = int(z.uppers)
	st.Lowers = int(z.lowers)
	st.HexChars = int(z.hex_chars)
	st.Vowels = int(z.vowels)
	st.WeirdSpaces = int(z.weird_spaces)
	st.Alphas = int(z.alphas)
	st.Spaces = int(z.spaces)
	st.B64Chars = int(z.b64_chars)
	st.Symbols = int(z.symbols)
	st.DistinctSyms = int(z.distinct_syms)
	st.Slashes = int(z.slashes)
	st.Backslashes = int(z.backslashes)
	st.QuotesSingle = int(z.q_single)
	st.QuotesDouble = int(z.q_double)
	st.QuotesTick = int(z.q_tick)
	st.RepeatAdj = int(z.repeat_adj)
	st.PeriodicAdj = int(z.periodic_adj)
	st.TokenSwitches = int(z.token_switches)
	st.CaseFlips = int(z.case_flips)
	st.AlphaAdj = int(z.alpha_adj)
	st.RawMaxBracketNest = int(z.raw_max_nest)
	st.RawBracketImb = int(z.raw_bracket_imb)
	st.LexBracketImb = int(z.raw_bracket_imb)
	st.LexUnclosedQuote = (st.QuotesSingle&1) == 1 || (st.QuotesDouble&1) == 1 || (st.QuotesTick&1) == 1
	zl.longestASCII = int(z.longest_ascii)
	st.HasWinEntropy = z.has_win_entropy != 0
	st.MinWinEntropy = float64(z.min_win_entropy)
	st.MaxWinEntropy = float64(z.max_win_entropy)
	for j := 0; j < 6; j++ {
		st.HeadRoles[j] = int(z.head_roles[j])
		st.TailRoles[j] = int(z.tail_roles[j])
	}
	for j := 0; j < 36; j++ {
		st.Trans[j] = int(z.trans[j])
	}
	if z.sketch_deferred == 2 && len(evalSlice) >= 3 {
		makeByteDeferredSketch(evalSlice, 0, skKindRawBytes).Write(&st.RawSketch12, false)
	} else if z.sketch_deferred == 1 && z.sketch_key_len != 0 {
		keys := unsafe.Slice((*uint32)(unsafe.Pointer(w.cw.sketch_keys)), int(w.cw.sketch_keys_len))
		off := int(z.sketch_key_off)
		nw := int(z.sketch_key_len)
		makeKeyDeferredSketch(keys[off:off+nw], 0, uint16(z.bytes_total), false).Write(&st.RawSketch12, false)
	} else {
		for j := 0; j < 12; j++ {
			st.RawSketch12[j] = float32(z.raw_sketch12[j])
		}
	}
	zl.cachedRawEntropy = float64(z.entropy)
	zl.hasRawEntropy = z.has_entropy != 0
	zl.actionEntropy = ap.histogramEntropy
}

func (w *pkWorkerNative) populateRegionEOFLane(cp *C.pk_plan, z *C.pk_action_zero_out) {
	zl := w.zeroLane
	tr := &zl.rawTrack
	st := &zl.Stats
	if z.track_only != 0 || z.dirty_regs_overflow != 0 {
		for ri := 0; ri < int(cp.act.num_region_eof_regs); ri++ {
			tr.regs[cp.act.region_eof_regs[ri]] = int32(z.region_eof_reg_vals[ri])
		}
	} else {
		for ri := 0; ri < int(z.num_dirty_regs); ri++ {
			tr.regs[z.dirty_reg_ids[ri]] = int32(z.dirty_reg_vals[ri])
		}
	}
	zl.statsDirtyMorph = true
	if pf := w.zeroPrevDirty; pf != 0 {
		for pf != 0 {
			wi := bits.TrailingZeros32(pf)
			pf &= pf - 1
			tr.flags[wi] = 0
			tr.unfFlags[wi] = 0
		}
	}
	dfw := uint32(z.dirty_flag_words)
	tr.dirtyFlagWords = dfw
	for fw := dfw; fw != 0; {
		wi := bits.TrailingZeros32(fw)
		fw &= fw - 1
		v := uint64(z.flags[wi])
		tr.flags[wi] = v
		tr.unfFlags[wi] = v
	}
	w.zeroPrevDirty = dfw
	st.BytesTotal = int(z.bytes_total)
	st.RawByteMask[0] = uint64(z.raw_byte_mask[0])
	st.RawByteMask[1] = uint64(z.raw_byte_mask[1])
	st.RawByteMask[2] = uint64(z.raw_byte_mask[2])
	st.RawByteMask[3] = uint64(z.raw_byte_mask[3])
	st.RawTrim = TrackTrimStats{
		FirstNonWS:   int(z.first_non_ws),
		LastNonWS:    int(z.last_non_ws),
		TrimLen:      int(z.trim_len),
		LeadWS:       int(z.lead_ws),
		TrailWS:      int(z.trail_ws),
		FirstByte:    byte(z.first_byte),
		LastByte:     byte(z.last_byte),
		TrimSpaces:   int(z.trim_spaces),
		TrimNewlines: int(z.trim_newlines),
		LeadIdent64:  z.lead_ident64 != 0,
	}
	st.Spaces = int(z.spaces)
	st.RawMaxWSRun = int(z.max_ws_run)
	st.Freq['>'] = uint16(z.freq_gt)
	if z.track_only == 0 {
		st.ValidUTF8 = z.valid_utf8 != 0
		st.Ctrls = int(z.ctrls)
		st.RawMaxBracketNest = int(z.raw_max_nest)
		st.HighBytes = int(z.high_bytes)
		st.Backslashes = int(z.backslashes)
		st.QuotesSingle = int(z.q_single)
		st.QuotesDouble = int(z.q_double)
		st.QuotesTick = int(z.q_tick)
		st.RepeatAdj = int(z.repeat_adj)
		st.Freq['-'] = uint16(z.freq_dash)
	} else {
		st.ValidUTF8 = true
		st.Ctrls = 0
		st.RawMaxBracketNest = 0
		st.HighBytes = 0
		st.Backslashes = 0
		st.QuotesSingle = 0
		st.QuotesDouble = 0
		st.QuotesTick = 0
		st.RepeatAdj = 0
		st.Freq['-'] = 0
	}
	st.CommentHits = 0
	st.HexUniEsc = 0
	st.URLEncBytes = 0
	st.HTMLEntCount = 0
	st.EvasionUnicodeHits = 0
	st.BidiMarkHits = 0
	st.LatinFoldHits = 0
	st.NestedLayers = 0
	st.NullBytes = 0
	st.HasDecoded = false
	st.HasFences = false
	st.B64Len = 0
}

func (w *pkWorkerNative) clearLoadedZeroRegs(cp *C.pk_plan, z *C.pk_action_zero_out) {
	tr := &w.zeroLane.rawTrack
	if z.track_only != 0 || z.dirty_regs_overflow != 0 {
		for ri := 0; ri < int(cp.act.num_region_eof_regs); ri++ {
			tr.regs[cp.act.region_eof_regs[ri]] = 0
		}
	} else {
		for ri := 0; ri < int(z.num_dirty_regs); ri++ {
			tr.regs[z.dirty_reg_ids[ri]] = 0
		}
	}
}

// runZeroPendingEOF evaluates regionEOF and, when non-empty on a full
// PK_OUT_ACTION_ZERO record, executes the remaining EOFOnly() submachines
// directly on w.zeroLane without re-scanning evalSlice in C99.
// Returns:
//
//	0: zero-action clean (CommitZeroAction can proceed; w.zeroLane is clean)
//	1: EOFOnly submachine emitted active flag/reg on w.zeroLane (ready for direct dispatch)
//	2: fallback to full deliverWithSel required (w.zeroLane is clean)
func (w *pkWorkerNative) runZeroPendingEOF(cp *C.pk_plan, ap *FlowActionPlan, z *C.pk_action_zero_out, evalSlice []byte) int {
	w.populateRegionEOFLane(cp, z)
	zl := w.zeroLane
	tr := &zl.rawTrack
	evalLen := len(evalSlice)
	zl.actx = ActionCtx{
		sc: zl, tr: tr, trackKind: TrackRaw,
		raw: evalSlice, trackBuf: evalSlice,
		mFrom: evalLen, mTo: evalLen, rawFrom: evalLen, rawTo: evalLen,
	}
	rem := uint64(z.pending_eof_subs)
	if ap.prog.regionEOF != nil {
		rem = ap.prog.regionEOF(&zl.actx, rem, 0)
	}
	if rem == 0 {
		w.clearLoadedZeroRegs(cp, z)
		zl.Stats.Freq['>'] = 0
		return 0
	}
	if z.dirty_regs_overflow != 0 {
		w.clearLoadedZeroRegs(cp, z)
		zl.Stats.Freq['>'] = 0
		return 2
	}
	st := &zl.Stats
	if z.track_only != 0 {
		st.ValidUTF8 = true
		st.HighBytes = 0
		st.Ctrls = 0
		st.RawDecodeFlags = 0
		st.Alphas = 0
		st.Digits = 0
		st.Slashes = 0
		st.Backslashes = 0
		st.QuotesSingle = 0
		st.QuotesDouble = 0
		st.QuotesTick = 0
		st.RawIndentedLines = 0
	} else {
		st.ValidUTF8 = z.valid_utf8 != 0
		st.HighBytes = int(z.high_bytes)
		st.Ctrls = int(z.ctrls)
		st.RawDecodeFlags = DecodeFlags(z.raw_decode_flags)
		st.Alphas = int(z.alphas)
		st.Digits = int(z.digits)
		st.Slashes = int(z.slashes)
		st.Backslashes = int(z.backslashes)
		st.QuotesSingle = int(z.q_single)
		st.QuotesDouble = int(z.q_double)
		st.QuotesTick = int(z.q_tick)
		st.RawIndentedLines = int(z.indented_lines)
	}
	st.CommentHits = 0
	st.HexUniEsc = 0
	st.URLEncBytes = 0
	st.HTMLEntCount = 0
	st.EvasionUnicodeHits = 0
	st.BidiMarkHits = 0
	st.NestedLayers = 0
	if z.track_only == 0 {
		st.Freq['.'] = uint16(z.freq_dot)
		st.Freq['-'] = uint16(z.freq_dash)
		st.Freq['_'] = uint16(z.freq_under)
		st.Freq['"'] = uint16(z.q_double)
		st.Freq['/'] = uint16(z.slashes)
	}

	tr.dirtySlotMask = [2]uint64{}
	tr.dirtyChainMask = [DirtyChainWords]uint64{}
	tr.dirtyRegMask = [2]uint64{}
	tr.subAccessMask = 0

	for sm := rem; sm != 0; {
		id := bits.TrailingZeros64(sm)
		sm &= sm - 1
		if id < len(tr.subs) && tr.subs[id] != nil {
			tr.subs[id].OnEOF(&zl.actx)
		}
	}

	touchedSubs := rem | tr.subAccessMask
	w.zeroPrevDirty |= tr.dirtyFlagWords

	if (tr.dirtySlotMask[0]|tr.dirtySlotMask[1]) != 0 || tr.dirtyChainMask != [DirtyChainWords]uint64{} {
		for sw := 0; sw < 2; sw++ {
			for sm := tr.dirtySlotMask[sw]; sm != 0; sm &= sm - 1 {
				tr.slots[sw*64+bits.TrailingZeros64(sm)] = 0
			}
			tr.dirtySlotMask[sw] = 0
		}
		if tr.dirtyChainMask != [DirtyChainWords]uint64{} {
			tr.resetCore(ap.prog.numChains, ap.prog.totalStepSlots, 0, ap.prog)
			w.zeroPrevDirty = 0
		}
		w.zeroEOFSubs = touchedSubs
		w.zeroFreqFull = false
		w.cleanupZeroEOFReady(cp, z)
		return 2
	}

	hasCapture := cp.act.has_zero_capture_reg != 0
	captureRID := int(cp.act.zero_capture_reg)
	var captureVal int32
	activeHit := false
	for rw := 0; rw < len(tr.dirtyRegMask); rw++ {
		for rm := tr.dirtyRegMask[rw]; rm != 0; rm &= rm - 1 {
			rid := rw*64 + bits.TrailingZeros64(rm)
			if v := tr.regs[rid]; v != 0 {
				if hasCapture && rid == captureRID {
					captureVal = v
					continue
				}
				activeHit = true
				break
			}
		}
		if activeHit {
			break
		}
	}
	if !activeHit {
		checkDropReject := z.track_only != 0 && cp.act.has_drop_reject != 0
		for fw := tr.dirtyFlagWords & ^uint32(cp.act.fact_word); fw != 0; {
			wi := bits.TrailingZeros32(fw)
			fw &= fw - 1
			fv := tr.flags[wi]
			if (fv & ^uint64(cp.act.zero_allow_flags[wi])) != 0 ||
				(checkDropReject && (fv&uint64(cp.act.drop_reject_flags[wi])) != 0) {
				activeHit = true
				break
			}
		}
	}
	if z.track_only != 0 && captureVal != 0 {
		activeHit = true
	}

	if !activeHit {
		for fw := tr.dirtyFlagWords; fw != 0; {
			wi := bits.TrailingZeros32(fw)
			fw &= fw - 1
			z.flags[wi] = C.uint64_t(tr.flags[wi])
		}
		z.dirty_flag_words = C.uint32_t(tr.dirtyFlagWords)
		z.capture_reg_val = C.int32_t(captureVal)
		w.zeroEOFSubs = touchedSubs
		w.zeroFreqFull = false
		w.cleanupZeroEOFReady(cp, z)
		return 0
	}

	w.zeroEOFSubs = touchedSubs
	w.zeroFreqFull = false
	if z.track_only != 0 {
		w.cleanupZeroEOFReady(cp, z)
		return 2
	}
	if z.has_allow_slots != 0 {
		nCap := int(cp.act.num_zero_capture_slots)
		for si := 0; si < nCap; si++ {
			if sv := int32(z.capture_slots[si]); sv != 0 {
				sid := int(cp.act.zero_capture_slots[si])
				tr.slots[sid] = sv
				tr.dirtySlotMask[sid>>6] |= uint64(1) << (sid & 63)
			}
		}
	}
	return 1
}

// loadZeroEOFReady populates w.zeroLane from a PK_OUT_ACTION_ZERO record
// (e.g., when field_status != 0 bypasses CommitZeroAction) for direct dispatch
// via Fast-path 1a without a C99 re-scan.
func (w *pkWorkerNative) loadZeroEOFReady(cp *C.pk_plan, z *C.pk_action_zero_out) bool {
	if z.track_only != 0 || z.dirty_regs_overflow != 0 {
		return false
	}
	w.populateRegionEOFLane(cp, z)
	zl := w.zeroLane
	tr := &zl.rawTrack
	st := &zl.Stats
	st.RawDecodeFlags = DecodeFlags(z.raw_decode_flags)
	st.Alphas = int(z.alphas)
	st.Digits = int(z.digits)
	st.Slashes = int(z.slashes)
	st.RawIndentedLines = int(z.indented_lines)
	tr.dirtySlotMask = [2]uint64{}
	tr.dirtyChainMask = [DirtyChainWords]uint64{}
	tr.dirtyRegMask = [2]uint64{}
	tr.subAccessMask = 0
	if z.capture_reg_val != 0 && cp.act.has_zero_capture_reg != 0 {
		rid := int(cp.act.zero_capture_reg)
		tr.regs[rid] = int32(z.capture_reg_val)
		tr.dirtyRegMask[rid>>6] |= uint64(1) << (rid & 63)
	}
	if z.has_allow_slots != 0 {
		nCap := int(cp.act.num_zero_capture_slots)
		for si := 0; si < nCap; si++ {
			if sv := int32(z.capture_slots[si]); sv != 0 {
				sid := int(cp.act.zero_capture_slots[si])
				tr.slots[sid] = sv
				tr.dirtySlotMask[sid>>6] |= uint64(1) << (sid & 63)
			}
		}
	}
	w.zeroEOFSubs = 0
	w.zeroFreqFull = false
	return true
}

// populateZeroLaneBody completes w.zeroLane morphology/roles/trans/sketch/Freq
// for an active EOFOnly hit without overwriting tr.flags, tr.unfFlags, or tr.regs.
func (w *pkWorkerNative) populateZeroLaneBody(ap *FlowActionPlan, z *C.pk_action_zero_out, evalSlice []byte, keyOff uint32, byteRef uint8) {
	zl := w.zeroLane
	st := &zl.Stats
	st.Uppers = int(z.uppers)
	st.Lowers = int(z.lowers)
	st.HexChars = int(z.hex_chars)
	st.Vowels = int(z.vowels)
	st.WeirdSpaces = int(z.weird_spaces)
	st.B64Chars = int(z.b64_chars)
	st.Symbols = int(z.symbols)
	st.DistinctSyms = int(z.distinct_syms)
	st.RepeatAdj = int(z.repeat_adj)
	st.PeriodicAdj = int(z.periodic_adj)
	st.TokenSwitches = int(z.token_switches)
	st.CaseFlips = int(z.case_flips)
	st.AlphaAdj = int(z.alpha_adj)
	st.RawMaxBracketNest = int(z.raw_max_nest)
	st.RawBracketImb = int(z.raw_bracket_imb)
	st.LexBracketImb = int(z.raw_bracket_imb)
	st.LexUnclosedQuote = (st.QuotesSingle&1) == 1 || (st.QuotesDouble&1) == 1 || (st.QuotesTick&1) == 1
	zl.longestASCII = int(z.longest_ascii)
	st.HasWinEntropy = z.has_win_entropy != 0
	st.MinWinEntropy = float64(z.min_win_entropy)
	st.MaxWinEntropy = float64(z.max_win_entropy)
	for j := 0; j < 6; j++ {
		st.HeadRoles[j] = int(z.head_roles[j])
		st.TailRoles[j] = int(z.tail_roles[j])
	}
	for j := 0; j < 36; j++ {
		st.Trans[j] = int(z.trans[j])
	}
	if z.sketch_deferred == 2 && len(evalSlice) >= 3 {
		if ap.deferRawSketch {
			zl.rawSketchKeys = nil
			zl.rawSketchBytes = evalSlice
			zl.packedRawKeys = false
			zl.actionSketchKeyOff = keyOff
			zl.actionSketchPacked = uint16(z.bytes_total)
			zl.actionSketchArena = true
			zl.actionSketchByteRef = byteRef
			zl.rawSketch.cnt = int(z.bytes_total)
		} else {
			zl.rawSketchKeys = nil
			zl.rawSketchBytes = nil
			zl.packedRawKeys = false
			zl.actionSketchKeyOff = 0
			zl.actionSketchPacked = 0
			zl.actionSketchArena = false
			zl.actionSketchByteRef = 0
			zl.rawSketch.cnt = 0
			makeByteDeferredSketch(evalSlice, 0, skKindSrcBytes).Write(&st.RawSketch12, false)
		}
	} else if z.sketch_deferred == 1 && z.sketch_key_len != 0 && w.cw.sketch_keys != nil {
		off := uint32(z.sketch_key_off)
		nw := uint32(z.sketch_key_len)
		allKeys := unsafe.Slice((*uint32)(unsafe.Pointer(w.cw.sketch_keys)), off+nw)
		zl.rawSketchKeys = allKeys[off : off+nw]
		zl.rawSketchBytes = nil
		zl.packedRawKeys = true
		zl.actionSketchKeyOff = off
		zl.actionSketchPacked = uint16(z.bytes_total)
		zl.actionSketchArena = true
		zl.actionSketchByteRef = 0
		zl.rawSketch.cnt = int(z.bytes_total)
	} else {
		zl.rawSketchKeys = nil
		zl.rawSketchBytes = nil
		zl.packedRawKeys = false
		zl.actionSketchKeyOff = 0
		zl.actionSketchPacked = 0
		zl.actionSketchArena = false
		zl.actionSketchByteRef = 0
		zl.rawSketch.cnt = 0
		for j := 0; j < 12; j++ {
			st.RawSketch12[j] = float32(z.raw_sketch12[j])
		}
	}
	zl.cachedRawEntropy = float64(z.entropy)
	zl.hasRawEntropy = z.has_entropy != 0
	zl.actionEntropy = ap.histogramEntropy

	st.Freq['>'] = 0
	st.Freq['.'] = 0
	st.Freq['-'] = 0
	st.Freq['_'] = 0
	st.Freq['"'] = 0
	st.Freq['/'] = 0
	for _, b := range evalSlice {
		st.Freq[b]++
	}
	w.zeroFreqFull = true
}

func (w *pkWorkerNative) cleanupZeroEOFReady(cp *C.pk_plan, z *C.pk_action_zero_out) {
	zl := w.zeroLane
	tr := &zl.rawTrack
	st := &zl.Stats
	if w.zeroFreqFull {
		for wi := 0; wi < 4; wi++ {
			base := wi << 6
			for m := uint64(z.raw_byte_mask[wi]); m != 0; m &= m - 1 {
				st.Freq[base|bits.TrailingZeros64(m)] = 0
			}
		}
		w.zeroFreqFull = false
	} else {
		st.Freq['>'] = 0
		st.Freq['.'] = 0
		st.Freq['-'] = 0
		st.Freq['_'] = 0
		st.Freq['"'] = 0
		st.Freq['/'] = 0
	}
	w.clearLoadedZeroRegs(cp, z)
	if (tr.dirtySlotMask[0] | tr.dirtySlotMask[1]) != 0 {
		for sw := 0; sw < 2; sw++ {
			for sm := tr.dirtySlotMask[sw]; sm != 0; sm &= sm - 1 {
				tr.slots[sw*64+bits.TrailingZeros64(sm)] = 0
			}
			tr.dirtySlotMask[sw] = 0
		}
	}
	for rw := 0; rw < len(tr.dirtyRegMask); rw++ {
		for rm := tr.dirtyRegMask[rw]; rm != 0; rm &= rm - 1 {
			tr.regs[rw*64+bits.TrailingZeros64(rm)] = 0
		}
		tr.dirtyRegMask[rw] = 0
	}
	for sm := w.zeroEOFSubs; sm != 0; {
		id := bits.TrailingZeros64(sm)
		sm &= sm - 1
		if id < len(tr.subs) && tr.subs[id] != nil {
			tr.subs[id].Reset()
		}
	}
	w.zeroEOFSubs = 0
	tr.subAccessMask = 0
	w.zeroPrevDirty |= tr.dirtyFlagWords
	zl.rawSketchKeys = nil
	zl.rawSketchBytes = nil
	zl.packedRawKeys = false
	zl.actionSketchKeyOff = 0
	zl.actionSketchPacked = 0
	zl.actionSketchArena = false
	zl.actionSketchByteRef = 0
	zl.rawSketch.cnt = 0
}

func (w *pkWorkerNative) fillCompactZero(prog *Program, z *C.pk_action_zero_out, zeroIdx int32, evalSlice []byte, keyOff uint32, byteRef uint8) *CompactZeroStats {
	c := &w.compactZero
	c.prog = prog
	c.ZeroIdx = zeroIdx
	c.RawByteMask[0] = uint64(z.raw_byte_mask[0])
	c.RawByteMask[1] = uint64(z.raw_byte_mask[1])
	c.RawByteMask[2] = uint64(z.raw_byte_mask[2])
	c.RawByteMask[3] = uint64(z.raw_byte_mask[3])
	c.Flags = (*[FlagWords]uint64)(unsafe.Pointer(&z.flags[0]))
	c.DirtyFlagWords = uint32(z.dirty_flag_words)
	c.RawDecodeFlags = DecodeFlags(z.raw_decode_flags)
	c.BytesTotal = int(z.bytes_total)
	c.RawTrim = TrackTrimStats{
		FirstNonWS:   int(z.first_non_ws),
		LastNonWS:    int(z.last_non_ws),
		TrimLen:      int(z.trim_len),
		LeadWS:       int(z.lead_ws),
		TrailWS:      int(z.trail_ws),
		FirstByte:    byte(z.first_byte),
		LastByte:     byte(z.last_byte),
		TrimSpaces:   int(z.trim_spaces),
		TrimNewlines: int(z.trim_newlines),
		LeadIdent64:  z.lead_ident64 != 0,
	}
	c.ValidUTF8 = z.valid_utf8 != 0
	c.HighBytes = int(z.high_bytes)
	c.Ctrls = int(z.ctrls)
	c.TrackOnly = z.track_only != 0
	c.FreqGt = uint16(z.freq_gt)
	if z.track_only != 0 {
		c.Spaces = int(z.spaces)
		c.MaxWSRun = int(z.max_ws_run)
		c.HeadRoles = nil
		c.TailRoles = nil
		c.Trans = nil
		c.RawSketch12 = nil
		c.Sketch = DeferredSketch12{}
		c.HasEntropy = false
		c.HasWinEntropy = false
		return c
	}
	c.HeadRoles = (*[6]uint16)(unsafe.Pointer(&z.head_roles[0]))
	c.TailRoles = (*[6]uint16)(unsafe.Pointer(&z.tail_roles[0]))
	c.Trans = (*[36]uint16)(unsafe.Pointer(&z.trans[0]))
	if z.sketch_deferred == 2 && len(evalSlice) >= 3 {
		ak := skKindSrcBytes
		if byteRef == 2 {
			ak = skKindDecArena
		}
		c.RawSketch12 = nil
		c.Sketch = makeByteDeferredSketch(evalSlice, keyOff, ak)
	} else if z.sketch_deferred == 1 && z.sketch_key_len != 0 {
		keys := unsafe.Slice((*uint32)(unsafe.Pointer(w.cw.sketch_keys)), int(w.cw.sketch_keys_len))
		off := uint32(z.sketch_key_off)
		nw := uint32(z.sketch_key_len)
		c.RawSketch12 = nil
		c.Sketch = makeKeyDeferredSketch(keys[off:off+nw], off, uint16(z.bytes_total), true)
	} else {
		c.RawSketch12 = (*[12]float32)(unsafe.Pointer(&z.raw_sketch12[0]))
		c.Sketch = DeferredSketch12{}
	}
	c.Entropy = float64(z.entropy)
	c.HasEntropy = z.has_entropy != 0
	c.HasWinEntropy = z.has_win_entropy != 0
	c.MinWinEntropy = float64(z.min_win_entropy)
	c.MaxWinEntropy = float64(z.max_win_entropy)
	c.MaxWSRun = int(z.max_ws_run)
	c.IndentedLines = int(z.indented_lines)
	c.Digits = int(z.digits)
	c.Uppers = int(z.uppers)
	c.Lowers = int(z.lowers)
	c.HexChars = int(z.hex_chars)
	c.Vowels = int(z.vowels)
	c.WeirdSpaces = int(z.weird_spaces)
	c.Alphas = int(z.alphas)
	c.Spaces = int(z.spaces)
	c.B64Chars = int(z.b64_chars)
	c.Symbols = int(z.symbols)
	c.DistinctSyms = int(z.distinct_syms)
	c.Slashes = int(z.slashes)
	c.Backslashes = int(z.backslashes)
	c.QuotesSingle = int(z.q_single)
	c.QuotesDouble = int(z.q_double)
	c.QuotesTick = int(z.q_tick)
	c.RepeatAdj = int(z.repeat_adj)
	c.PeriodicAdj = int(z.periodic_adj)
	c.TokenSwitches = int(z.token_switches)
	c.CaseFlips = int(z.case_flips)
	c.AlphaAdj = int(z.alpha_adj)
	c.RawMaxNest = int(z.raw_max_nest)
	c.RawBracketImb = int(z.raw_bracket_imb)
	c.LongestASCII = int(z.longest_ascii)
	c.FreqDot = uint16(z.freq_dot)
	c.FreqDash = uint16(z.freq_dash)
	c.FreqPct = uint16(z.freq_pct)
	c.HasAllowSlots = z.has_allow_slots != 0
	if c.HasAllowSlots {
		c.FreqSemi = uint16(z.freq_semi)
		c.FreqComma = uint16(z.freq_comma)
		c.FreqLBrace = uint16(z.freq_lbrace)
		c.CaptureSlots[0] = uint16(z.capture_slots[0])
		c.CaptureSlots[1] = uint16(z.capture_slots[1])
		c.CaptureSlots[2] = uint16(z.capture_slots[2])
		c.CaptureSlots[3] = uint16(z.capture_slots[3])
	}
	c.CaptureReg = int32(z.capture_reg_val)
	c.B64Len = int(z.b64_len)
	c.B64ArenaOff = uint32(z.b64_arena_off)
	c.B64PfxDecoded = z.b64_pfx_ok != 0
	c.B64MaskHit = z.b64_mask_hit != 0
	c.B64Buf = nil
	c.RunHit = z.run_hit != 0
	c.Dec = nil
	return c
}

// runB64ZeroPendingEOF evaluates regionEOF and EOFOnly submachines on BOTH
// TrackRaw (if z.pending_eof_subs != 0) and TrackBase64 (if z.b64_pending_eof_subs != 0)
// for a PK_OUT_ACTION_B64_ZERO record.
// Returns 0 if both tracks remain zero-effects (CommitZeroAction can proceed; w.zeroLane is clean),
// or 2 if fallback to full deliverWithSel is required (w.zeroLane is clean).
func (w *pkWorkerNative) runB64ZeroPendingEOF(
	cp *C.pk_plan,
	ap *FlowActionPlan,
	z *C.pk_action_zero_out,
	evalSlice []byte,
	b64Slice []byte,
) int {
	if z.pending_eof_subs != 0 {
		out := w.runZeroPendingEOF(cp, ap, z, evalSlice)
		if out == 1 {
			w.cleanupZeroEOFReady(cp, z)
			return 2
		}
		if out != 0 {
			return 2
		}
	}
	b64Pending := uint64(z.b64_pending_eof_subs)
	if b64Pending == 0 {
		return 0
	}
	zl := w.zeroLane
	btr := zl.b64Track.trackRuntime
	if btr == nil || len(b64Slice) == 0 {
		return 2
	}
	st := &zl.Stats
	st.BytesTotal = len(evalSlice)
	st.B64Len = len(b64Slice)
	st.HasFences = false
	st.RawByteMask[0] = uint64(z.raw_byte_mask[0])
	st.RawByteMask[1] = uint64(z.raw_byte_mask[1])
	st.RawByteMask[2] = uint64(z.raw_byte_mask[2])
	st.RawByteMask[3] = uint64(z.raw_byte_mask[3])
	st.RawTrim.FirstByte = byte(z.first_byte)
	st.RawTrim.LastByte = byte(z.last_byte)
	st.RawTrim.TrimLen = int(z.trim_len)

	bLen := len(b64Slice)
	zl.actx = ActionCtx{
		sc: zl, tr: btr, trackKind: TrackBase64,
		raw: evalSlice, trackBuf: b64Slice,
		mFrom: bLen, mTo: bLen, rawFrom: len(evalSlice), rawTo: len(evalSlice),
	}
	rem := b64Pending
	if ap.prog.regionEOF != nil {
		rem = ap.prog.regionEOF(&zl.actx, rem, 0)
	}
	if rem == 0 {
		st.B64Len = 0
		return 0
	}
	btr.dirtySlotMask = [2]uint64{}
	btr.dirtyChainMask = [DirtyChainWords]uint64{}
	btr.dirtyRegMask = [2]uint64{}
	btr.dirtyFlagWords = 0
	btr.subAccessMask = 0
	for sm := rem; sm != 0; {
		id := bits.TrailingZeros64(sm)
		sm &= sm - 1
		if id < len(btr.subs) && btr.subs[id] != nil {
			btr.subs[id].OnEOF(&zl.actx)
		}
	}
	touched := rem | btr.subAccessMask
	active := (btr.dirtySlotMask[0]|btr.dirtySlotMask[1]) != 0 || btr.dirtyChainMask != [DirtyChainWords]uint64{}
	if !active {
		for rw := 0; rw < len(btr.dirtyRegMask) && !active; rw++ {
			for rm := btr.dirtyRegMask[rw]; rm != 0; rm &= rm - 1 {
				if btr.regs[rw*64+bits.TrailingZeros64(rm)] != 0 {
					active = true
					break
				}
			}
		}
	}
	if !active {
		for fw := btr.dirtyFlagWords & ^uint32(cp.act.fact_word); fw != 0; {
			wi := bits.TrailingZeros32(fw)
			fw &= fw - 1
			if (btr.flags[wi] & ^uint64(cp.act.zero_allow_flags[wi])) != 0 {
				active = true
				break
			}
		}
	}
	// Clean btr back to spotless state.
	for fw := btr.dirtyFlagWords; fw != 0; fw &= fw - 1 {
		wi := bits.TrailingZeros32(fw)
		btr.flags[wi] = 0
		btr.unfFlags[wi] = 0
	}
	btr.dirtyFlagWords = 0
	for rw := 0; rw < len(btr.dirtyRegMask); rw++ {
		for rm := btr.dirtyRegMask[rw]; rm != 0; rm &= rm - 1 {
			btr.regs[rw*64+bits.TrailingZeros64(rm)] = 0
		}
		btr.dirtyRegMask[rw] = 0
	}
	for sw := 0; sw < 2; sw++ {
		for sm := btr.dirtySlotMask[sw]; sm != 0; sm &= sm - 1 {
			btr.slots[sw*64+bits.TrailingZeros64(sm)] = 0
		}
		btr.dirtySlotMask[sw] = 0
	}
	if btr.dirtyChainMask != [DirtyChainWords]uint64{} {
		btr.resetCore(ap.prog.numChains, ap.prog.totalStepSlots, 0, ap.prog)
	}
	for sm := touched; sm != 0; {
		id := bits.TrailingZeros64(sm)
		sm &= sm - 1
		if id < len(btr.subs) && btr.subs[id] != nil {
			btr.subs[id].Reset()
		}
	}
	btr.subAccessMask = 0
	st.B64Len = 0
	if active {
		return 2
	}
	return 0
}

func (w *pkWorkerNative) fillCompactDecZero(prog *Program, z *C.pk_action_zero_out, dz *C.pk_action_dec_zero_out, zeroIdx int32) *CompactZeroStats {
	c := w.fillCompactZero(prog, z, zeroIdx, nil, 0, 0)
	c.RawSketch12 = nil
	c.Sketch = DeferredSketch12{}
	d := &w.compactDecZero
	d.prog = prog
	d.NormByteMask[0] = uint64(dz.norm_byte_mask[0])
	d.NormByteMask[1] = uint64(dz.norm_byte_mask[1])
	d.NormByteMask[2] = uint64(dz.norm_byte_mask[2])
	d.NormByteMask[3] = uint64(dz.norm_byte_mask[3])
	d.Flags = (*[FlagWords]uint64)(unsafe.Pointer(&dz.dec_flags[0]))
	d.NormSketch12 = (*[12]float32)(unsafe.Pointer(&dz.norm_sketch12[0]))
	d.DirtyFlagWords = uint32(dz.dec_dirty_flag_words)
	d.NormDecodeFlags = DecodeFlags(dz.norm_decode_flags)
	d.NormTrim = TrackTrimStats{
		FirstNonWS:   int(dz.nt_first_non_ws),
		LastNonWS:    int(dz.nt_last_non_ws),
		TrimLen:      int(dz.nt_trim_len),
		LeadWS:       int(dz.nt_lead_ws),
		TrailWS:      int(dz.nt_trail_ws),
		FirstByte:    byte(dz.nt_first_byte),
		LastByte:     byte(dz.nt_last_byte),
		TrimSpaces:   int(dz.nt_trim_spaces),
		TrimNewlines: int(dz.nt_trim_newlines),
		LeadIdent64:  dz.nt_lead_ident64 != 0,
	}
	d.NormLen = int(dz.norm_len)
	d.URLEncBytes = int(dz.url_enc_bytes)
	d.HTMLEntCount = int(dz.html_ent_count)
	d.HexUniEsc = int(dz.hex_uni_esc)
	d.JSONASCIIEscapes = int(dz.json_ascii_escapes)
	d.HTMLNumericASCII = int(dz.html_numeric_ascii)
	d.EvasionUnicodeHits = int(dz.confusable_seq_hits)
	d.BidiMarkHits = int(dz.bidi_mark_hits)
	d.LatinFoldHits = int(dz.latin_fold_hits)
	d.LatinInfixHits = int(dz.latin_infix_hits)
	d.CommentHits = int(dz.comment_hits)
	d.NullBytes = int(dz.null_bytes)
	d.NestedLayers = int(dz.nested_layers)
	d.NormDigits = int(dz.norm_digits)
	d.NormAlphas = int(dz.norm_alphas)
	d.NormVowels = int(dz.norm_vowels)
	d.NormBlanks = int(dz.norm_blanks)
	d.NormSpaces = int(dz.norm_spaces)
	d.NormNewlines = int(dz.norm_newlines)
	d.NormSlashes = int(dz.norm_slashes)
	d.NormHighBytes = int(dz.norm_high_bytes)
	d.NormLetterBytes = int(dz.norm_letter_bytes)
	d.NormOverlongLeads = int(dz.norm_overlong_leads)
	d.NormSymbols = int(dz.norm_symbols)
	d.NormMaxWSRun = int(dz.nt_max_ws_run)
	d.NormIndentedLines = int(dz.nt_indented_lines)
	d.RawCatMask = uint16(dz.raw_cat_mask)
	d.DecCatMask = uint16(dz.dec_cat_mask)
	d.HasAllowSlots = dz.dec_has_allow_slots != 0
	if d.HasAllowSlots {
		d.NormPrefix = unpackPrefix(uint64(dz.norm_prefix_sum))
		d.CaptureSlots[0] = uint16(dz.dec_capture_slots[0])
		d.CaptureSlots[1] = uint16(dz.dec_capture_slots[1])
		d.CaptureSlots[2] = uint16(dz.dec_capture_slots[2])
		d.CaptureSlots[3] = uint16(dz.dec_capture_slots[3])
	}
	d.CaptureReg = int32(dz.dec_capture_reg_val)
	d.NormValidUTF8 = dz.norm_valid_utf8 != 0
	d.QueryPlusDecoded = dz.query_plus_decoded != 0
	d.SingleLayerURL = dz.single_layer_url != 0
	d.URLDecodedUpper = dz.url_decoded_upper != 0
	c.Dec = d
	return c
}

func (w *pkWorkerNative) populateDecZeroStats(dz *C.pk_action_dec_zero_out) {
	w.zeroLane.statsDirtyNorm = true
	st := &w.zeroLane.Stats
	st.HasDecoded = true
	st.NormLen = int(dz.norm_len)
	st.NormByteMask[0] = uint64(dz.norm_byte_mask[0])
	st.NormByteMask[1] = uint64(dz.norm_byte_mask[1])
	st.NormByteMask[2] = uint64(dz.norm_byte_mask[2])
	st.NormByteMask[3] = uint64(dz.norm_byte_mask[3])
	st.NormTrim = TrackTrimStats{
		FirstNonWS:   int(dz.nt_first_non_ws),
		LastNonWS:    int(dz.nt_last_non_ws),
		TrimLen:      int(dz.nt_trim_len),
		LeadWS:       int(dz.nt_lead_ws),
		TrailWS:      int(dz.nt_trail_ws),
		FirstByte:    byte(dz.nt_first_byte),
		LastByte:     byte(dz.nt_last_byte),
		TrimSpaces:   int(dz.nt_trim_spaces),
		TrimNewlines: int(dz.nt_trim_newlines),
		LeadIdent64:  dz.nt_lead_ident64 != 0,
	}
	st.NormDecodeFlags = DecodeFlags(dz.norm_decode_flags)
	st.NormPrefix = unpackPrefix(uint64(dz.norm_prefix_sum))
	st.URLEncBytes = int(dz.url_enc_bytes)
	st.HTMLEntCount = int(dz.html_ent_count)
	st.HexUniEsc = int(dz.hex_uni_esc)
	st.JSONASCIIEscapes = int(dz.json_ascii_escapes)
	st.HTMLNumericASCII = int(dz.html_numeric_ascii)
	st.EvasionUnicodeHits = int(dz.confusable_seq_hits)
	st.BidiMarkHits = int(dz.bidi_mark_hits)
	st.LatinFoldHits = int(dz.latin_fold_hits)
	st.LatinInfixHits = int(dz.latin_infix_hits)
	st.CommentHits = int(dz.comment_hits)
	st.NullBytes = int(dz.null_bytes)
	st.NestedLayers = int(dz.nested_layers)
	st.NormDigits = int(dz.norm_digits)
	st.NormAlphas = int(dz.norm_alphas)
	st.NormVowels = int(dz.norm_vowels)
	st.NormBlanks = int(dz.norm_blanks)
	st.NormSpaces = int(dz.norm_spaces)
	st.NormNewlines = int(dz.norm_newlines)
	st.NormSlashes = int(dz.norm_slashes)
	st.NormHighBytes = int(dz.norm_high_bytes)
	st.NormLetterBytes = int(dz.norm_letter_bytes)
	st.NormOverlongLeads = int(dz.norm_overlong_leads)
	st.NormSymbols = int(dz.norm_symbols)
	st.NormMaxWSRun = int(dz.nt_max_ws_run)
	st.NormIndentedLines = int(dz.nt_indented_lines)
	st.NormValidUTF8 = dz.norm_valid_utf8 != 0
	st.QueryPlusDecoded = dz.query_plus_decoded != 0
	st.SingleLayerURL = dz.single_layer_url != 0
	st.URLDecodedUpper = dz.url_decoded_upper != 0
}

func (w *pkWorkerNative) clearDecZeroStats() {
	w.zeroLane.statsDirtyNorm = false
	st := &w.zeroLane.Stats
	st.HasDecoded = false
	st.NormLen = 0
	st.NormByteMask = [4]uint64{}
	st.NormTrim = TrackTrimStats{FirstNonWS: -1, LastNonWS: -1}
	st.NormDecodeFlags = 0
	st.NormPrefix = [4]uint16{}
	st.URLEncBytes = 0
	st.HTMLEntCount = 0
	st.HexUniEsc = 0
	st.JSONASCIIEscapes = 0
	st.HTMLNumericASCII = 0
	st.EvasionUnicodeHits = 0
	st.BidiMarkHits = 0
	st.LatinFoldHits = 0
	st.LatinInfixHits = 0
	st.CommentHits = 0
	st.NullBytes = 0
	st.NestedLayers = 0
	st.NormDigits = 0
	st.NormAlphas = 0
	st.NormVowels = 0
	st.NormBlanks = 0
	st.NormSpaces = 0
	st.NormNewlines = 0
	st.NormSlashes = 0
	st.NormHighBytes = 0
	st.NormLetterBytes = 0
	st.NormOverlongLeads = 0
	st.NormSymbols = 0
	st.NormMaxWSRun = 0
	st.NormIndentedLines = 0
	st.NormValidUTF8 = true
	st.QueryPlusDecoded = false
	st.SingleLayerURL = false
	st.URLDecodedUpper = false
	st.Q1Changed = false
	st.Q1Len = 0
	st.Q1NulCount = 0
	st.Q1ByteMask = [4]uint64{}
}

// loadAndRunCompactHit loads a completed chain-free C99 compact hit (Tier 1 raw or
// Tier 2 fused raw+decoded) into w.zeroLane, populates full st.Freq BEFORE OnEOF,
// and executes pending EOFOnly submachines in exact rawPre -> dec -> rawPost order.
// Returns true if w.zeroLane is ready for direct dispatch; returns false (with w.zeroLane
// cleaned) if an OnEOF submachine unexpectedly mutated chains and fallback is required.
func (w *pkWorkerNative) loadAndRunCompactHit(
	ap *FlowActionPlan,
	ch *C.pk_action_compact_hit,
	compactChains []C.pk_compact_chain,
	z *C.pk_action_zero_out,
	dz *C.pk_action_dec_zero_out,
	evalSlice []byte,
	normSlice []byte,
	keyOff uint32,
	byteRef uint8,
) bool {
	zl := w.zeroLane
	tr := &zl.rawTrack
	st := &zl.Stats
	isDec := dz != nil

	// Clear prior dirty flags on rawTrack and load new flags.
	if pf := w.zeroPrevDirty; pf != 0 {
		for pf != 0 {
			wi := bits.TrailingZeros32(pf)
			pf &= pf - 1
			tr.flags[wi] = 0
			tr.unfFlags[wi] = 0
		}
	}
	dfw := uint32(z.dirty_flag_words)
	tr.dirtyFlagWords = dfw
	for fw := dfw; fw != 0; {
		wi := bits.TrailingZeros32(fw)
		fw &= fw - 1
		v := uint64(z.flags[wi])
		tr.flags[wi] = v
		tr.unfFlags[wi] = v
	}
	w.zeroPrevDirty = dfw
	tr.c99EOFDone = true
	tr.dirtySlotMask = [2]uint64{}
	tr.dirtyChainMask = [DirtyChainWords]uint64{}
	tr.dirtyRegMask = [2]uint64{}
	tr.subAccessMask = 0
	for si := 0; si < int(ch.raw_num_slots); si++ {
		sid := int(ch.raw_slot_ids[si])
		tr.slots[sid] = int32(ch.raw_slot_vals[si])
		tr.dirtySlotMask[sid>>6] |= uint64(1) << (sid & 63)
	}
	for ri := 0; ri < int(ch.raw_num_regs); ri++ {
		rid := int(ch.raw_reg_ids[ri])
		tr.regs[rid] = int32(ch.raw_reg_vals[ri])
		tr.dirtyRegMask[rid>>6] |= uint64(1) << (rid & 63)
	}
	rawCatMask := uint16(ch.raw_dirty_cat_mask)
	tr.dirtyCatMask = rawCatMask
	for cm := rawCatMask; cm != 0; cm &= cm - 1 {
		c := bits.TrailingZeros16(cm)
		tr.catHits[c] = uint16(ch.raw_cat_hits[c])
	}
	rawBgRow := uint16(ch.raw_dirty_bigram_row)
	tr.dirtyBigramRow = rawBgRow
	for bi := 0; bi < int(ch.raw_num_bigrams); bi++ {
		k := ch.raw_bigram_key[bi]
		tr.bigram[k>>4][k&15] = uint16(ch.raw_bigram_val[bi])
	}
	var packedRawChains [DirtyChainWords]uint64
	rawNumChains := int(ch.raw_num_chains)
	rawChainOff := int(ch.raw_chain_off)
	for ci := 0; ci < rawNumChains; ci++ {
		cc := &compactChains[rawChainOff+ci]
		cid := int(cc.cid)
		bit := uint64(1) << (cid & 63)
		tr.dirtyChainMask[cid>>6] |= bit
		packedRawChains[cid>>6] |= bit
		tr.lastHitEnd[cid] = int32(cc.last_hit_end)
		tr.lastUnfencedEnd[cid] = int32(cc.last_unfenced_end)
		tr.unfencedSpanFrom[cid] = int32(cc.unfenced_span_from)
		tr.unfencedSpanTo[cid] = int32(cc.unfenced_span_to)
		tr.firstUnfSpanFrom[cid] = int32(cc.first_span_from)
		tr.firstUnfSpanTo[cid] = int32(cc.first_span_to)
		tr.chainHits[cid] = uint16(cc.chain_hits)
		tr.unfencedHits[cid] = uint16(cc.unfenced_hits)
		tr.fencedHits[cid] = uint16(cc.fenced_hits)
		tr.maxStepReached[cid] = uint8(cc.max_step_reached)
		tr.maxUnfencedStep[cid] = uint8(cc.max_unfenced_step)
	}

	// Populate complete raw StreamStats + full st.Freq BEFORE regionEOF/OnEOF.
	zl.statsDirtyMorph = true
	st.BytesTotal = int(z.bytes_total)
	st.RawByteMask[0] = uint64(z.raw_byte_mask[0])
	st.RawByteMask[1] = uint64(z.raw_byte_mask[1])
	st.RawByteMask[2] = uint64(z.raw_byte_mask[2])
	st.RawByteMask[3] = uint64(z.raw_byte_mask[3])
	st.RawTrim = TrackTrimStats{
		FirstNonWS:   int(z.first_non_ws),
		LastNonWS:    int(z.last_non_ws),
		TrimLen:      int(z.trim_len),
		LeadWS:       int(z.lead_ws),
		TrailWS:      int(z.trail_ws),
		FirstByte:    byte(z.first_byte),
		LastByte:     byte(z.last_byte),
		TrimSpaces:   int(z.trim_spaces),
		TrimNewlines: int(z.trim_newlines),
		LeadIdent64:  z.lead_ident64 != 0,
	}
	st.ValidUTF8 = z.valid_utf8 != 0
	st.HighBytes = int(z.high_bytes)
	st.Ctrls = int(z.ctrls)
	st.RawDecodeFlags = DecodeFlags(z.raw_decode_flags)
	st.Alphas = int(z.alphas)
	st.Digits = int(z.digits)
	st.Spaces = int(z.spaces)
	st.Slashes = int(z.slashes)
	st.Backslashes = int(z.backslashes)
	st.QuotesSingle = int(z.q_single)
	st.QuotesDouble = int(z.q_double)
	st.QuotesTick = int(z.q_tick)
	st.RawMaxWSRun = int(z.max_ws_run)
	st.RawIndentedLines = int(z.indented_lines)
	st.HasFences = false
	st.B64Len = 0
	if !isDec {
		st.CommentHits = 0
		st.HexUniEsc = 0
		st.URLEncBytes = 0
		st.HTMLEntCount = 0
		st.EvasionUnicodeHits = 0
		st.BidiMarkHits = 0
		st.LatinFoldHits = 0
		st.LatinInfixHits = 0
		st.NestedLayers = 0
		st.NullBytes = 0
		st.HasDecoded = false
	}
	w.populateZeroLaneBody(ap, z, evalSlice, keyOff, byteRef)

	var dtr *trackRuntime
	if isDec {
		dtr = zl.decTrack.trackRuntime
		if dtr == nil {
			w.cleanupCompactHit(ap, z, false)
			return false
		}
		w.populateDecZeroStats(dz)
		st.Q1Changed = true
		st.Q1Len = int(ch.q1_len)
		st.Q1NulCount = int(ch.q1_nul_count)
		st.Q1ByteMask[0] = uint64(ch.q1_byte_mask[0])
		st.Q1ByteMask[1] = uint64(ch.q1_byte_mask[1])
		st.Q1ByteMask[2] = uint64(ch.q1_byte_mask[2])
		st.Q1ByteMask[3] = uint64(ch.q1_byte_mask[3])
		for j := 0; j < 12; j++ {
			st.NormSketch12[j] = float32(dz.norm_sketch12[j])
		}
		zl.statsDirtyNormSketch = true
		if pf := w.zeroDecPrevDirty; pf != 0 {
			for pf != 0 {
				wi := bits.TrailingZeros32(pf)
				pf &= pf - 1
				dtr.flags[wi] = 0
				dtr.unfFlags[wi] = 0
			}
		}
		ddfw := uint32(dz.dec_dirty_flag_words)
		dtr.dirtyFlagWords = ddfw
		for fw := ddfw; fw != 0; {
			wi := bits.TrailingZeros32(fw)
			fw &= fw - 1
			v := uint64(dz.dec_flags[wi])
			dtr.flags[wi] = v
			dtr.unfFlags[wi] = v
		}
		w.zeroDecPrevDirty = ddfw
		dtr.c99EOFDone = true
		dtr.dirtySlotMask = [2]uint64{}
		dtr.dirtyChainMask = [DirtyChainWords]uint64{}
		dtr.dirtyRegMask = [2]uint64{}
		dtr.subAccessMask = 0
		for si := 0; si < int(ch.dec_num_slots); si++ {
			sid := int(ch.dec_slot_ids[si])
			dtr.slots[sid] = int32(ch.dec_slot_vals[si])
			dtr.dirtySlotMask[sid>>6] |= uint64(1) << (sid & 63)
		}
		for ri := 0; ri < int(ch.dec_num_regs); ri++ {
			rid := int(ch.dec_reg_ids[ri])
			dtr.regs[rid] = int32(ch.dec_reg_vals[ri])
			dtr.dirtyRegMask[rid>>6] |= uint64(1) << (rid & 63)
		}
		decCatMask := uint16(ch.dec_dirty_cat_mask)
		dtr.dirtyCatMask = decCatMask
		for cm := decCatMask; cm != 0; cm &= cm - 1 {
			c := bits.TrailingZeros16(cm)
			dtr.catHits[c] = uint16(ch.dec_cat_hits[c])
		}
		decBgRow := uint16(ch.dec_dirty_bigram_row)
		dtr.dirtyBigramRow = decBgRow
		for bi := 0; bi < int(ch.dec_num_bigrams); bi++ {
			k := ch.dec_bigram_key[bi]
			dtr.bigram[k>>4][k&15] = uint16(ch.dec_bigram_val[bi])
		}
	}
	var packedDecChains [DirtyChainWords]uint64
	decNumChains := 0
	decChainOff := int(ch.dec_chain_off)
	if isDec {
		decNumChains = int(ch.dec_num_chains)
		for ci := 0; ci < decNumChains; ci++ {
			cc := &compactChains[decChainOff+ci]
			cid := int(cc.cid)
			bit := uint64(1) << (cid & 63)
			dtr.dirtyChainMask[cid>>6] |= bit
			packedDecChains[cid>>6] |= bit
			dtr.lastHitEnd[cid] = int32(cc.last_hit_end)
			dtr.lastUnfencedEnd[cid] = int32(cc.last_unfenced_end)
			dtr.unfencedSpanFrom[cid] = int32(cc.unfenced_span_from)
			dtr.unfencedSpanTo[cid] = int32(cc.unfenced_span_to)
			dtr.firstUnfSpanFrom[cid] = int32(cc.first_span_from)
			dtr.firstUnfSpanTo[cid] = int32(cc.first_span_to)
			dtr.chainHits[cid] = uint16(cc.chain_hits)
			dtr.unfencedHits[cid] = uint16(cc.unfenced_hits)
			dtr.fencedHits[cid] = uint16(cc.fenced_hits)
			dtr.maxStepReached[cid] = uint8(cc.max_step_reached)
			dtr.maxUnfencedStep[cid] = uint8(cc.max_unfenced_step)
		}
	}

	// Execute pending EOFOnly submachines in exact rawPre -> dec -> rawPost order.
	evalLen := len(evalSlice)
	rawPending := uint64(z.pending_eof_subs)
	rawPre := rawPending &^ ap.prog.subPostDecodeEOFMask
	rawPost := rawPending & ap.prog.subPostDecodeEOFMask
	var rawTouched uint64
	if rawPre != 0 {
		zl.actx = ActionCtx{
			sc: zl, tr: tr, trackKind: TrackRaw,
			raw: evalSlice, trackBuf: evalSlice,
			mFrom: evalLen, mTo: evalLen, rawFrom: evalLen, rawTo: evalLen,
		}
		rem := rawPre
		if ap.prog.regionEOF != nil {
			rem = ap.prog.regionEOF(&zl.actx, rem, 0)
		}
		for sm := rem; sm != 0; {
			id := bits.TrailingZeros64(sm)
			sm &= sm - 1
			if id < len(tr.subs) && tr.subs[id] != nil {
				tr.subs[id].OnEOF(&zl.actx)
			}
		}
		rawTouched |= rem | tr.subAccessMask
	}
	if rawNumChains > 0 {
		for ci := 0; ci < rawNumChains; ci++ {
			cid := int(compactChains[rawChainOff+ci].cid)
			inv := ap.prog.invTotalSteps[cid]
			if ms := tr.maxStepReached[cid]; ms > 0 {
				tr.chainDepth[cid] = float32(ms) * inv
			}
			if mu := tr.maxUnfencedStep[cid]; mu > 0 {
				tr.unfencedDepth[cid] = float32(mu) * inv
			}
		}
		ap.prog.finishTrackEnclosures(tr, evalSlice, &st.RawByteMask)
	}
	var decTouched uint64
	if isDec {
		if decPending := uint64(dz.dec_pending_eof_subs); decPending != 0 {
			nLen := len(normSlice)
			zl.actx = ActionCtx{
				sc: zl, tr: dtr, trackKind: TrackDecoded,
				raw: evalSlice, trackBuf: normSlice,
				mFrom: nLen, mTo: nLen, rawFrom: evalLen, rawTo: evalLen,
			}
			rem := decPending
			if ap.prog.regionEOF != nil {
				rem = ap.prog.regionEOF(&zl.actx, rem, 0)
			}
			for sm := rem; sm != 0; {
				id := bits.TrailingZeros64(sm)
				sm &= sm - 1
				if id < len(dtr.subs) && dtr.subs[id] != nil {
					dtr.subs[id].OnEOF(&zl.actx)
				}
			}
			decTouched |= rem | dtr.subAccessMask
		}
		if decNumChains > 0 {
			for ci := 0; ci < decNumChains; ci++ {
				cid := int(compactChains[decChainOff+ci].cid)
				inv := ap.prog.invTotalSteps[cid]
				if ms := dtr.maxStepReached[cid]; ms > 0 {
					dtr.chainDepth[cid] = float32(ms) * inv
				}
				if mu := dtr.maxUnfencedStep[cid]; mu > 0 {
					dtr.unfencedDepth[cid] = float32(mu) * inv
				}
			}
			ap.prog.finishTrackEnclosures(dtr, normSlice, &st.NormByteMask)
		}
	}
	if rawPost != 0 {
		zl.actx = ActionCtx{
			sc: zl, tr: tr, trackKind: TrackRaw,
			raw: evalSlice, trackBuf: evalSlice,
			mFrom: evalLen, mTo: evalLen, rawFrom: evalLen, rawTo: evalLen,
		}
		rem := rawPost
		if ap.prog.regionEOF != nil {
			rem = ap.prog.regionEOF(&zl.actx, rem, 0)
		}
		for sm := rem; sm != 0; {
			id := bits.TrailingZeros64(sm)
			sm &= sm - 1
			if id < len(tr.subs) && tr.subs[id] != nil {
				tr.subs[id].OnEOF(&zl.actx)
			}
		}
		rawTouched |= rem | tr.subAccessMask
	}
	w.zeroEOFSubs = rawTouched
	w.zeroDecEOFSubs = decTouched
	w.zeroPrevDirty |= tr.dirtyFlagWords
	if isDec {
		w.zeroDecPrevDirty |= dtr.dirtyFlagWords
	}
	if tr.dirtyChainMask != packedRawChains || (isDec && dtr.dirtyChainMask != packedDecChains) {
		if ap != nil {
			if tr.dirtyChainMask != [DirtyChainWords]uint64{} {
				tr.resetCore(ap.prog.numChains, ap.prog.totalStepSlots, 0, ap.prog)
				w.zeroPrevDirty = 0
			}
			if isDec && dtr.dirtyChainMask != [DirtyChainWords]uint64{} {
				dtr.resetCore(ap.prog.numChains, ap.prog.totalStepSlots, 0, ap.prog)
				w.zeroDecPrevDirty = 0
			}
		}
		w.cleanupCompactHit(ap, z, isDec)
		return false
	}
	return true
}

func (w *pkWorkerNative) cleanupCompactHit(ap *FlowActionPlan, z *C.pk_action_zero_out, isDec bool) {
	zl := w.zeroLane
	tr := &zl.rawTrack
	st := &zl.Stats
	if w.zeroFreqFull {
		for wi := 0; wi < 4; wi++ {
			base := wi << 6
			for m := uint64(z.raw_byte_mask[wi]); m != 0; m &= m - 1 {
				st.Freq[base|bits.TrailingZeros64(m)] = 0
			}
		}
		w.zeroFreqFull = false
	}
	for cm := tr.dirtyCatMask; cm != 0; cm &= cm - 1 {
		tr.catHits[bits.TrailingZeros16(cm)] = 0
	}
	tr.dirtyCatMask = 0
	for bm := tr.dirtyBigramRow; bm != 0; bm &= bm - 1 {
		tr.bigram[bits.TrailingZeros16(bm)] = [16]uint16{}
	}
	tr.dirtyBigramRow = 0
	if (tr.dirtySlotMask[0] | tr.dirtySlotMask[1]) != 0 {
		for sw := 0; sw < 2; sw++ {
			for sm := tr.dirtySlotMask[sw]; sm != 0; sm &= sm - 1 {
				tr.slots[sw*64+bits.TrailingZeros64(sm)] = 0
			}
			tr.dirtySlotMask[sw] = 0
		}
	}
	for rw := 0; rw < len(tr.dirtyRegMask); rw++ {
		for rm := tr.dirtyRegMask[rw]; rm != 0; rm &= rm - 1 {
			tr.regs[rw*64+bits.TrailingZeros64(rm)] = 0
		}
		tr.dirtyRegMask[rw] = 0
	}
	if tr.dirtyChainMask != [DirtyChainWords]uint64{} {
		nc := len(tr.chainHits)
		for cw := 0; cw < DirtyChainWords; cw++ {
			for cm := tr.dirtyChainMask[cw]; cm != 0; {
				cid := (cw << 6) + bits.TrailingZeros64(cm)
				cm &= cm - 1
				if cid >= nc {
					break
				}
				tr.lastHitEnd[cid] = -1
				tr.lastUnfencedEnd[cid] = -1
				tr.unfencedSpanFrom[cid] = -1
				tr.unfencedSpanTo[cid] = -1
				tr.firstUnfSpanFrom[cid] = -1
				tr.firstUnfSpanTo[cid] = -1
				tr.chainHits[cid] = 0
				tr.unfencedHits[cid] = 0
				tr.fencedHits[cid] = 0
				tr.maxStepReached[cid] = 0
				tr.maxUnfencedStep[cid] = 0
				tr.chainDepth[cid] = 0
				tr.unfencedDepth[cid] = 0
				tr.firstEncl[cid] = 0
				tr.lastEncl[cid] = 0
				tr.rawEncl[cid] = 0
				tr.cellClasses[cid] = 0
				tr.rawCellClasses[cid] = 0
			}
			tr.dirtyChainMask[cw] = 0
		}
	}
	for sm := w.zeroEOFSubs; sm != 0; {
		id := bits.TrailingZeros64(sm)
		sm &= sm - 1
		if id < len(tr.subs) && tr.subs[id] != nil {
			tr.subs[id].Reset()
		}
	}
	w.zeroEOFSubs = 0
	tr.subAccessMask = 0
	w.zeroPrevDirty |= tr.dirtyFlagWords
	zl.rawSketchKeys = nil
	zl.rawSketchBytes = nil
	zl.packedRawKeys = false
	zl.actionSketchKeyOff = 0
	zl.actionSketchPacked = 0
	zl.actionSketchArena = false
	zl.actionSketchByteRef = 0
	zl.rawSketch.cnt = 0

	if isDec {
		if dtr := zl.decTrack.trackRuntime; dtr != nil {
			for cm := dtr.dirtyCatMask; cm != 0; cm &= cm - 1 {
				dtr.catHits[bits.TrailingZeros16(cm)] = 0
			}
			dtr.dirtyCatMask = 0
			for bm := dtr.dirtyBigramRow; bm != 0; bm &= bm - 1 {
				dtr.bigram[bits.TrailingZeros16(bm)] = [16]uint16{}
			}
			dtr.dirtyBigramRow = 0
			if (dtr.dirtySlotMask[0] | dtr.dirtySlotMask[1]) != 0 {
				for sw := 0; sw < 2; sw++ {
					for sm := dtr.dirtySlotMask[sw]; sm != 0; sm &= sm - 1 {
						dtr.slots[sw*64+bits.TrailingZeros64(sm)] = 0
					}
					dtr.dirtySlotMask[sw] = 0
				}
			}
			for rw := 0; rw < len(dtr.dirtyRegMask); rw++ {
				for rm := dtr.dirtyRegMask[rw]; rm != 0; rm &= rm - 1 {
					dtr.regs[rw*64+bits.TrailingZeros64(rm)] = 0
				}
				dtr.dirtyRegMask[rw] = 0
			}
			if dtr.dirtyChainMask != [DirtyChainWords]uint64{} {
				nc := len(dtr.chainHits)
				for cw := 0; cw < DirtyChainWords; cw++ {
					for cm := dtr.dirtyChainMask[cw]; cm != 0; {
						cid := (cw << 6) + bits.TrailingZeros64(cm)
						cm &= cm - 1
						if cid >= nc {
							break
						}
						dtr.lastHitEnd[cid] = -1
						dtr.lastUnfencedEnd[cid] = -1
						dtr.unfencedSpanFrom[cid] = -1
						dtr.unfencedSpanTo[cid] = -1
						dtr.firstUnfSpanFrom[cid] = -1
						dtr.firstUnfSpanTo[cid] = -1
						dtr.chainHits[cid] = 0
						dtr.unfencedHits[cid] = 0
						dtr.fencedHits[cid] = 0
						dtr.maxStepReached[cid] = 0
						dtr.maxUnfencedStep[cid] = 0
						dtr.chainDepth[cid] = 0
						dtr.unfencedDepth[cid] = 0
						dtr.firstEncl[cid] = 0
						dtr.lastEncl[cid] = 0
						dtr.rawEncl[cid] = 0
						dtr.cellClasses[cid] = 0
						dtr.rawCellClasses[cid] = 0
					}
					dtr.dirtyChainMask[cw] = 0
				}
			}
			for sm := w.zeroDecEOFSubs; sm != 0; {
				id := bits.TrailingZeros64(sm)
				sm &= sm - 1
				if id < len(dtr.subs) && dtr.subs[id] != nil {
					dtr.subs[id].Reset()
				}
			}
			w.zeroDecEOFSubs = 0
			dtr.subAccessMask = 0
			w.zeroDecPrevDirty |= dtr.dirtyFlagWords
			dtr.dirtyFlagWords = 0
		}
		zl.Stats.NormSketch12 = [12]float32{}
		zl.statsDirtyNormSketch = false
		w.clearDecZeroStats()
	}
}

func (w *pkWorkerNative) cleanupDecEOFReady(cp *C.pk_plan, ap *FlowActionPlan, z *C.pk_action_zero_out, dz *C.pk_action_dec_zero_out) {
	zl := w.zeroLane
	tr := &zl.rawTrack
	for cm := tr.dirtyCatMask; cm != 0; cm &= cm - 1 {
		tr.catHits[bits.TrailingZeros16(cm)] = 0
	}
	tr.dirtyCatMask = 0
	if tr.dirtyChainMask != [DirtyChainWords]uint64{} && ap != nil {
		tr.resetCore(ap.prog.numChains, ap.prog.totalStepSlots, 0, ap.prog)
		w.zeroPrevDirty = 0
	}
	w.cleanupZeroEOFReady(cp, z)
	if dtr := zl.decTrack.trackRuntime; dtr != nil {
		for cm := dtr.dirtyCatMask; cm != 0; cm &= cm - 1 {
			dtr.catHits[bits.TrailingZeros16(cm)] = 0
		}
		dtr.dirtyCatMask = 0
		if dz.dec_dirty_regs_overflow != 0 {
			for ri := 0; ri < int(cp.act.num_region_eof_regs); ri++ {
				dtr.regs[cp.act.region_eof_regs[ri]] = 0
			}
		} else {
			for ri := 0; ri < int(dz.dec_num_dirty_regs); ri++ {
				dtr.regs[dz.dec_dirty_reg_ids[ri]] = 0
			}
		}
		if (dtr.dirtySlotMask[0] | dtr.dirtySlotMask[1]) != 0 {
			for sw := 0; sw < 2; sw++ {
				for sm := dtr.dirtySlotMask[sw]; sm != 0; sm &= sm - 1 {
					dtr.slots[sw*64+bits.TrailingZeros64(sm)] = 0
				}
				dtr.dirtySlotMask[sw] = 0
			}
		}
		for rw := 0; rw < len(dtr.dirtyRegMask); rw++ {
			for rm := dtr.dirtyRegMask[rw]; rm != 0; rm &= rm - 1 {
				dtr.regs[rw*64+bits.TrailingZeros64(rm)] = 0
			}
			dtr.dirtyRegMask[rw] = 0
		}
		if dtr.dirtyChainMask != [DirtyChainWords]uint64{} && ap != nil {
			dtr.resetCore(ap.prog.numChains, ap.prog.totalStepSlots, 0, ap.prog)
			w.zeroDecPrevDirty = 0
		}
		for sm := w.zeroDecEOFSubs; sm != 0; {
			id := bits.TrailingZeros64(sm)
			sm &= sm - 1
			if id < len(dtr.subs) && dtr.subs[id] != nil {
				dtr.subs[id].Reset()
			}
		}
		w.zeroDecEOFSubs = 0
		dtr.subAccessMask = 0
		w.zeroDecPrevDirty |= dtr.dirtyFlagWords
		dtr.dirtyFlagWords = 0
	}
	zl.Stats.NormSketch12 = [12]float32{}
	zl.statsDirtyNormSketch = false
	w.clearDecZeroStats()
}

func (w *pkWorkerNative) loadDecZeroReady(cp *C.pk_plan, z *C.pk_action_zero_out, dz *C.pk_action_dec_zero_out) bool {
	if dz.has_norm_buf == 0 || z.track_only != 0 || z.dirty_regs_overflow != 0 || dz.dec_dirty_regs_overflow != 0 {
		return false
	}
	zl := w.zeroLane
	dtr := zl.decTrack.trackRuntime
	if dtr == nil {
		return false
	}
	if !w.loadZeroEOFReady(cp, z) {
		return false
	}
	w.populateDecZeroStats(dz)
	if pf := w.zeroDecPrevDirty; pf != 0 {
		for pf != 0 {
			wi := bits.TrailingZeros32(pf)
			pf &= pf - 1
			dtr.flags[wi] = 0
			dtr.unfFlags[wi] = 0
		}
	}
	dfw := uint32(dz.dec_dirty_flag_words)
	dtr.dirtyFlagWords = dfw
	for fw := dfw; fw != 0; {
		wi := bits.TrailingZeros32(fw)
		fw &= fw - 1
		v := uint64(dz.dec_flags[wi])
		dtr.flags[wi] = v
		dtr.unfFlags[wi] = v
	}
	w.zeroDecPrevDirty = dfw
	for ri := 0; ri < int(dz.dec_num_dirty_regs); ri++ {
		dtr.regs[dz.dec_dirty_reg_ids[ri]] = int32(dz.dec_dirty_reg_vals[ri])
	}
	dtr.dirtySlotMask = [2]uint64{}
	dtr.dirtyChainMask = [DirtyChainWords]uint64{}
	dtr.dirtyRegMask = [2]uint64{}
	dtr.subAccessMask = 0
	if dz.dec_capture_reg_val != 0 && cp.act.has_zero_capture_reg != 0 {
		rid := int(cp.act.zero_capture_reg)
		dtr.regs[rid] = int32(dz.dec_capture_reg_val)
		dtr.dirtyRegMask[rid>>6] |= uint64(1) << (rid & 63)
	}
	if dz.dec_has_allow_slots != 0 {
		nCap := int(cp.act.num_zero_capture_slots)
		for si := 0; si < nCap; si++ {
			if sv := int32(dz.dec_capture_slots[si]); sv != 0 {
				sid := int(cp.act.zero_capture_slots[si])
				dtr.slots[sid] = sv
				dtr.dirtySlotMask[sid>>6] |= uint64(1) << (sid & 63)
			}
		}
	}
	tr := &zl.rawTrack
	for cm := uint16(dz.raw_cat_mask); cm != 0; cm &= cm - 1 {
		tr.catHits[bits.TrailingZeros16(cm)] = 1
	}
	tr.dirtyCatMask = uint16(dz.raw_cat_mask)
	for cm := uint16(dz.dec_cat_mask); cm != 0; cm &= cm - 1 {
		dtr.catHits[bits.TrailingZeros16(cm)] = 1
	}
	dtr.dirtyCatMask = uint16(dz.dec_cat_mask)
	w.zeroDecEOFSubs = 0
	return true
}

// runDecZeroPendingEOF evaluates regionEOF and EOFOnly submachines on BOTH
// TrackRaw (if z.pending_eof_subs != 0) and TrackDecoded (if dz.dec_pending_eof_subs != 0)
// for a PK_OUT_ACTION_DEC_ZERO record.
// Returns:
//
//	0: both tracks remain zero-effects (CommitZeroAction can proceed; w.zeroLane is clean)
//	1: active flag/reg emitted on TrackRaw and/or TrackDecoded (w.zeroLane ready for direct dispatch)
//	2: overflow, slot/chain mutation, or missing norm_buf (fallback to deliverWithSel; w.zeroLane is clean)
func (w *pkWorkerNative) runDecZeroPendingEOF(
	cp *C.pk_plan,
	ap *FlowActionPlan,
	z *C.pk_action_zero_out,
	dz *C.pk_action_dec_zero_out,
	evalSlice []byte,
	normSlice []byte,
) int {
	zl := w.zeroLane
	tr := &zl.rawTrack
	dtr := zl.decTrack.trackRuntime
	if dtr == nil {
		return 2
	}
	rawPre := uint64(z.pending_eof_subs) &^ ap.prog.subPostDecodeEOFMask
	rawPost := uint64(z.pending_eof_subs) & ap.prog.subPostDecodeEOFMask
	decPending := uint64(dz.dec_pending_eof_subs)
	if decPending != 0 && dz.has_norm_buf == 0 {
		return 2
	}

	// Populate BOTH rawTrack and decTrack + Stats ONCE across rawPre -> dec -> rawPost.
	w.populateRegionEOFLane(cp, z)
	w.populateDecZeroStats(dz)
	if pf := w.zeroDecPrevDirty; pf != 0 {
		for pf != 0 {
			wi := bits.TrailingZeros32(pf)
			pf &= pf - 1
			dtr.flags[wi] = 0
			dtr.unfFlags[wi] = 0
		}
	}
	dfw := uint32(dz.dec_dirty_flag_words)
	dtr.dirtyFlagWords = dfw
	for fw := dfw; fw != 0; {
		wi := bits.TrailingZeros32(fw)
		fw &= fw - 1
		v := uint64(dz.dec_flags[wi])
		dtr.flags[wi] = v
		dtr.unfFlags[wi] = v
	}
	w.zeroDecPrevDirty = dfw
	if dz.dec_dirty_regs_overflow != 0 {
		for ri := 0; ri < int(cp.act.num_region_eof_regs); ri++ {
			dtr.regs[cp.act.region_eof_regs[ri]] = int32(dz.dec_region_eof_reg_vals[ri])
		}
	} else {
		for ri := 0; ri < int(dz.dec_num_dirty_regs); ri++ {
			dtr.regs[dz.dec_dirty_reg_ids[ri]] = int32(dz.dec_dirty_reg_vals[ri])
		}
	}
	tr.dirtySlotMask = [2]uint64{}
	tr.dirtyChainMask = [DirtyChainWords]uint64{}
	tr.dirtyRegMask = [2]uint64{}
	tr.subAccessMask = 0
	dtr.dirtySlotMask = [2]uint64{}
	dtr.dirtyChainMask = [DirtyChainWords]uint64{}
	dtr.dirtyRegMask = [2]uint64{}
	dtr.subAccessMask = 0

	evalLen := len(evalSlice)
	st := &zl.Stats
	rawExtraLoaded := false
	rawRanOnEOF := false
	decRanOnEOF := false
	rawActive := false
	decActive := false
	var rawTouchedSubs uint64
	var decTouchedSubs uint64
	var rawCaptureVal int32
	var decCaptureVal int32

	loadRawExtra := func() {
		if rawExtraLoaded {
			return
		}
		rawExtraLoaded = true
		st.RawDecodeFlags = DecodeFlags(z.raw_decode_flags)
		st.Alphas = int(z.alphas)
		st.Digits = int(z.digits)
		st.Slashes = int(z.slashes)
		st.RawIndentedLines = int(z.indented_lines)
		st.Freq['.'] = uint16(z.freq_dot)
		st.Freq['_'] = uint16(z.freq_under)
		st.Freq['"'] = uint16(z.q_double)
		st.Freq['/'] = uint16(z.slashes)
	}

	cleanupAll := func() {
		w.zeroEOFSubs = rawTouchedSubs
		w.zeroDecEOFSubs = decTouchedSubs
		w.zeroFreqFull = false
		w.cleanupDecEOFReady(cp, ap, z, dz)
	}

	evalRawSubs := func(rawMask uint64) bool {
		zl.actx = ActionCtx{
			sc: zl, tr: tr, trackKind: TrackRaw,
			raw: evalSlice, trackBuf: evalSlice,
			mFrom: evalLen, mTo: evalLen, rawFrom: evalLen, rawTo: evalLen,
		}
		rem := rawMask
		if ap.prog.regionEOF != nil {
			rem = ap.prog.regionEOF(&zl.actx, rem, 0)
		}
		if rem == 0 {
			return true
		}
		if z.dirty_regs_overflow != 0 {
			return false
		}
		loadRawExtra()
		rawRanOnEOF = true
		for sm := rem; sm != 0; {
			id := bits.TrailingZeros64(sm)
			sm &= sm - 1
			if id < len(tr.subs) && tr.subs[id] != nil {
				tr.subs[id].OnEOF(&zl.actx)
			}
		}
		rawTouchedSubs |= rem | tr.subAccessMask
		w.zeroPrevDirty |= tr.dirtyFlagWords
		if (tr.dirtySlotMask[0]|tr.dirtySlotMask[1]) != 0 || tr.dirtyChainMask != [DirtyChainWords]uint64{} {
			return false
		}
		hasCapture := cp.act.has_zero_capture_reg != 0
		captureRID := int(cp.act.zero_capture_reg)
		if !rawActive {
			for rw := 0; rw < len(tr.dirtyRegMask) && !rawActive; rw++ {
				for rm := tr.dirtyRegMask[rw]; rm != 0; rm &= rm - 1 {
					rid := rw*64 + bits.TrailingZeros64(rm)
					if v := tr.regs[rid]; v != 0 {
						if hasCapture && rid == captureRID {
							rawCaptureVal = v
							continue
						}
						rawActive = true
						break
					}
				}
			}
		}
		if !rawActive {
			for fw := tr.dirtyFlagWords & ^uint32(cp.act.fact_word); fw != 0; {
				wi := bits.TrailingZeros32(fw)
				fw &= fw - 1
				if (tr.flags[wi] & ^uint64(cp.act.zero_allow_flags[wi])) != 0 {
					rawActive = true
					break
				}
			}
		}
		return true
	}

	// 1. Evaluate pre-decode raw pending EOF subs.
	if rawPre != 0 {
		if !evalRawSubs(rawPre) {
			cleanupAll()
			return 2
		}
	}

	// 2. Evaluate decoded pending EOF subs on zl.decTrack (keeping dtr intact for rawPost!).
	if decPending != 0 {
		normLen := len(normSlice)
		zl.actx = ActionCtx{
			sc: zl, tr: dtr, trackKind: TrackDecoded,
			raw: evalSlice, trackBuf: normSlice,
			mFrom: normLen, mTo: normLen, rawFrom: evalLen, rawTo: evalLen,
		}
		rem := decPending
		if ap.prog.regionEOF != nil {
			rem = ap.prog.regionEOF(&zl.actx, rem, 0)
		}
		if rem != 0 {
			if dz.dec_dirty_regs_overflow != 0 {
				cleanupAll()
				return 2
			}
			loadRawExtra()
			decRanOnEOF = true
			for sm := rem; sm != 0; {
				id := bits.TrailingZeros64(sm)
				sm &= sm - 1
				if id < len(dtr.subs) && dtr.subs[id] != nil {
					dtr.subs[id].OnEOF(&zl.actx)
				}
			}
			decTouchedSubs |= rem | dtr.subAccessMask
			w.zeroDecPrevDirty |= dtr.dirtyFlagWords
			if (dtr.dirtySlotMask[0]|dtr.dirtySlotMask[1]) != 0 || dtr.dirtyChainMask != [DirtyChainWords]uint64{} {
				cleanupAll()
				return 2
			}
			hasCapture := cp.act.has_zero_capture_reg != 0
			captureRID := int(cp.act.zero_capture_reg)
			for rw := 0; rw < len(dtr.dirtyRegMask) && !decActive; rw++ {
				for rm := dtr.dirtyRegMask[rw]; rm != 0; rm &= rm - 1 {
					rid := rw*64 + bits.TrailingZeros64(rm)
					if v := dtr.regs[rid]; v != 0 {
						if hasCapture && rid == captureRID {
							decCaptureVal = v
							continue
						}
						decActive = true
						break
					}
				}
			}
			if !decActive {
				for fw := dtr.dirtyFlagWords & ^uint32(cp.act.fact_word); fw != 0; {
					wi := bits.TrailingZeros32(fw)
					fw &= fw - 1
					if (dtr.flags[wi] & ^uint64(cp.act.zero_allow_flags[wi])) != 0 {
						decActive = true
						break
					}
				}
			}
		}
	}

	// 3. Evaluate post-decode raw pending EOF subs (seeing finalized dtr flags & regs!).
	if rawPost != 0 {
		if !evalRawSubs(rawPost) {
			cleanupAll()
			return 2
		}
	}

	if !rawActive && !decActive {
		if rawRanOnEOF {
			for fw := tr.dirtyFlagWords; fw != 0; {
				wi := bits.TrailingZeros32(fw)
				fw &= fw - 1
				z.flags[wi] = C.uint64_t(tr.flags[wi])
			}
			z.dirty_flag_words = C.uint32_t(tr.dirtyFlagWords)
			z.capture_reg_val = C.int32_t(rawCaptureVal)
		}
		if decRanOnEOF {
			for fw := dtr.dirtyFlagWords; fw != 0; {
				wi := bits.TrailingZeros32(fw)
				fw &= fw - 1
				dz.dec_flags[wi] = C.uint64_t(dtr.flags[wi])
			}
			dz.dec_dirty_flag_words = C.uint32_t(dtr.dirtyFlagWords)
			dz.dec_capture_reg_val = C.int32_t(decCaptureVal)
		}
		cleanupAll()
		return 0
	}

	if dz.has_norm_buf == 0 || z.dirty_regs_overflow != 0 || dz.dec_dirty_regs_overflow != 0 {
		cleanupAll()
		return 2
	}
	loadRawExtra()
	if z.has_allow_slots != 0 {
		nCap := int(cp.act.num_zero_capture_slots)
		for si := 0; si < nCap; si++ {
			if sv := int32(z.capture_slots[si]); sv != 0 {
				sid := int(cp.act.zero_capture_slots[si])
				tr.slots[sid] = sv
				tr.dirtySlotMask[sid>>6] |= uint64(1) << (sid & 63)
			}
		}
	}
	if dz.dec_has_allow_slots != 0 {
		nCap := int(cp.act.num_zero_capture_slots)
		for si := 0; si < nCap; si++ {
			if sv := int32(dz.dec_capture_slots[si]); sv != 0 {
				sid := int(cp.act.zero_capture_slots[si])
				dtr.slots[sid] = sv
				dtr.dirtySlotMask[sid>>6] |= uint64(1) << (sid & 63)
			}
		}
	}
	for cm := uint16(dz.raw_cat_mask); cm != 0; cm &= cm - 1 {
		tr.catHits[bits.TrailingZeros16(cm)] = 1
	}
	tr.dirtyCatMask = uint16(dz.raw_cat_mask)
	for cm := uint16(dz.dec_cat_mask); cm != 0; cm &= cm - 1 {
		dtr.catHits[bits.TrailingZeros16(cm)] = 1
	}
	dtr.dirtyCatMask = uint16(dz.dec_cat_mask)
	w.zeroEOFSubs = rawTouchedSubs
	w.zeroDecEOFSubs = decTouchedSubs
	w.zeroFreqFull = false
	return 1
}

func newPKWorkerNative(initialFields uint32) *pkWorkerNative {
	cw := C.ragel_pk_worker_new(C.uint32_t(initialFields))
	if cw == nil {
		return nil
	}
	w := &pkWorkerNative{cw: cw}
	runtime.SetFinalizer(w, func(x *pkWorkerNative) {
		if x.cw != nil {
			C.ragel_pk_worker_free(x.cw)
			x.cw = nil
		}
	})
	return w
}

func sketchPackedBinsNative(keys []uint32, packed uint16, dst *[12]float32) bool {
	if len(keys) == 0 || packed < 5 || dst == nil {
		return false
	}
	C.ragel_sketch_packed_bins((*C.uint32_t)(unsafe.Pointer(&keys[0])), C.uint32_t(packed), (*C.float)(unsafe.Pointer(&dst[0])))
	return true
}

func sketchBytesBinsNative(src []byte, dst *[12]float32) bool {
	if len(src) < 3 || dst == nil {
		return false
	}
	C.ragel_sketch_bytes_bins((*C.uint8_t)(unsafe.Pointer(&src[0])), C.uint32_t(len(src)), (*C.float)(unsafe.Pointer(&dst[0])))
	return true
}

func buildPKPlanNative(k *PacketKernel, fp *FlowPlan, src *flowSource, mp *MachinePlan, opts PacketKernelOptions) *pkPlanNative {
	cp := C.ragel_pk_plan_new()
	if cp == nil {
		return nil
	}
	fail := func() *pkPlanNative {
		C.ragel_pk_plan_free(cp)
		return nil
	}

	// Deduplicated sub-table registries.
	lexMap := make(map[*grammarLexicon]int16)
	surfMap := make(map[*surfaceTable]int16)
	exactMap := make(map[*ExactWords]int16)
	formsMap := make(map[*ASCIIClassifier]int16)
	wordMap := make(map[*WordPlan]int16)
	rollMap := make(map[*RollupPlan]int16)

	addLex := func(lx *grammarLexicon) (int16, bool) {
		if lx == nil || lx.ids == 0 {
			return -1, true
		}
		if idx, ok := lexMap[lx]; ok {
			return idx, true
		}
		var (
			useJoint               C.uint8_t
			jShift                 C.uint8_t
			jAlpha                 *C.uint8_t
			jNext                  *C.uint16_t
			jHits                  *C.uint64_t
			jNextLen, jHitsLen     C.uint32_t
			hasAC0, ac0R, ac0O     C.uint8_t
			ac0Alpha               *C.uint8_t
			ac0Trans               *C.uint16_t
			ac0OutPtr              *C.uint64_t
			ac0TransLen, ac0OutLen C.uint32_t
			hasAC1, ac1R, ac1O     C.uint8_t
			ac1Alpha               *C.uint8_t
			ac1Trans               *C.uint16_t
			ac1OutPtr              *C.uint64_t
			ac1TransLen, ac1OutLen C.uint32_t
			ac0Flat, ac1Flat       []uint64
		)
		if j := lx.combined; j != nil && len(j.next) > 0 && len(j.hits) > 0 {
			useJoint = 1
			jShift = C.uint8_t(j.shift)
			jAlpha = (*C.uint8_t)(unsafe.Pointer(&j.alpha[0]))
			jNext = (*C.uint16_t)(unsafe.Pointer(&j.next[0]))
			jHits = (*C.uint64_t)(unsafe.Pointer(&j.hits[0]))
			jNextLen = C.uint32_t(len(j.next))
			jHitsLen = C.uint32_t(len(j.hits))
		} else {
			if m := lx.ac[0]; m != nil && len(m.trans) > 0 && len(m.output) > 0 {
				hasAC0 = 1
				ac0R = C.uint8_t(m.rowShift)
				ac0O = C.uint8_t(m.outputShift)
				ac0Alpha = (*C.uint8_t)(unsafe.Pointer(&m.alpha[0]))
				ac0Trans = (*C.uint16_t)(unsafe.Pointer(&m.trans[0]))
				ac0TransLen = C.uint32_t(len(m.trans))
				ac0Flat = make([]uint64, len(m.output))
				for i := range m.output {
					ac0Flat[i] = m.output[i][0]
				}
				ac0OutPtr = (*C.uint64_t)(unsafe.Pointer(&ac0Flat[0]))
				ac0OutLen = C.uint32_t(len(ac0Flat))
			}
			if m := lx.ac[1]; m != nil && len(m.trans) > 0 && len(m.output) > 0 {
				hasAC1 = 1
				ac1R = C.uint8_t(m.rowShift)
				ac1O = C.uint8_t(m.outputShift)
				ac1Alpha = (*C.uint8_t)(unsafe.Pointer(&m.alpha[0]))
				ac1Trans = (*C.uint16_t)(unsafe.Pointer(&m.trans[0]))
				ac1TransLen = C.uint32_t(len(m.trans))
				ac1Flat = make([]uint64, len(m.output))
				for i := range m.output {
					ac1Flat[i] = m.output[i][0]
				}
				ac1OutPtr = (*C.uint64_t)(unsafe.Pointer(&ac1Flat[0]))
				ac1OutLen = C.uint32_t(len(ac1Flat))
			}
		}
		var classes64 [64]uint64
		for i := 0; i < 64; i++ {
			classes64[i] = uint64(lx.classes[i])
		}
		id := C.ragel_pk_plan_add_lexicon(
			cp,
			useJoint, jShift, jAlpha, jNext, jNextLen, jHits, jHitsLen,
			hasAC0, ac0R, ac0O, ac0Alpha, ac0Trans, ac0TransLen, ac0OutPtr, ac0OutLen,
			hasAC1, ac1R, ac1O, ac1Alpha, ac1Trans, ac1TransLen, ac1OutPtr, ac1OutLen,
			C.uint64_t(lx.ids),
			(*C.uint64_t)(unsafe.Pointer(&lx.modes[0])),
			(*C.uint64_t)(unsafe.Pointer(&classes64[0])),
			(*C.uint8_t)(unsafe.Pointer(&lx.size[0])),
		)
		if id < 0 {
			return -1, false
		}
		lexMap[lx] = int16(id)
		return int16(id), true
	}

	addSurf := func(gp *GrammarPlan) (int16, bool) {
		if gp == nil || gp.surface == nil {
			return -1, true
		}
		if idx, ok := surfMap[gp.surface]; ok {
			return idx, true
		}
		sp := gp.surfaceNative
		if sp == nil {
			sp = buildSurfacePlanNative(gp.surface, &gp.laneOps)
		}
		if sp == nil || sp.cp == nil {
			return -1, false
		}
		id := C.ragel_pk_plan_add_surface(cp, sp.cp, C.uint64_t(gp.surface.Markers), C.int32_t(gp.surface.Minimum))
		if id < 0 {
			return -1, false
		}
		surfMap[gp.surface] = int16(id)
		return int16(id), true
	}

	addExact := func(ex *ExactWords) (int16, bool) {
		if ex == nil || len(ex.next) == 0 || len(ex.out) == 0 {
			return -1, true
		}
		if idx, ok := exactMap[ex]; ok {
			return idx, true
		}
		id := C.ragel_pk_plan_add_exact(
			cp,
			(*C.uint16_t)(unsafe.Pointer(&ex.class[0])),
			C.uint64_t(ex.lengths),
			C.uint32_t(ex.width),
			C.uint32_t(ex.max),
			(*C.uint16_t)(unsafe.Pointer(&ex.next[0])), C.uint32_t(len(ex.next)),
			(*C.uint16_t)(unsafe.Pointer(&ex.out[0])), C.uint32_t(len(ex.out)),
		)
		if id < 0 {
			return -1, false
		}
		exactMap[ex] = int16(id)
		return int16(id), true
	}

	addForms := func(f *ASCIIClassifier) (int16, bool) {
		if f == nil || len(f.flat) == 0 || len(f.output) == 0 {
			return -1, true
		}
		if idx, ok := formsMap[f]; ok {
			return idx, true
		}
		id := C.ragel_pk_plan_add_forms(
			cp,
			(*C.uint8_t)(unsafe.Pointer(&f.alpha[0])),
			C.uint64_t(f.magic),
			C.uint16_t(f.startOff),
			C.uint16_t(f.stride),
			C.uint32_t(f.maxLenLimit),
			(*C.uint16_t)(unsafe.Pointer(&f.flat[0])), C.uint32_t(len(f.flat)),
			(*C.uint64_t)(unsafe.Pointer(&f.output[0])), C.uint32_t(len(f.output)),
		)
		if id < 0 {
			return -1, false
		}
		formsMap[f] = int16(id)
		return int16(id), true
	}

	addWord := func(wp *WordPlan) (int16, bool) {
		if wp == nil || len(wp.out) == 0 {
			return -1, true
		}
		if idx, ok := wordMap[wp]; ok {
			return idx, true
		}
		var s2 [256]uint32
		var s1 [256]uint16
		var code [256]uint8
		var tags [256]uint8
		for i := 0; i < 256; i++ {
			s2[i] = wp.fast[i].s2
			s1[i] = wp.fast[i].s1
			code[i] = wp.fast[i].code
			tags[i] = wp.fast[i].tags
		}
		id := C.ragel_pk_plan_add_word(
			cp,
			(*C.uint32_t)(unsafe.Pointer(&s2[0])),
			(*C.uint16_t)(unsafe.Pointer(&s1[0])),
			(*C.uint8_t)(unsafe.Pointer(&code[0])),
			(*C.uint8_t)(unsafe.Pointer(&tags[0])),
			(*C.uint64_t)(unsafe.Pointer(&wp.followedBy[0])),
			(*C.uint8_t)(unsafe.Pointer(&wp.out[0])), C.uint32_t(len(wp.out)),
			C.uint32_t(wp.stride),
		)
		if id < 0 {
			return -1, false
		}
		wordMap[wp] = int16(id)
		return int16(id), true
	}

	exprMap := make(map[*expressionPlan]int8)
	addExpr := func(ep *expressionPlan) (int8, bool) {
		if ep == nil {
			return -1, true
		}
		if idx, ok := exprMap[ep]; ok {
			return idx, true
		}
		var ce C.pk_expr_plan
		ce.close_ch = C.uint8_t(ep.close)
		ce.arg_ch = C.uint8_t(ep.argument)
		ce.gaps = C.uint8_t(ep.gaps)
		if ep.callGapMax > 65535 {
			ce.call_gap_max = 65535
		} else {
			ce.call_gap_max = C.uint16_t(ep.callGapMax)
		}
		twoLen := 0
		for b := 0; b < 256; b++ {
			ce.numeric[b] = C.uint8_t(ep.numeric[b])
			c := ep.ops[b].opChoices
			if c.before.code != 0 {
				ce.op_before[b] = C.uint8_t(c.before.power)
			}
			if c.after.code != 0 {
				if c.after.power >= 128 {
					twoLen = 255
				}
				var ar uint8 = c.after.power << 1
				if c.after.right {
					ar |= 1
				}
				ce.op_after[b] = C.uint8_t(ar)
				if c.after.code == Member {
					ce.op_after_mem[b] = 1
				}
			}
			if t := ep.ops[b].tail; t != nil {
				ce.op_has_tail[b] = 1
				for b2 := 0; b2 < 256; b2++ {
					if t[b2] == (opChoices{}) {
						continue
					}
					if twoLen < 32 {
						var ar uint8
						if t[b2].after.code != 0 {
							if t[b2].after.power >= 128 {
								twoLen = 255
							}
							ar = t[b2].after.power << 1
							if t[b2].after.right {
								ar |= 1
							}
						}
						var am uint8
						if t[b2].after.code == Member {
							am = 1
						}
						ce.two_op[twoLen][0] = C.uint8_t(b)
						ce.two_op[twoLen][1] = C.uint8_t(b2)
						ce.two_op[twoLen][2] = C.uint8_t(t[b2].before.power)
						ce.two_op[twoLen][3] = C.uint8_t(ar)
						ce.two_op[twoLen][4] = C.uint8_t(am)
						twoLen++
					} else {
						twoLen = 255
					}
				}
			}
		}
		ce.two_op_len = C.uint8_t(twoLen)
		idx := C.ragel_pk_plan_add_expr(cp, &ce)
		if idx < 0 {
			return -1, false
		}
		exprMap[ep] = int8(idx)
		return int8(idx), true
	}

	addRollup := func(rp *RollupPlan) (int16, bool) {
		if rp == nil || rp.limit == 0 || rp.limit > 64 {
			return -1, true
		}
		if idx, ok := rollMap[rp]; ok {
			return idx, true
		}
		var cr C.pk_rollup_plan
		for i := 0; i < 256; i++ {
			op := rp.symbols[i]
			cr.sym_counts[i] = C.uint64_t(op.counts)
			cr.sym_class[i] = C.uint8_t(op.class)
			if op.class != 0 {
				cr.valid_mask[i>>6] |= C.uint64_t(uint64(1) << (i & 63))
			}
			cr.sym_tags[i] = C.uint8_t(op.tags)
			cr.sym_split_a[i] = C.uint8_t(op.splitA)
			cr.sym_split_b[i] = C.uint8_t(op.splitB)
			cr.sym_folded[i] = C.uint8_t(op.folded)
			cr.sym_group[i] = C.uint8_t(op.group)
			if op.alternate {
				cr.sym_alt[i] = 1
			}
		}
		for i := 0; i < 16; i++ {
			for j := 0; j < 16; j++ {
				cr.edge_counts[i][j] = C.uint64_t(rp.edges[i][j].counts)
				cr.edge_channels[i][j] = C.uint64_t(rp.edges[i][j].channels)
			}
		}
		for i := 0; i < 64; i++ {
			cr.windows[i] = C.uint64_t(rp.windows[i])
		}
		for i := 0; i < 65; i++ {
			cr.counts[i] = C.uint8_t(rp.counts[i])
		}
		cr.inv_window = C.double(rp.invWindow)
		cr.limit = C.uint16_t(rp.limit)
		cr.window = C.uint8_t(rp.window)
		if rp.sketch {
			cr.sketch = 1
		}
		if rp.partitioned {
			cr.partitioned = 1
		}
		if rp.wideEntropy {
			cr.wide_entropy = 1
		}
		if rp.retireToHist {
			cr.retire_to_hist = 1
		}
		id := C.ragel_pk_plan_add_rollup(cp, &cr)
		if id < 0 {
			return -1, false
		}
		rollMap[rp] = int16(id)
		return int16(id), true
	}

	// Build edges & instructions.
	edges := make([]C.pk_edge, len(mp.edges))
	var instrs []C.pk_instr
	for i := range mp.edges {
		e := &mp.edges[i]
		ce := &edges[i]
		ce.fast_mark = C.uint64_t(e.fastMark)
		ce.fast_forget = C.uint64_t(e.fastForget)
		ce.op_start = C.uint32_t(len(instrs))
		ce.op_len = C.uint16_t(len(e.ops))
		ce.next_state = C.uint16_t(e.next)
		ce.fast_next = C.uint16_t(e.fastNext)
		ce.take_role = C.uint16_t(e.take)
		ce.delim_role = C.uint16_t(e.delim)
		ce.fast_role = C.uint16_t(e.fastRole)
		switch {
		case e.take != 0:
			ce.fast_kind = C.PK_EDGE_TAKE
		case e.delim != 0:
			ce.fast_kind = C.PK_EDGE_DELIM
		case e.fastKind == edgeFastNop:
			ce.fast_kind = C.PK_EDGE_NOP
		case e.fastKind == edgeFastCommit:
			ce.fast_kind = C.PK_EDGE_COMMIT
		default:
			ce.fast_kind = C.PK_EDGE_SLOW
		}
		ce.fast_report = C.uint8_t(e.fastReport)
		if e.fastLink {
			ce.fast_link = 1
		}
		if e.lexical {
			ce.lexical = 1
		}
		if e.touchTail {
			ce.touch_tail = 1
		}
		for j := range e.ops {
			o := &e.ops[j]
			instrs = append(instrs, C.pk_instr{
				require_mask: C.uint64_t(o.require),
				exclude_mask: C.uint64_t(o.exclude),
				class_mask:   C.uint64_t(o.class),
				arg:          C.uint64_t(o.arg),
				to_state:     C.uint16_t(o.to),
				zero_state:   C.uint16_t(o.zero),
				kind:         C.uint8_t(o.kind),
			})
		}
	}

	// Backward reachability: compute exact edges whose committed field's c.last_cls
	// can ever be read by a ForClass guard before being overwritten by another commit.
	// Also track the flag guard masks (require) so edges where every reachable ForClass
	// guard is gated by runtime flags only compute last_cls when those flags are active.
	stateAlways := make([]bool, len(mp.rows))
	stateFlags := make([]uint64, len(mp.rows))
	stateClasses := make([]Class, len(mp.rows))
	edgeOverwritesLast := func(e *machineEdge) bool {
		if e.fastKind == edgeFastCommit {
			return true
		}
		for _, o := range e.ops {
			if o.kind == opEmit || o.kind == opLink || o.kind == opFlush || o.kind == opProbe {
				return true
			}
		}
		return false
	}
	edgeReadBeforeOverwrite := func(e *machineEdge) (bool, uint64, Class) {
		var always bool
		var flags uint64
		var setBefore uint64
		var cls Class
		for _, o := range e.ops {
			if o.class != 0 {
				cls |= o.class
				if o.require == 0 || (o.require&setBefore) != 0 {
					always = true
				} else {
					flags |= o.require
				}
			}
			if o.kind == opMark {
				setBefore |= o.arg
			}
			if o.kind == opEmit || o.kind == opLink || o.kind == opFlush || o.kind == opProbe {
				break
			}
		}
		return always, flags, cls
	}
	edgeSetFlags := func(e *machineEdge) uint64 {
		m := e.fastMark
		for _, o := range e.ops {
			if o.kind == opMark {
				m |= o.arg
			}
		}
		return m
	}
	edgeTargets := func(e *machineEdge) []uint16 {
		res := []uint16{e.next}
		if e.fastKind == edgeFastNop || e.fastKind == edgeFastCommit {
			res = append(res, e.fastNext)
		}
		for _, o := range e.ops {
			if o.to != 0 {
				res = append(res, o.to)
			}
			if o.zero != 0 {
				res = append(res, o.zero)
			}
		}
		return res
	}
	for changed := true; changed; {
		changed = false
		for s := 1; s < len(mp.rows); s++ {
			row := &mp.rows[s]
			mergeEdge := func(eid uint16) {
				if eid == 0 {
					return
				}
				e := &mp.edges[eid]
				al, fl, cls := edgeReadBeforeOverwrite(e)
				if cls != 0 && (stateClasses[s]&cls) != cls {
					stateClasses[s] |= cls
					changed = true
				}
				if al && !stateAlways[s] {
					stateAlways[s] = true
					changed = true
				}
				if fl != 0 && (stateFlags[s]&fl) != fl {
					stateFlags[s] |= fl
					changed = true
				}
				if edgeOverwritesLast(e) {
					return
				}
				esf := edgeSetFlags(e)
				for _, t := range edgeTargets(e) {
					if int(t) >= len(stateAlways) {
						continue
					}
					if stateClasses[t] != 0 && (stateClasses[s]&stateClasses[t]) != stateClasses[t] {
						stateClasses[s] |= stateClasses[t]
						changed = true
					}
					if !stateAlways[s] && (stateAlways[t] || (esf&stateFlags[t]) != 0) {
						stateAlways[s] = true
						changed = true
					}
					if stateFlags[t] != 0 && (stateFlags[s]&stateFlags[t]) != stateFlags[t] {
						stateFlags[s] |= stateFlags[t]
						changed = true
					}
				}
			}
			mergeEdge(row.eof)
			for b := 0; b < 256; b++ {
				mergeEdge(row.table[b])
			}
		}
	}
	// Per-role reachable ForClass masks after a LINK commit of that role.
	linkReadClasses := make([]Class, len(src.ports))
	for i := range mp.edges {
		e := &mp.edges[i]
		if e.fastKind == edgeFastCommit && e.fastLink && int(e.fastRole) < len(linkReadClasses) {
			for _, t := range edgeTargets(e) {
				if int(t) < len(stateClasses) {
					linkReadClasses[e.fastRole] |= stateClasses[t]
				}
			}
		}
		var linkedRole Role
		var afterCls Class
		for _, o := range e.ops {
			if linkedRole != 0 {
				if o.class != 0 {
					afterCls |= o.class
				}
				if o.kind == opEmit || o.kind == opLink || o.kind == opFlush || o.kind == opProbe {
					if int(linkedRole) < len(linkReadClasses) {
						linkReadClasses[linkedRole] |= afterCls
					}
					linkedRole = 0
					afterCls = 0
				}
			}
			if o.kind == opLink {
				linkedRole = Role(o.arg)
				afterCls = 0
			}
		}
		if linkedRole != 0 && int(linkedRole) < len(linkReadClasses) {
			for _, t := range edgeTargets(e) {
				if int(t) < len(stateClasses) {
					afterCls |= stateClasses[t]
				}
			}
			linkReadClasses[linkedRole] |= afterCls
		}
	}
	for i := range mp.edges {
		e := &mp.edges[i]
		var always bool
		var flags uint64
		sawCommit := false
		var setAfter uint64
		for _, o := range e.ops {
			if sawCommit && o.class != 0 {
				if o.require == 0 || (o.require&setAfter) != 0 {
					always = true
					break
				}
				flags |= o.require
			}
			if sawCommit && o.kind == opMark {
				setAfter |= o.arg
			}
			if o.kind == opEmit || o.kind == opLink || o.kind == opFlush {
				sawCommit = true
			}
		}
		if !always {
			esf := e.fastMark | setAfter
			for _, t := range edgeTargets(e) {
				if int(t) >= len(stateAlways) {
					continue
				}
				if stateAlways[t] || (esf&stateFlags[t]) != 0 {
					always = true
					break
				}
				flags |= stateFlags[t]
			}
		}
		if always {
			edges[i].need_last = 1
		} else {
			edges[i].need_last_flags = C.uint64_t(flags)
		}
	}

	// Build PropertyProgram & ListProgram if present on this source.
	var propCount, listCount int
	var propLexFusedRole Role
	for r := range src.ports {
		port := &src.ports[r]
		if port.Properties != nil {
			propCount++
			if propCount > 1 {
				return fail()
			}
			pp := port.Properties
			plan := pp.plan
			if len(plan.keyFlat) == 0 || plan.keys == nil {
				return fail()
			}
			pfields := make([]C.pk_prop_field, len(plan.fields))
			for j := range plan.fields {
				pf := plan.fields[j]
				exIdx := int16(-1)
				if j < len(pp.actions) && pp.actions[j].exact != nil {
					var ok bool
					exIdx, ok = addExact(pp.actions[j].exact)
					if !ok {
						return fail()
					}
				}
				pfields[j] = C.pk_prop_field{
					cls:       C.uint64_t(pf.Class),
					id:        C.uint16_t(pf.ID),
					role:      C.uint16_t(pf.Role),
					val_mask:  C.uint16_t(pf.ValueMask),
					exact_idx: C.int16_t(exIdx),
				}
			}
			// Compile-time proof: if every framing-relevant word in the property-key
			// role's lexicon (those whose classes can ever be read after LINK) is a
			// WordExact ASCII-folded word covered by plan.keys, fuse its class bits
			// directly onto pfields to eliminate the duplicate lexicon scan.
			if gp := mp.program(port.Role); gp != nil && gp.surface == nil && gp.lex.ids != 0 && int(port.Role) < len(linkReadClasses) {
				readCls := linkReadClasses[port.Role]
				allCovered := true
				for ids := gp.lex.ids; ids != 0; ids &= ids - 1 {
					k := bits.TrailingZeros64(ids)
					liveCls := gp.lex.classes[k] & readCls
					if liveCls == 0 {
						continue
					}
					if (gp.lex.modes[WordExact]&(uint64(1)<<k)) == 0 || !gp.lex.exactFold[k] || gp.lex.exactText[k] == "" {
						allCovered = false
						break
					}
					pid := plan.Identify([]byte(gp.lex.exactText[k]))
					if pid.ID == 0 || int(pid.ID) >= len(pfields) {
						allCovered = false
						break
					}
					pfields[pid.ID].lex_cls |= C.uint64_t(liveCls)
				}
				if allCovered {
					propLexFusedRole = port.Role
				} else {
					for j := range pfields {
						pfields[j].lex_cls = 0
					}
				}
			}
			var trimB [256]uint8
			for i := 0; i < 256; i++ {
				if plan.trim[i] {
					trimB[i] = 1
				}
			}
			if C.ragel_pk_plan_set_prop(
				cp,
				C.uint8_t(plan.tokens.delim),
				C.uint16_t(plan.keys.width),
				(*C.uint16_t)(unsafe.Pointer(&plan.keySym[0])),
				(*C.uint8_t)(unsafe.Pointer(&trimB[0])),
				(*C.uint8_t)(unsafe.Pointer(&plan.tokens.fold[0])),
				(*C.uint32_t)(unsafe.Pointer(&plan.keyFlat[0])), C.uint32_t(len(plan.keyFlat)),
				(*C.uint16_t)(unsafe.Pointer(&plan.keys.out[0])), C.uint32_t(len(plan.keys.out)),
				&pfields[0], C.uint32_t(len(pfields)),
			) != 0 {
				return fail()
			}
		}
		if port.List != nil {
			listCount++
			if listCount > 1 {
				return fail()
			}
			g := port.List
			// Only compile simple value-only list programs (compact/members/extra/forms/objects/orphans/fragment/sketch/nameAux fall back).
			if g.compact != nil || g.members != nil || g.extra != nil || g.sketch != nil || g.nameAux != nil ||
				g.fragment != nil || g.fields.forms != nil || g.fields.objects != nil || g.fields.orphans != nil ||
				g.fields.contains != nil || g.fields.windows != nil {
				return fail()
			}
			valExIdx := int16(-1)
			if g.values != nil {
				var ok bool
				valExIdx, ok = addExact(g.values)
				if !ok {
					return fail()
				}
			}
			var nPos [256]uint64
			var nShape [256]uint32
			var nInv [256]uint8
			for i := 0; i < 256; i++ {
				k := g.fields.names.key[i]
				nPos[i] = k.positions
				nShape[i] = k.shape
				nInv[i] = k.invalid
			}
			var trimRec C.uint8_t
			if g.trimRecordPadding {
				trimRec = 1
			}
			if C.ragel_pk_plan_set_list(
				cp, trimRec, C.int16_t(valExIdx), C.uint32_t(src.maxNames),
				(*C.uint8_t)(unsafe.Pointer(&g.fields.table[0])),
				(*C.uint64_t)(unsafe.Pointer(&nPos[0])),
				(*C.uint32_t)(unsafe.Pointer(&nShape[0])),
				(*C.uint8_t)(unsafe.Pointer(&nInv[0])),
				C.uint64_t(g.fields.names.starts),
				C.uint64_t(g.fields.names.anchored),
				C.uint64_t(g.fields.names.hit),
				C.uint64_t(g.fields.names.exact),
			) != 0 {
				return fail()
			}
		}
	}

	// Compute union of all ForClass masks used anywhere in the machine plan.
	var usedForClass Class
	for i := range mp.edges {
		for j := range mp.edges[i].ops {
			usedForClass |= mp.edges[i].ops[j].class
		}
	}

	// Build role specs.
	derivedBudget := uint32(128 << 10)
	var selSkip [256]uint8
	roles := make([]C.pk_role_spec, len(src.ports))
	roleCold := make([]C.pk_role_cold, len(src.ports))
	for r := range src.ports {
		cr := &roles[r]
		rcold := &roleCold[r]
		cr.lex_idx = -1
		cr.surf_idx = -1
		cr.exact_idx = -1
		cr.forms_idx = -1
		cr.guard_idx = -1
		cr.word_idx = -1
		cr.rollup_idx = -1
		cr.expr_idx = -1
		port := &src.ports[r]
		if port.Role == 0 {
			continue
		}
		route := &fp.fields[port.Part]
		var fl uint32
		if route.plain {
			fl |= C.PK_RF_PLAIN
		}
		if r < len(mp.guards) && mp.guards[r] != nil {
			gIdx, ok := addForms(mp.guards[r])
			if ok && gIdx >= 0 {
				cr.guard_idx = C.int16_t(gIdx)
			} else {
				fl |= C.PK_RF_HAS_GUARD
			}
		}
		if route.phrase != nil || route.grams != nil || route.stride != nil || route.distribution != nil {
			fl |= C.PK_RF_HAS_RULES_TRIG
		}
		if gp := mp.program(port.Role); gp != nil {
			if gp.limits.DerivedBytes > 0 && uint32(gp.limits.DerivedBytes) < derivedBudget {
				derivedBudget = uint32(gp.limits.DerivedBytes)
			}
			if len(gp.rules) != 0 || len(gp.triggers) != 0 {
				fl |= C.PK_RF_HAS_RULES_TRIG
			}
			if gp.islands != nil {
				fl |= C.PK_RF_HAS_ISLANDS
			}
			if gp.framing {
				fl |= C.PK_RF_FRAMING_LEX
			}
			if gp.lex.classSet&usedForClass != 0 || (gp.surface != nil && (gp.surface.Markers != 0 || gp.surface.Interior != 0)) {
				fl |= C.PK_RF_NEED_LEX_ALWAYS
			}
			var surfClasses Class
			if gp.surface != nil {
				mwords := (gp.surface.Markers | gp.surface.Interior) & gp.lex.ids
				for mw := mwords; mw != 0; mw &= mw - 1 {
					surfClasses |= gp.lex.classes[bits.TrailingZeros64(mw)]
				}
			}
			if gp.lex.classSet&^(usedForClass|surfClasses) != 0 {
				fl |= C.PK_RF_NEED_LEX_ALWAYS | C.PK_RF_NEED_LEX_CLASS
			}
			lxIdx, ok := addLex(&gp.lex)
			if !ok {
				return fail()
			}
			cr.lex_idx = C.int16_t(lxIdx)
			sIdx, ok := addSurf(gp)
			if !ok {
				return fail()
			}
			cr.surf_idx = C.int16_t(sIdx)
			if gp.surface != nil && (gp.surface.Markers != 0 || gp.surface.Interior != 0) {
				mwords := (gp.surface.Markers | gp.surface.Interior) & gp.lex.ids
				for mw := mwords; mw != 0; mw &= mw - 1 {
					k := 0
					for (mw & (uint64(1) << k)) == 0 {
						k++
					}
					rb := gp.lex.reqByte[k]
					rcold.surf_mark_trigger[rb>>6] |= C.uint64_t(uint64(1) << (rb & 63))
					if gp.lex.reqFold[k] != 0 {
						fb := rb ^ 32
						rcold.surf_mark_trigger[fb>>6] |= C.uint64_t(uint64(1) << (fb & 63))
					}
				}
			}

			dec := gp.start.forRole(port.Role) & grammarDecoders
			var derivedView GrammarView
			switch dec {
			case ProjectPercent:
				derivedView = PercentView
			case ProjectForm:
				derivedView = FormView
			case ProjectJSON:
				derivedView = JSONView
			}
			if derivedView != RawView {
				fl |= C.PK_RF_DERIVED
				cr.derived_view = C.uint8_t(derivedView)
			} else if dec != 0 {
				fl |= C.PK_RF_HAS_RULES_TRIG
			}
			if gp.expr != nil {
				if gp.expr.overflowOnly {
					fl |= C.PK_RF_EXPR_OVERFLOW_ONLY
					cr.expr_limit = C.uint8_t(gp.expr.limit)
					cr.expr_open = C.uint8_t(gp.expr.open)
					eIdx, ok := addExpr(gp.expr)
					if ok && eIdx >= 0 {
						cr.expr_idx = C.int8_t(eIdx)
					}
					var leftPrecMask [4]uint64
					for b := 0; b < 256; b++ {
						c := gp.expr.ops[b].opChoices
						if c.before.code != 0 {
							rcold.expr_before_mask[b>>6] |= C.uint64_t(uint64(1) << (b & 63))
							rcold.expr_trigger_mask[b>>6] |= C.uint64_t(uint64(1) << (b & 63))
						}
						if c.after.code != 0 {
							if c.after.right {
								rcold.expr_trigger_mask[b>>6] |= C.uint64_t(uint64(1) << (b & 63))
							} else {
								leftPrecMask[c.after.power>>6] |= uint64(1) << (c.after.power & 63)
							}
						}
						if t := gp.expr.ops[b].tail; t != nil {
							for b2 := 0; b2 < 256; b2++ {
								if t[b2] == (opChoices{}) {
									continue
								}
								if t[b2].before.code != 0 {
									rcold.expr_before_mask[b>>6] |= C.uint64_t(uint64(1) << (b & 63))
									rcold.expr_trigger_mask[b>>6] |= C.uint64_t(uint64(1) << (b & 63))
								}
								if t[b2].after.code != 0 {
									if t[b2].after.right {
										rcold.expr_trigger_mask[b>>6] |= C.uint64_t(uint64(1) << (b & 63))
									} else {
										leftPrecMask[t[b2].after.power>>6] |= uint64(1) << (t[b2].after.power & 63)
									}
								}
							}
						}
					}
					distinctLeft := bits.OnesCount64(leftPrecMask[0]) + bits.OnesCount64(leftPrecMask[1]) + bits.OnesCount64(leftPrecMask[2]) + bits.OnesCount64(leftPrecMask[3])
					if distinctLeft > 15 {
						cr.expr_max_prec = 15
					} else {
						cr.expr_max_prec = C.uint8_t(distinctLeft)
					}
					if gp.expr.open != 0 {
						rcold.expr_trigger_mask[gp.expr.open>>6] |= C.uint64_t(uint64(1) << (gp.expr.open & 63))
					}
				} else {
					fl |= C.PK_RF_HAS_RULES_TRIG
				}
			}
		}
		if route.actions != nil && opts.EnableActions {
			fl |= C.PK_RF_ACTION
			cr.action_max = C.uint32_t(route.actions.max)
			if route.actions.options.EnableSketch12 {
				fl |= C.PK_RF_WANT_SKETCH
			}
			if route.actions.windows != nil {
				fl |= C.PK_RF_WANT_WIN24
			}
			if sel := route.actions.selection; sel != nil {
				fl |= C.PK_RF_HAS_SELECTION
				cr.sel_min = C.uint32_t(sel.Minimum)
				cr.sel_keep = C.uint32_t(sel.Runs.keep)
				if sel.sample != nil {
					cr.sel_sample_limit = C.uint32_t(sel.sample.limit)
				}
				for b := 0; b < 256; b++ {
					if sel.Runs.skip[b] {
						selSkip[b] = 1
					}
				}
			}
		}
		if route.effective {
			fl |= C.PK_RF_EFFECTIVE
		}
		if route.effectiveOnly {
			fl |= C.PK_RF_EFFECTIVE_ONLY
		}
		if port.List != nil {
			fl |= C.PK_RF_LIST_KEY
		}
		if port.Properties != nil {
			fl |= C.PK_RF_PROP_KEY
			if propLexFusedRole != 0 && port.Role == propLexFusedRole {
				fl |= C.PK_RF_PROP_LEX_FUSED
			}
		}
		if port.ScopedBy != 0 {
			fl |= C.PK_RF_SCOPE_KEY
		}
		if route.exact != nil {
			fl |= C.PK_RF_HAS_EXACT
			exIdx, ok := addExact(route.exact)
			if !ok {
				return fail()
			}
			cr.exact_idx = C.int16_t(exIdx)
		}
		if route.forms != nil && route.word != nil && route.rollup != nil {
			fl |= C.PK_RF_HAS_TERMINAL
			fIdx, ok1 := addForms(route.forms)
			wIdx, ok2 := addWord(route.word)
			rIdx, ok3 := addRollup(route.rollup)
			if !ok1 || !ok2 || !ok3 {
				return fail()
			}
			cr.forms_idx = C.int16_t(fIdx)
			cr.word_idx = C.int16_t(wIdx)
			cr.rollup_idx = C.int16_t(rIdx)
			cr.rollup_limit = C.uint16_t(min(route.rollup.limit, 65535))
		}
		if route.retireDead {
			fl |= C.PK_RF_RETIRE_DEAD
		}
		if r < len(mp.isolated) && mp.isolated[r] {
			fl |= C.PK_RF_ISOLATED
		}
		cr.flags = C.uint32_t(fl)
		cr.part = C.uint16_t(port.Part)
		cr.bound_role = C.uint16_t(route.role)
		cr.next_role = C.uint16_t(port.Next)
		cr.inherit_role = C.uint16_t(port.Inherit)
		cr.scoped_by = C.uint16_t(port.ScopedBy)
	}
	for r := range src.ports {
		if port := &src.ports[r]; port.List != nil && port.Next != 0 && int(port.Next) < len(roles) {
			roles[port.Next].flags |= C.PK_RF_LIST_VAL
		}
	}

	var log2Tab [65]float64
	var weightTab [65]float64
	for i := 0; i < 65; i++ {
		log2Tab[i] = fieldLog2[i]
		weightTab[i] = rollupWeight[i]
	}

	var instrPtr *C.pk_instr
	if len(instrs) > 0 {
		instrPtr = &instrs[0]
	}
	var rolePtr *C.pk_role_spec
	var roleColdPtr *C.pk_role_cold
	if len(roles) > 0 {
		rolePtr = &roles[0]
		roleColdPtr = &roleCold[0]
	}
	rc := C.ragel_pk_plan_init(
		cp,
		C.uint16_t(k.numStates),
		C.uint16_t(k.numClasses),
		C.uint16_t(mp.start),
		C.uint8_t(mp.short),
		C.uint8_t(mp.depth),
		C.uint32_t(min(fp.maxFields, mp.limit)),
		C.uint32_t(derivedBudget),
		(*C.uint8_t)(unsafe.Pointer(&k.eqClass[0])),
		(*C.uint16_t)(unsafe.Pointer(&k.trans[0])),
		(*C.uint16_t)(unsafe.Pointer(&k.eofEdge[0])),
		(*C.uint8_t)(unsafe.Pointer(&k.rowUniversal[0])),
		&edges[0],
		C.uint32_t(len(edges)),
		instrPtr,
		C.uint32_t(len(instrs)),
		rolePtr,
		roleColdPtr,
		C.uint32_t(len(roles)),
		(*C.uint64_t)(unsafe.Pointer(&k.dropPropRoles[0])),
		(*C.double)(unsafe.Pointer(&log2Tab[0])),
		(*C.double)(unsafe.Pointer(&weightTab[0])),
		(*C.uint8_t)(unsafe.Pointer(&selSkip[0])),
	)
	if rc != 0 {
		return fail()
	}

	if mp.delim != nil && len(mp.delim.Prefix) <= 32 && len(mp.delim.Final) <= 32 {
		d := mp.delim
		var cd C.pk_delim_plan
		cd.enabled = 1
		cd.line_end = C.uint8_t(d.LineEnd)
		cd.before_end = C.uint8_t(d.BeforeEnd)
		cd.emit_empty = boolToU8(d.EmitEmpty)
		cd.tag = C.uint8_t(d.Tag)
		cd.prefix_len = C.uint8_t(len(d.Prefix))
		cd.final_len = C.uint8_t(len(d.Final))
		cd.limit = C.uint8_t(d.Limit)
		cd.more_state = C.uint16_t(d.more)
		cd.done_state = C.uint16_t(d.done)
		for i := 0; i < len(d.Prefix); i++ {
			cd.prefix[i] = C.uint8_t(d.Prefix[i])
		}
		for i := 0; i < len(d.Final); i++ {
			cd.final_sfx[i] = C.uint8_t(d.Final[i])
		}
		for i := 0; i < 256; i++ {
			if d.pad[i] {
				cd.pad[i] = 1
			}
		}
		C.ragel_pk_plan_set_delim(cp, &cd)
	}

	if opts.ScalarAdmit.Enabled {
		sa := opts.ScalarAdmit
		var csa C.pk_scalar_admit
		csa.enabled = 1
		csa.integer_mask = C.uint64_t(sa.IntegerMask)
		csa.digest_mask = C.uint64_t(sa.DigestMask)
		csa.letters_af_mask = C.uint64_t(sa.LettersAFMask)
		csa.uuid_mask = C.uint64_t(sa.UUIDMask)
		csa.dash_mask = C.uint64_t(sa.DashMask)
		csa.carrier_mask = C.uint64_t(sa.CarrierMask)
		csa.text_word_mask = C.uint64_t(sa.TextWordMask)
		csa.has_letter_tag = C.uint8_t(sa.HasLetterTag)
		csa.decimal_limit = C.uint8_t(sa.DecimalLimit)
		csa.ident_limit = C.uint8_t(sa.IdentLimit)
		csa.carrier_min_len = C.uint8_t(sa.CarrierMinLen)
		csa.alpha_mask_len = C.uint8_t(sa.AlphaMaskLen)
		for i := 0; i < 24; i++ {
			csa.alpha_mask[i] = C.uint8_t(sa.AlphaMask[i])
		}
		C.ragel_pk_plan_set_scalar_admit(cp, &csa)
	}

	// Attach single shared closedNative FlowActionPlan for in-place C99 execution.
	var uniqueAct *FlowActionPlan
	actCompatible := opts.EnableActions
	for r := range src.ports {
		port := &src.ports[r]
		if port.Role == 0 {
			continue
		}
		route := &fp.fields[port.Part]
		if route.actions == nil || !route.effectiveOnly {
			continue
		}
		if uniqueAct == nil {
			uniqueAct = route.actions
		} else if uniqueAct != route.actions {
			actCompatible = false
			break
		}
	}
	if actCompatible && uniqueAct != nil && uniqueAct.selection != nil && uniqueAct.selection.source == nil && uniqueAct.selection.sample != nil {
		sp := uniqueAct.selection.sample
		if sp.Windows >= 2 && sp.Windows <= 16 &&
			len(sp.Separators) <= 4 && len(sp.Join) <= 32 &&
			len(sp.Suspend) <= 32 && len(sp.Resume) <= 32 && sp.Run <= 255 {
			var csp C.pk_sample_plan
			csp.enabled = 1
			csp.windows = C.uint8_t(sp.Windows)
			csp.utf8 = boolToU8(sp.UTF8)
			csp.toggle = C.uint8_t(sp.Toggle)
			csp.run = C.uint8_t(sp.Run)
			csp.sep_len = C.uint8_t(len(sp.Separators))
			csp.join_len = C.uint8_t(len(sp.Join))
			csp.suspend_len = C.uint8_t(len(sp.Suspend))
			csp.resume_len = C.uint8_t(len(sp.Resume))
			for i := 0; i < len(sp.Separators); i++ {
				csp.seps[i] = C.uint8_t(sp.Separators[i])
			}
			for i := 0; i < len(sp.Join); i++ {
				csp.join[i] = C.uint8_t(sp.Join[i])
			}
			for i := 0; i < len(sp.Suspend); i++ {
				csp.suspend[i] = C.uint8_t(sp.Suspend[i])
			}
			for i := 0; i < len(sp.Resume); i++ {
				csp.resume[i] = C.uint8_t(sp.Resume[i])
			}
			csp.width = C.int32_t(sp.Width)
			csp.radius = C.int32_t(sp.Radius)
			csp.first = C.int32_t(sp.first)
			csp.limit = C.int32_t(sp.limit)
			csp.max_source = C.int32_t(sp.MaxSource)
			C.ragel_pk_plan_set_sample(cp, &csp)
		}
	}

	var attachedAct *FlowActionPlan
	if actCompatible && uniqueAct != nil && uniqueAct.closedNative && uniqueAct.prog != nil &&
		uniqueAct.prog.cProg != nil && uniqueAct.options.ContentMinBytes == 0 &&
		uniqueAct.parts != nil && uniqueAct.prog.numChains <= DirtyChainWords*64 &&
		len(uniqueAct.prog.prodDFAs) <= C.RAGEL_MAX_PRODS &&
		len(uniqueAct.prog.windows[TrackRaw]) == 0 &&
		len(uniqueAct.prog.machines) > 0 && uniqueAct.prog.machines[MachineMain].onEOF == nil &&
		!uniqueAct.options.EnableMorpheme && !uniqueAct.options.EnableSyntaxWindow &&
		uniqueAct.prog.numRegs <= MaxRegs && len(uniqueAct.prog.subEOFGuards) <= 64 &&
		len(uniqueAct.prog.subEOFClauses) <= C.PK_MAX_SUB_EOF_CLAUSES {
		ap := uniqueAct
		pr := ap.prog
		var capPlan C.pk_action_plan
		capPlan.enabled = 1
		capPlan.collect_morph = boolToU8(ap.options.CollectMorphology)
		capPlan.enable_inline_decode = boolToU8(ap.options.EnableInlineDecode)
		capPlan.enable_b64 = boolToU8(ap.options.EnableBase64Peek)
		capPlan.enable_sketch12 = boolToU8(ap.options.EnableSketch12)
		capPlan.defer_raw_sketch = boolToU8(ap.deferRawSketch)
		capPlan.enable_win_entropy = boolToU8(ap.windows != nil || ap.options.EnableWindowEntropy)
		capPlan.histogram_entropy = boolToU8(ap.histogramEntropy)
		capPlan.cprog = (*C.ragel_c_prog)(pr.cProg)
		if ap.parts != nil && ap.parts.native != nil && ap.parts.native.cp != nil {
			capPlan.part_plan = ap.parts.native.cp
			capPlan.part_target = C.int32_t(ap.parts.Target)
			capPlan.part_wide_after = C.int32_t(ap.parts.WideAfter)
			capPlan.part_wide_target = C.int32_t(ap.parts.WideTarget)
			capPlan.part_retain_primary = boolToU8(ap.parts.retainPrimary)
		}
		capPlan.eof_all_pure = capPlan.cprog.eof_all_pure
		if ap.options.RoleLUT != nil {
			capPlan.has_role_lut = 1
			for b := 0; b < 256; b++ {
				capPlan.role_lut[b] = C.uint8_t(ap.options.RoleLUT[b])
			}
		}
		if ap.runs != nil {
			capPlan.has_runs = 1
			capPlan.runs_threshold = C.int32_t(ap.runs.threshold)
			for b := 0; b < 256; b++ {
				if ap.runs.skip[b] {
					capPlan.runs_skip[b] = 1
				}
			}
		}
		capPlan.has_prefix_prog = boolToU8(pr.prefixTally != nil)
		capPlan.has_split_prog = boolToU8(pr.splitPrefixes != nil && (pr.splitPrefixes.count > 0 || pr.splitPrefixes.pctAliases.count > 0))
		capPlan.has_region_eof = boolToU8(ap.filterEOF && pr.regionEOF != nil)
		capPlan.num_prods = C.uint8_t(len(pr.prodDFAs))
		capPlan.num_chains = C.uint8_t(pr.numChains)
		for i := 0; i < 3; i++ {
			capPlan.b64_pfx[i] = C.uint8_t(ap.b64Pfx[i])
		}
		capPlan.b64_pfx_len = C.uint8_t(ap.b64PfxLen)
		capPlan.max_bytes = C.int32_t(ap.max)
		capPlan.parts_short = C.int32_t(ap.parts.Short)
		capPlan.decode_cap = C.int32_t(ap.loop.decodeCap)
		capPlan.through_limit = C.int32_t(ap.limit)
		capPlan.min_c99_bytes = C.int32_t(max(1, ap.options.MinC99Bytes))
		capPlan.short_skip_subs = C.uint64_t(ap.options.SkipSubMachines)
		capPlan.short_auto_subs = C.uint64_t(ap.loop.autoSubs)
		if ap.long != nil {
			capPlan.long_skip_subs = C.uint64_t(ap.long.options.SkipSubMachines)
			capPlan.long_auto_subs = C.uint64_t(ap.long.loop.autoSubs)
		} else {
			capPlan.long_skip_subs = capPlan.short_skip_subs
			capPlan.long_auto_subs = capPlan.short_auto_subs
		}
		for pi := 0; pi < flowParts; pi++ {
			capPlan.part_skip_subs[pi] = C.uint64_t(fp.fields[pi].skipSubs)
		}
		capPlan.sub_no_eof_mask = C.uint64_t(pr.subNoEOFMask)
		capPlan.sub_eof_only_mask = C.uint64_t(pr.subEOFOnlyMask)
		capPlan.sub_eof_guard_mask = C.uint64_t(pr.subEOFGuardMask)
		capPlan.sub_eof_flag_only_mask = C.uint64_t(pr.subEOFFlagOnlyMask)
		capPlan.sub_eof_flag_words_union = C.uint32_t(pr.subEOFFlagWordsUnion)
		capPlan.fact_word = C.uint32_t(pr.factWord)
		if len(pr.prodDFAs) == 64 {
			capPlan.active_prod_init = ^C.uint64_t(0)
		} else if len(pr.prodDFAs) > 0 {
			capPlan.active_prod_init = (C.uint64_t(1) << uint(len(pr.prodDFAs))) - 1
		}
		if pr.numParallelDFAs > 0 {
			capPlan.active_dfa_init = C.uint64_t(pr.standaloneAutoMask | pr.trackStarts[TrackRaw])
		}
		cm0 := &pr.machines[0]
		tbit := uint8(1) << TrackRaw
		if cm0.rawSOITrie.enabled && (cm0.rawSOITrie.trackMask&tbit) != 0 {
			capPlan.raw_soi_init = 0
		} else {
			capPlan.raw_soi_init = C.uint16_t(DeadDFAState)
		}
		if cm0.trimSOITrie.enabled && (cm0.trimSOITrie.trackMask&tbit) != 0 {
			capPlan.trim_soi_init = 0
			capPlan.in_lead_trim_init = 1
		} else {
			capPlan.trim_soi_init = C.uint16_t(DeadDFAState)
		}
		if cm0.solStrictTrie.enabled && (cm0.solStrictTrie.soiTrackMask&tbit) != 0 {
			capPlan.sol_strict_init = 0
		} else {
			capPlan.sol_strict_init = C.uint16_t(DeadDFAState)
		}
		if cm0.solIndentTrie.enabled && (cm0.solIndentTrie.trackMask&tbit) != 0 {
			capPlan.sol_indent_init = 0
			capPlan.in_line_indent_init = 1
		} else {
			capPlan.sol_indent_init = C.uint16_t(DeadDFAState)
		}
		for i := range pr.prodDFAs {
			pd := &pr.prodDFAs[i]
			capPlan.prod_dead_state[i] = C.uint16_t(pd.deadState)
			if pd.deadState != uint16(DeadDFAState) && (!pd.hasEOF || int(pd.deadState) >= len(pd.eofStart) || pd.eofStart[pd.deadState] == pd.eofEnd[pd.deadState]) {
				capPlan.prefix_prune_prod_mask |= C.uint64_t(1) << uint(i)
			}
		}
		var restartedDFAs uint64
		hasImpureCallback := false
		for i := range cm0.localPatBinds {
			binds := cm0.localPatBinds[i]
			for j := range binds {
				b := &binds[j]
				if b.restartDFA != 0 {
					restartedDFAs |= uint64(1) << (b.restartDFA - 1)
				}
				if len(b.actions) > 0 && b.captureEnd == 0 && b.restartDFA == 0 {
					hasImpureCallback = true
				}
			}
		}
		for _, tr := range [4]*pureTrieDFA{&cm0.rawSOITrie, &cm0.trimSOITrie, &cm0.solStrictTrie, &cm0.solIndentTrie} {
			for i := range tr.outFlat {
				if tr.outFlat[i].enterDFA != 0 {
					restartedDFAs |= uint64(1) << (tr.outFlat[i].enterDFA - 1)
				}
				if tr.outFlat[i].fn != nil {
					hasImpureCallback = true
				}
			}
		}
		dfaPruneCand := uint64(capPlan.active_dfa_init) & pr.cPureDFAMask &^ uint64(capPlan.cprog.impure_eof_dfa_mask) &^ restartedDFAs
		if hasImpureCallback {
			dfaPruneCand &= pr.trackStarts[TrackRaw]
		}
		capPlan.prefix_prune_dfa_mask = C.uint64_t(dfaPruneCand)
		for ki, pi := range pr.killableProds {
			if ki >= C.RAGEL_MAX_PRODS {
				break
			}
			pd := &pr.prodDFAs[pi]
			kp := &capPlan.kill_prods[ki]
			kp.idx = C.uint16_t(pi)
			kp.killable = boolToU8(pd.killable)
			kp.no_eff_prunable = boolToU8(pd.noEffectPrunable)
			for w := 0; w < 4; w++ {
				kp.kill_all_mask[w] = C.uint64_t(pd.killAllMask[w])
				kp.entry_mask[w] = C.uint64_t(pd.entryMask[w])
				kp.effect_mask[w] = C.uint64_t(pd.effectMask[w])
			}
			capPlan.num_kill_prods = C.uint32_t(ki + 1)
		}
		for i := 0; i < 64; i++ {
			if i < len(pr.subEOFGuardIdx) {
				capPlan.sub_guard_idx[i] = C.int8_t(pr.subEOFGuardIdx[i])
			} else {
				capPlan.sub_guard_idx[i] = -1
			}
		}
		for gi := range pr.subEOFGuards {
			sg := &pr.subEOFGuards[gi]
			cg := &capPlan.sub_guards[gi]
			for w := 0; w < FlagWords; w++ {
				cg.flag_mask[w] = C.uint64_t(sg.flagMask[w])
				cg.or_flag_mask[w] = C.uint64_t(sg.orFlagMask[w])
			}
			for w := 0; w < 4; w++ {
				cg.byte_mask[w] = C.uint64_t(sg.byteMask[w])
				cg.reject_byte_mask[w] = C.uint64_t(sg.rejectByteMask[w])
				cg.reject_byte_mask2[w] = C.uint64_t(sg.rejectByteMask2[w])
			}
			for si := 0; si < 2; si++ {
				ss := &sg.orSubsets[si]
				cs := &cg.subsets[si]
				for w := 0; w < 4; w++ {
					cs.mask[w] = C.uint64_t(ss.byteMask[w])
					cs.step_mask[w] = C.uint64_t(ss.stepMask[w])
					cs.decoded_mask[w] = C.uint64_t(ss.decodedMask[w])
				}
				for mi := 0; mi < 16; mi++ {
					cs.magic_prefix2[mi] = C.uint16_t(ss.magicPrefix2[mi])
				}
				for ni := 0; ni < 8; ni++ {
					cs.allow_nul_prefix2[ni] = C.uint16_t(ss.allowNulPrefix2[ni])
				}
				for k := 0; k < 3; k++ {
					for w := 0; w < 4; w++ {
						cs.req[k][w] = C.uint64_t(ss.reqMasks[k][w])
					}
				}
				cs.min_len = C.int32_t(ss.minLen)
				cs.max_len = C.int32_t(ss.maxLen)
				cs.enabled = boolToU8(ss.enabled)
				cs.tracks = C.uint8_t(ss.tracks)
				cs.len_mod_mask = C.uint8_t(ss.lenModMask)
				cs.step_stride = C.uint8_t(ss.stepStride)
				cs.decoded_kind = C.uint8_t(ss.decodedKind)
				cs.magic_prefix2_count = C.uint8_t(ss.magicPrefix2Count)
				cs.allow_nul_prefix2_count = C.uint8_t(ss.allowNulPrefix2Count)
			}
			cg.flag_words_mask = C.uint32_t(sg.flagWordsMask)
			cg.or_flag_words_mask = C.uint32_t(sg.orFlagWordsMask)
			cg.min_len = C.int32_t(sg.minLen)
			cg.max_len = C.int32_t(sg.maxLen)
			cg.allow_wrap_min_len = C.int32_t(sg.allowWrapMinLen)
			cg.or_min_ws_run = C.int32_t(sg.orMinWSRun)
			cg.or_min_len = C.int32_t(sg.orMinLen)
			cg.reg_id = C.uint16_t(sg.regID)
			cg.or_min_nest = C.uint16_t(sg.orMinNest)
			cg.clause_start = C.uint16_t(sg.clauseStart)
			cg.clause_count = C.uint16_t(sg.clauseCount)
			cg.skip_tracks = C.uint8_t(sg.skipTracks)
			cg.or_accessed = boolToU8(sg.orAccessed)
			cg.or_active_chain = boolToU8(sg.orActiveChain)
			cg.has_flags = boolToU8(sg.hasFlags)
			cg.has_or_flags = boolToU8(sg.hasOrFlags)
			cg.has_reg = boolToU8(sg.hasReg)
			cg.has_byte_mask = boolToU8(sg.hasByteMask)
			cg.has_reject_byte_mask = boolToU8(sg.hasRejectByteMask)
			cg.has_reject_byte_mask2 = boolToU8(sg.hasRejectByteMask2)
			cg.reject_first_byte = C.uint8_t(sg.rejectFirstByte)
			cg.allow_on_dec_esc = boolToU8(sg.allowOnDecodedEscape)
			cg.allow_on_dec_comment = boolToU8(sg.allowOnDecodedComment)
			cg.allow_wrap_byte = C.uint8_t(sg.allowWrapByte)
			cg.has_or_subset = boolToU8(sg.hasOrSubset)
		}
		capPlan.num_sub_clauses = C.uint16_t(len(pr.subEOFClauses))
		for ci := range pr.subEOFClauses {
			sc := &pr.subEOFClauses[ci]
			cc := &capPlan.sub_clauses[ci]
			cc.min_len = C.int32_t(sc.minLen)
			cc.max_len = C.int32_t(sc.maxLen)
			cc.num_req_any = C.uint8_t(sc.numReqAny)
			cc.has_first = boolToU8(sc.hasFirst)
			cc.has_last = boolToU8(sc.hasLast)
			cc.req_no_lead_ws = boolToU8(sc.reqNoLeadWS)
			cc.req_lead_ws = boolToU8(sc.reqLeadWS)
			cc.num_pos = C.uint8_t(sc.numPos)
			cc.tracks = C.uint8_t(sc.tracks)
			cc.allow_all_ws = boolToU8(sc.allowAllWS)
			cc.req_all[0] = C.uint64_t(sc.reqAll[0])
			cc.req_all[1] = C.uint64_t(sc.reqAll[1])
			for w := 0; w < 4; w++ {
				cc.first_mask[w] = C.uint64_t(sc.firstMask[w])
			}
			cc.last_mask[0] = C.uint64_t(sc.lastMask[0])
			cc.last_mask[1] = C.uint64_t(sc.lastMask[1])
			for k := 0; k < 3; k++ {
				for w := 0; w < 4; w++ {
					cc.req_any[k][w] = C.uint64_t(sc.reqAny[k][w])
				}
			}
			for pi := 0; pi < 4; pi++ {
				cc.pos_off[pi] = C.uint8_t(sc.posOff[pi])
				cc.pos_byte[pi] = C.uint8_t(sc.posByte[pi])
			}
		}
		if opts.ZeroAllowFlags != nil {
			capPlan.has_zero_allow = 1
			for w := 0; w < FlagWords; w++ {
				capPlan.zero_allow_flags[w] = C.uint64_t(opts.ZeroAllowFlags[w])
			}
		}
		if opts.DropRejectFlags != nil {
			capPlan.has_drop_reject = 1
			for w := 0; w < FlagWords; w++ {
				capPlan.drop_reject_flags[w] = C.uint64_t(opts.DropRejectFlags[w])
			}
		}
		capPlan.zero_ignore_cats = boolToU8(opts.ZeroIgnoreCategories)
		if opts.HasZeroCaptureReg {
			capPlan.has_zero_capture_reg = 1
			capPlan.zero_capture_reg = C.uint16_t(opts.ZeroCaptureReg)
		}
		for ri, reg := range opts.ZeroCheckRegs {
			if ri >= 16 {
				break
			}
			capPlan.zero_check_regs[ri] = C.uint16_t(reg)
			capPlan.num_zero_regs = C.uint8_t(ri + 1)
		}
		for _, sid := range opts.ZeroAllowSlots {
			if int(sid) < 128 {
				capPlan.zero_allow_slot_mask[sid>>6] |= C.uint64_t(1) << (sid & 63)
			}
		}
		for si, sid := range opts.ZeroCaptureSlots {
			if si >= 4 || int(sid) >= 128 {
				break
			}
			capPlan.zero_capture_slots[si] = C.uint16_t(sid)
			capPlan.num_zero_capture_slots = C.uint8_t(si + 1)
		}
		if opts.ZeroB64ObserveMask != nil {
			for wi := 0; wi < 4; wi++ {
				capPlan.zero_b64_observe_mask[wi] = C.uint64_t(opts.ZeroB64ObserveMask[wi])
			}
		}
		for ri, reg := range opts.RegionEOFRegs {
			if ri >= 4 {
				break
			}
			capPlan.region_eof_regs[ri] = C.uint16_t(reg)
			capPlan.num_region_eof_regs = C.uint8_t(ri + 1)
		}
		capPlan.hist_symbols[0] = C.uint64_t(histSymbols[0])
		capPlan.hist_symbols[1] = C.uint64_t(histSymbols[1])
		for i := 0; i < regionLogLimit; i++ {
			capPlan.log2_tab[i] = C.double(fieldLog2[i])
			capPlan.log_prod_tab[i] = C.double(regionLogProducts[i])
		}
		if C.ragel_pk_plan_set_action(cp, &capPlan) == 0 {
			attachedAct = ap
		}
	}

	np := &pkPlanNative{cp: cp, actionPlan: attachedAct}
	runtime.SetFinalizer(np, func(x *pkPlanNative) {
		if x.cp != nil {
			C.ragel_pk_plan_free(x.cp)
			x.cp = nil
		}
	})
	return np
}

func (k *PacketKernel) lookupEdgeNative(state uint16, b byte) (uint16, bool) {
	if k == nil || k.native == nil || k.native.cp == nil {
		return 0, false
	}
	return uint16(C.ragel_pk_lookup_edge(k.native.cp, C.uint16_t(state), C.uint8_t(b))), true
}

func (k *PacketKernel) runPacketNative(w *pkWorkerNative, src []byte) (C.pk_run_result, bool) {
	if k == nil || k.native == nil || k.native.cp == nil || w == nil || w.cw == nil {
		var res C.pk_run_result
		res.fallback = 1
		return res, false
	}
	var ptr *C.uint8_t
	if len(src) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&src[0]))
	}
	w.res = C.pk_run_result{}
	C.ragel_pk_run_packet(k.native.cp, w.cw, ptr, C.int32_t(len(src)), 0, &w.res)
	return w.res, w.res.fallback == 0
}

// ResolveDeferredSketch resolves an arena-backed deferred sketch reference from
// the current packet kernel worker backing buffer (realloc-safe across the packet).
func (r *FlowCursor) ResolveDeferredSketch(off uint32, nwords uint16, packed uint16) DeferredSketch12 {
	if r == nil || r.kernelWorker == nil || r.kernelWorker.cw == nil || nwords == 0 || packed == 0 {
		return DeferredSketch12{}
	}
	cw := r.kernelWorker.cw
	if nwords == skRefSrcBytes {
		end := uint64(off) + uint64(packed)
		if int(end) > len(r.kernelWorker.lastSrc) {
			return DeferredSketch12{}
		}
		return makeByteDeferredSketch(r.kernelWorker.lastSrc[off:end], off, skKindSrcBytes)
	}
	if nwords == skRefDecArena {
		end := uint32(off) + uint32(packed)
		if cw.dec_arena == nil || end > uint32(cw.dec_len) {
			return DeferredSketch12{}
		}
		all := unsafe.Slice((*byte)(unsafe.Pointer(cw.dec_arena)), end)
		return makeByteDeferredSketch(all[off:end], off, skKindDecArena)
	}
	if cw.sketch_keys == nil || uint32(off)+uint32(nwords) > uint32(cw.sketch_keys_len) {
		return DeferredSketch12{}
	}
	keys := unsafe.Slice((*uint32)(unsafe.Pointer(cw.sketch_keys)), uint32(off)+uint32(nwords))
	return makeKeyDeferredSketch(keys[off:off+uint32(nwords)], off, packed, true)
}

// ResolveZeroTrans returns a borrowed read-only pointer to the 36-bin transition
// table of a committed zero-action field from the current packet (realloc-safe).
func (r *FlowCursor) ResolveZeroTrans(zeroIdx int32) *[36]uint16 {
	if r == nil || r.kernelWorker == nil || r.kernelWorker.cw == nil || zeroIdx < 0 {
		return nil
	}
	cw := r.kernelWorker.cw
	if cw.out_zero_acts == nil || uint32(zeroIdx) >= uint32(cw.zero_len) {
		return nil
	}
	zs := unsafe.Slice(cw.out_zero_acts, uint32(zeroIdx)+1)
	return (*[36]uint16)(unsafe.Pointer(&zs[zeroIdx].trans[0]))
}

// ResolveZeroAuxBytes returns a borrowed read-only slice from the current packet
// kernel worker auxiliary zero buffer (e.g. Base64 preview bytes, realloc-safe).
func (r *FlowCursor) ResolveZeroAuxBytes(off uint32, length uint16) []byte {
	if r == nil || r.kernelWorker == nil || r.kernelWorker.cw == nil || length == 0 {
		return nil
	}
	cw := r.kernelWorker.cw
	end := uint32(off) + uint32(length)
	if cw.dec_zero_buf == nil || end > uint32(cw.dec_zero_buf_len) {
		return nil
	}
	all := unsafe.Slice((*byte)(unsafe.Pointer(cw.dec_zero_buf)), end)
	return all[off:end:end]
}

var pkUniversalRow = machineRow{universal: true}

// feedPacketKernel executes the whole packet in a single native pass and
// delivers every committed field to the FlowCursor's sink. Returns (n, true)
// when handled natively, or (0, false) if fallback to the portable Go
// MachineCursor is required (before any sink notification has been emitted).
func (r *FlowCursor) feedPacketKernel(k *PacketKernel, src []byte) (int, bool) {
	if r.kernelWorker == nil {
		r.kernelWorker = newPKWorkerNative(256)
		if r.kernelWorker == nil {
			return 0, false
		}
	}
	w := r.kernelWorker
	w.lastSrc = src
	r.kernelFastClean = true
	f := &r.projection
	dst := f.sink

	wantWholeObs := false
	if ow, ok := dst.(interface{ ObserveWholeActions() bool }); ok {
		wantWholeObs = ow.ObserveWholeActions()
	}

	var fastSink FlowFastSink
	var compactScalarSink FlowCompactScalarSink
	useFast := false
	if dst != nil {
		if fs, ok := dst.(FlowFastSink); ok && fs.FastFieldMode() {
			fastSink = fs
			useFast = true
			if cs, ok := dst.(FlowCompactScalarSink); ok {
				compactScalarSink = cs
			}
		}
	}
	var fastMode C.uint8_t
	if useFast {
		fastMode = 1
	}

	ap := k.native.actionPlan
	useInplace := ap != nil && !wantWholeObs && is64BitInt && w.ensureLanes(ap)

	var (
		cgoP       *C.ragel_c_cgo_scratch
		tfP        *C.ragel_c_track_fixed
		sfP        *C.ragel_c_scratch_fixed
		rolesP     *C.int64_t
		caP        *C.int32_t
		nbP        *C.uint8_t
		nsP        *C.int32_t
		normStride C.int32_t
		stageCap   C.int32_t
		stageBytes C.int32_t
		stageWords C.int32_t
		dtfP       *C.ragel_c_track_fixed
		dcaP       *C.int32_t
		srcPtr     *C.uint8_t
	)
	res := &w.res
	eres := &w.eres
	*res = C.pk_run_result{}
	*eres = C.pk_exec_result{}
	if len(src) > 0 {
		srcPtr = (*C.uint8_t)(unsafe.Pointer(&src[0]))
	}
	if useInplace {
		el := w.execLane
		cgoP = &el.cgo.raw
		tfP = (*C.ragel_c_track_fixed)(unsafe.Pointer(&el.rawTrack.trackFixed))
		sfP = (*C.ragel_c_scratch_fixed)(unsafe.Pointer(&el.scratchFixed))
		rolesP = (*C.int64_t)(unsafe.Pointer(&el.Stats.HeadRoles[0]))
		caP = trackArenaPtr(&el.rawTrack)
		if len(el.normBuf) > 0 && len(el.normSpan) > 0 {
			nbP = (*C.uint8_t)(unsafe.Pointer(&el.normBuf[0]))
			nsP = (*C.int32_t)(unsafe.Pointer(&el.normSpan[0]))
			normStride = C.int32_t(len(el.normRawFrom))
			stageCap = C.int32_t(len(el.sd.q1.data))
			stageBytes = C.int32_t(cap(el.normBuf))
			stageWords = C.int32_t(cap(el.normSpan) - len(el.normRawFrom))
		}
		if el.decTrack.trackRuntime != nil {
			dtfP = (*C.ragel_c_track_fixed)(unsafe.Pointer(&el.decTrack.trackFixed))
			dcaP = trackArenaPtr(el.decTrack.trackRuntime)
		}
		C.ragel_pk_run_packet_ex(
			k.native.cp, w.cw, srcPtr, C.int32_t(len(src)), fastMode,
			cgoP, tfP, sfP, rolesP, caP,
			nbP, nsP, normStride, stageCap, stageBytes, stageWords,
			dtfP, dcaP, res, eres,
		)
		if res.fallback != 0 {
			return 0, false
		}
	} else {
		C.ragel_pk_run_packet(k.native.cp, w.cw, srcPtr, C.int32_t(len(src)), fastMode, res)
		if res.fallback != 0 {
			return 0, false
		}
		eres.next_idx = res.num_fields
	}

	cw := w.cw
	nf := int(res.num_fields)
	var fields []C.pk_field_rec
	if nf > 0 {
		fields = unsafe.Slice(cw.out_fields, nf)
	}
	var surfs []C.pk_surface_out
	if res.num_surfs > 0 {
		surfs = unsafe.Slice(cw.out_surfs, int(res.num_surfs))
	}
	var scalars []C.pk_scalar_out
	if res.num_scalars > 0 {
		scalars = unsafe.Slice(cw.out_scalars, int(res.num_scalars))
	}
	var decArena []byte
	if cw.dec_len > 0 {
		decArena = unsafe.Slice((*byte)(unsafe.Pointer(cw.dec_arena)), int(cw.dec_len))
	}

	s := &r.machine.stream

	var curStatus GrammarStatus
	var curLedgerOverflow bool
	var derivedUsed int
	derivedBudget := int(k.native.cp.derived_budget)

	batchStart := 0
	for batchStart < nf {
		batchEnd := int(eres.next_idx)
		hasLive := eres.has_live != 0
		hasMoreActions := eres.has_more_actions != 0
		needChainReset := !hasLive && batchEnd < nf
		if needChainReset {
			// Rare chain hit on a dropped role during track-only screening:
			// reset execLane and let Go deliver fields[batchEnd] via normal path.
			w.resetExecLane(ap)
			batchEnd++
		}
		var zeroActs []C.pk_action_zero_out
		if eres.num_zero_acts > 0 {
			zeroActs = unsafe.Slice(cw.out_zero_acts, int(eres.num_zero_acts))
		}
		var decZeroActs []C.pk_action_dec_zero_out
		if eres.num_dec_zero_acts > 0 {
			decZeroActs = unsafe.Slice(cw.out_dec_zero, int(eres.num_dec_zero_acts))
		}
		var compactHits []C.pk_action_compact_hit
		if eres.num_compact_hits > 0 {
			compactHits = unsafe.Slice(cw.out_compact_hits, int(eres.num_compact_hits))
		}
		var compactChains []C.pk_compact_chain
		if cw.compact_chain_len > 0 && cw.out_compact_chains != nil {
			compactChains = unsafe.Slice(cw.out_compact_chains, int(cw.compact_chain_len))
		}
		var decZeroBuf []byte
		if cw.dec_zero_buf_len > 0 {
			decZeroBuf = unsafe.Slice((*byte)(unsafe.Pointer(cw.dec_zero_buf)), int(cw.dec_zero_buf_len))
		}
		var allSketchKeys []uint32
		if cw.sketch_keys_len > 0 && cw.sketch_keys != nil {
			allSketchKeys = unsafe.Slice((*uint32)(unsafe.Pointer(cw.sketch_keys)), int(cw.sketch_keys_len))
		}

		for i := batchStart; i < batchEnd; i++ {
			rec := &fields[i]
			role := Role(rec.role)
			part := FlowPart(rec.part)
			rawStart := int(rec.raw_start)
			rawEnd := int(rec.raw_end)
			flen := rawEnd - rawStart

			needGoField := rec.outcome == C.PK_OUT_GO_FIELD || (rec.view != C.PK_VIEW_RAW && derivedUsed+flen > derivedBudget)

			// Fast-sink zero-copy path for read-only committed records (~96% of fields).
			// Defers full FlowIdentity (Scope/Ordinal/Input), ListEvent & route lookup until fallback/live paths.
			skipZeroFast := false
			zeroEOFReady := false
			decEOFReady := false
			if useFast && !needGoField {
				recFlags := rec.rec_flags
				hasItem := recFlags&C.PK_F_HAS_ITEM != 0
				inlineDec := rec.dec_off >= 0
				isAlias := !inlineDec && recFlags&C.PK_F_ALIAS != 0
				fSt := GrammarStatus(rec.field_status)
				evalLen := flen
				view := RawView
				if inlineDec {
					evalLen = int(rec.dec_len)
					view = GrammarView(rec.view)
				} else if isAlias {
					view = GrammarView(rec.view)
				}
				var itemFlags uint8
				if hasItem {
					if recFlags&C.PK_F_ITEM_DUP != 0 {
						itemFlags |= FastItemDup
					}
					if recFlags&C.PK_F_ITEM_DUP_UNK != 0 {
						itemFlags |= FastItemDupUnk
						curLedgerOverflow = true
					}
					if recFlags&C.PK_F_ITEM_BAD_NAME != 0 {
						itemFlags |= FastItemBadName
					}
					if recFlags&C.PK_F_ITEM_UNBAL != 0 {
						itemFlags |= FastItemUnbal
					}
				}
				var scopeID int32
				var scopeTag uint8
				if rec.scope_depth != 0 {
					scopeID = int32(rec.scope_id)
					scopeTag = uint8(rec.scope_tag)
				}
				fid := FastFieldID{
					Part:       part,
					PropRole:   Role(rec.prop_role),
					ValMask:    uint16(rec.prop_val_mask),
					Bare:       recFlags&C.PK_F_BARE != 0,
					ItemFlags:  itemFlags,
					ScopeTag:   scopeTag,
					ScopeDepth: uint8(rec.scope_depth),
					Parent:     int32(rec.parent_ord),
					ScopeID:    scopeID,
					PropClass:  Class(rec.prop_class),
				}
				switch rec.outcome {
				case C.PK_OUT_WIRE:
					curStatus |= fSt
					if hasItem {
						if recFlags&(C.PK_F_ITEM_BAD_NAME|C.PK_F_ITEM_UNBAL) != 0 {
							curStatus |= Invalid | Recovered
						}
					}
					if inlineDec {
						derivedUsed += evalLen
						f.stats.DerivedStarts++
						f.stats.DerivedBytes += evalLen
					} else if isAlias {
						derivedUsed += flen
						f.stats.SharedBytes += flen
					}
					f.stats.Fields++
					f.stats.FieldBytes += flen
					fastSink.CommitWire(fid, role, rawStart, rawEnd, uint16(rec.exact_tok), fSt)
					continue
				case C.PK_OUT_EMPTY:
					curStatus |= fSt
					if hasItem {
						if recFlags&(C.PK_F_ITEM_BAD_NAME|C.PK_F_ITEM_UNBAL) != 0 {
							curStatus |= Invalid | Recovered
						}
					}
					if inlineDec {
						derivedUsed += evalLen
						f.stats.DerivedStarts++
						f.stats.DerivedBytes += evalLen
					} else if isAlias {
						derivedUsed += flen
						f.stats.SharedBytes += flen
					}
					f.stats.Fields++
					f.stats.FieldBytes += flen
					fastSink.CommitEmpty(fid, role, rawStart, rawEnd, view, isAlias, fSt, hasItem)
					continue
				case C.PK_OUT_CONSTANT:
					if fSt == 0 && fastSink.CommitConstant(fid, role, rawStart, rawEnd, view, isAlias, uint16(rec.exact_tok), 0, hasItem) {
						if hasItem {
							if recFlags&(C.PK_F_ITEM_BAD_NAME|C.PK_F_ITEM_UNBAL) != 0 {
								curStatus |= Invalid | Recovered
							}
						}
						if inlineDec {
							derivedUsed += evalLen
							f.stats.DerivedStarts++
							f.stats.DerivedBytes += evalLen
						} else if isAlias {
							derivedUsed += flen
							f.stats.SharedBytes += flen
						}
						f.stats.Fields++
						f.stats.FieldBytes += flen
						continue
					}
				case C.PK_OUT_SCALAR_READY:
					if fSt == 0 && rec.raw_status == 0 && recFlags&(C.PK_F_HAS_SCALAR|C.PK_F_HAS_SURFACE) == (C.PK_F_HAS_SCALAR|C.PK_F_HAS_SURFACE) {
						so := &surfs[rec.surf_idx]
						sc := &scalars[rec.scalar_idx]
						var scalarDsk DeferredSketch12
						if sc.sketch_deferred == 2 {
							if inlineDec {
								doff := uint32(rec.dec_off)
								scalarDsk = makeByteDeferredSketch(decArena[doff:doff+uint32(evalLen)], doff, skKindDecArena)
							} else {
								scalarDsk = makeByteDeferredSketch(src[rawStart:rawEnd], uint32(rawStart), skKindSrcBytes)
							}
						} else if sc.sketch_deferred == 1 && len(allSketchKeys) > 0 {
							off := uint32(sc.sketch_key_off)
							nwords := uint32(sc.sketch_key_len)
							scalarDsk = makeKeyDeferredSketch(allSketchKeys[off:off+nwords], off, uint16(sc.width), true)
						}
						keyStart, keyEnd := 0, 0
						if recFlags&C.PK_F_HAS_SCOPED != 0 {
							keyStart, keyEnd = int(rec.key_start), int(rec.key_end)
						}
						committedScalar := false
						if compactScalarSink != nil {
							cs := (*CompactScalar)(unsafe.Pointer(sc))
							mask := (*[4]uint64)(unsafe.Pointer(&rec.mask[0]))
							committedScalar = compactScalarSink.CommitCompactScalar(
								fid, Role(rec.bound_role), rawStart, rawEnd, view, isAlias, hasItem,
								keyStart, keyEnd, cs, mask,
								uint64(so.win_best), int32(so.win_end), so.win_known != 0,
								uint64(so.words), Class(so.classes), scalarDsk,
							)
						} else {
							tv := &s.field.FieldFacts.Raw
							tv.View = view
							tv.Bytes = evalLen
							tv.Status = 0
							tv.Transform = 0
							tv.Delivery = 0
							tv.Mask[0] = uint64(rec.mask[0])
							tv.Mask[1] = uint64(rec.mask[1])
							tv.Mask[2] = uint64(rec.mask[2])
							tv.Mask[3] = uint64(rec.mask[3])
							tv.Words = uint64(so.words)
							tv.Classes = Class(so.classes)
							tv.Islands = 0
							sf := &tv.Surface
							sf.Committed = so.committed != 0
							sf.Marked = so.marked != 0
							sf.WindowKnown = so.win_known != 0
							if sf.WindowKnown {
								we := int(so.win_end)
								wb := uint64(so.win_best)
								ws := ((we-1)/32 - 1) * 32
								if ws < 0 {
									ws = 0
								}
								sf.Window = SyntaxWindow{
									Start: ws, End: we,
									Quotes: uint8(wb), Brackets: uint8(wb >> 8), Escapes: uint8(wb >> 16), Operators: uint8(wb >> 24),
									Separators: uint8(wb >> 32), Spaces: uint8(wb >> 40), Controls: uint8(wb >> 48), Punctuation: uint8(wb >> 56),
								}
							} else {
								sf.Window = SyntaxWindow{}
							}
							tv.HasTerminal = true
							t := &tv.Terminal
							t.StatisticsOnly = false
							t.Forms = uint64(sc.forms)
							t.RunHits = uint8(sc.run_hits)
							t.FollowedHits = uint8(sc.followed_hits)
							t.Word = FlowWord{Tags: uint8(sc.word_tags), Hits: uint8(sc.word_hits), Whole: sc.word_whole != 0}
							ro := &t.Rollup
							ro.Width = int(sc.width)
							ro.Counts = uint64(sc.counts)
							ro.Channels = uint64(sc.channels)
							ro.Entropy = float64(sc.entropy)
							ro.Spread = float64(sc.spread)
							if sc.sketch_deferred == 0 {
								for j := 0; j < 12; j++ {
									ro.Sketch[j] = int16(sc.sketch[j])
								}
							}
							ro.Split[0] = RollupSplit{Head: uint8(sc.split_head[0]), Total: uint8(sc.split_total[0])}
							ro.Split[1] = RollupSplit{Head: uint8(sc.split_head[1]), Total: uint8(sc.split_total[1])}
							ro.Partitioned = sc.partitioned != 0
							if ro.Partitioned {
								for j := 0; j < 6; j++ {
									ro.Groups[j] = RollupSplit{Head: uint8(sc.group_head[j]), Total: uint8(sc.group_total[j])}
								}
							}
							ro.Adjacent = uint8(sc.adjacent)
							ro.Lag3 = uint8(sc.lag3)
							ro.Lag2Only = uint8(sc.lag2_only)
							ro.Tags = uint8(sc.tags)
							ro.Complete = sc.complete != 0
							ro.EntropyKnown = sc.entropy_known != 0
							committedScalar = fastSink.CommitScalar(fid, Role(rec.bound_role), rawStart, rawEnd, view, isAlias, hasItem, keyStart, keyEnd, tv, scalarDsk)
						}
						if committedScalar {
							if hasItem {
								if recFlags&(C.PK_F_ITEM_BAD_NAME|C.PK_F_ITEM_UNBAL) != 0 {
									curStatus |= Invalid | Recovered
								}
							}
							if inlineDec {
								derivedUsed += evalLen
								f.stats.DerivedStarts++
								f.stats.DerivedBytes += evalLen
							} else if isAlias {
								derivedUsed += flen
								f.stats.SharedBytes += flen
							}
							f.stats.Fields++
							f.stats.FieldBytes += flen
							continue
						}
						if sc.sketch_deferred != 0 && scalarDsk.Matches(false) {
							if scalarDsk.isByteBacked() {
								sketchBytesBinsInto(scalarDsk.byteSlice(), &w.sketchTmp)
							} else {
								sketchKeyBinsInto(scalarDsk.keySlice(), scalarDsk.packed, &w.sketchTmp)
							}
							for j := 0; j < 12; j++ {
								sc.sketch[j] = C.int16_t(w.sketchTmp[j] * 4)
							}
							sc.sketch_deferred = 0
						}
						if rec.aux_flags&C.PK_AF_SKIP_SURF != 0 {
							C.ragel_pk_fill_surface(k.native.cp, w.cw, C.int32_t(i), srcPtr)
						}
					}
				case C.PK_OUT_DROPPED:
					if ap != nil && fSt == 0 {
						z := &zeroActs[rec.scalar_idx]
						eofNeedFull := false
						if z.pending_eof_subs != 0 {
							var evalSlice []byte
							if inlineDec {
								doff := int(rec.dec_off)
								evalSlice = decArena[doff : doff+evalLen : doff+evalLen]
							} else {
								evalSlice = src[rawStart:rawEnd:rawEnd]
							}
							if w.runZeroPendingEOF(k.native.cp, ap, z, evalSlice) != 0 {
								eofNeedFull = true
							}
						}
						if !eofNeedFull && fastSink.CommitDropped(fid, rawStart, rawEnd, w.fillCompactZero(ap.prog, z, int32(rec.scalar_idx), nil, 0, 0)) {
							if hasItem {
								if recFlags&(C.PK_F_ITEM_BAD_NAME|C.PK_F_ITEM_UNBAL) != 0 {
									curStatus |= Invalid | Recovered
								}
							}
							if inlineDec {
								derivedUsed += evalLen
							} else if isAlias {
								derivedUsed += flen
								f.stats.SharedBytes += flen
							}
							f.stats.ActionStarts++
							f.stats.ActionBytes += evalLen
							f.stats.Fields++
							f.stats.FieldBytes += flen
							continue
						}
						if rec.aux_flags&(C.PK_AF_SKIP_SURF|C.PK_AF_DEFER_WIN|C.PK_AF_DEFER_IMB|C.PK_AF_DEFER_UTF8) != 0 {
							C.ragel_pk_fill_surface(k.native.cp, w.cw, C.int32_t(i), srcPtr)
						}
						skipZeroFast = true
					}
				case C.PK_OUT_ACTION_ZERO:
					if ap != nil && fSt == 0 && recFlags&C.PK_F_HAS_SURFACE != 0 {
						z := &zeroActs[rec.scalar_idx]
						zeroOutcome := 0
						if z.pending_eof_subs != 0 {
							var evalSlice []byte
							if inlineDec {
								doff := int(rec.dec_off)
								evalSlice = decArena[doff : doff+evalLen : doff+evalLen]
							} else {
								evalSlice = src[rawStart:rawEnd:rawEnd]
							}
							zeroOutcome = w.runZeroPendingEOF(k.native.cp, ap, z, evalSlice)
						}
						if zeroOutcome == 0 {
							so := &surfs[rec.surf_idx]
							var win SyntaxWindow
							if so.win_known != 0 {
								we := int(so.win_end)
								wb := uint64(so.win_best)
								ws := ((we-1)/32 - 1) * 32
								if ws < 0 {
									ws = 0
								}
								win = SyntaxWindow{
									Start: ws, End: we,
									Quotes: uint8(wb), Brackets: uint8(wb >> 8), Escapes: uint8(wb >> 16), Operators: uint8(wb >> 24),
									Separators: uint8(wb >> 32), Spaces: uint8(wb >> 40), Controls: uint8(wb >> 48), Punctuation: uint8(wb >> 56),
								}
							}
							keyStart, keyEnd := 0, 0
							if recFlags&C.PK_F_HAS_SCOPED != 0 {
								keyStart, keyEnd = int(rec.key_start), int(rec.key_end)
							}
							var evalSlice []byte
							var keyOff uint32
							var byteRef uint8
							if inlineDec {
								doff := uint32(rec.dec_off)
								evalSlice = decArena[doff : doff+uint32(evalLen) : doff+uint32(evalLen)]
								keyOff = doff
								byteRef = 2
							} else {
								evalSlice = src[rawStart:rawEnd:rawEnd]
								keyOff = uint32(rawStart)
								byteRef = 1
							}
							if fastSink.CommitZeroAction(fid, Role(rec.bound_role), rawStart, rawEnd, view, isAlias, hasItem, keyStart, keyEnd, so.unclosed != 0, int(so.imbalance), win, w.fillCompactZero(ap.prog, z, int32(rec.scalar_idx), evalSlice, keyOff, byteRef)) {
								if hasItem {
									if recFlags&(C.PK_F_ITEM_BAD_NAME|C.PK_F_ITEM_UNBAL) != 0 {
										curStatus |= Invalid | Recovered
									}
								}
								if inlineDec {
									derivedUsed += evalLen
								} else if isAlias {
									derivedUsed += flen
									f.stats.SharedBytes += flen
								}
								f.stats.ActionStarts++
								f.stats.ActionBytes += evalLen
								f.stats.Fields++
								f.stats.FieldBytes += flen
								continue
							}
							skipZeroFast = true
						} else if zeroOutcome == 1 {
							zeroEOFReady = true
						} else {
							skipZeroFast = true
						}
					} else if ap != nil && fSt != 0 && recFlags&C.PK_F_HAS_SURFACE != 0 {
						z := &zeroActs[rec.scalar_idx]
						zeroOutcome := 0
						if z.pending_eof_subs != 0 {
							var evalSlice []byte
							if inlineDec {
								doff := int(rec.dec_off)
								evalSlice = decArena[doff : doff+evalLen : doff+evalLen]
							} else {
								evalSlice = src[rawStart:rawEnd:rawEnd]
							}
							zeroOutcome = w.runZeroPendingEOF(k.native.cp, ap, z, evalSlice)
						}
						if zeroOutcome == 1 {
							zeroEOFReady = true
						} else if zeroOutcome == 0 && w.loadZeroEOFReady(k.native.cp, z) {
							zeroEOFReady = true
						} else {
							skipZeroFast = true
						}
					}
				case C.PK_OUT_ACTION_B64_ZERO:
					if ap != nil && fSt == 0 && recFlags&C.PK_F_HAS_SURFACE != 0 {
						z := &zeroActs[rec.scalar_idx]
						boff := int(z.b64_arena_off)
						blen := int(z.b64_len)
						b64Slice := decZeroBuf[boff : boff+blen : boff+blen]
						b64Outcome := 0
						if z.pending_eof_subs != 0 || z.b64_pending_eof_subs != 0 {
							var evalSlice []byte
							if inlineDec {
								doff := int(rec.dec_off)
								evalSlice = decArena[doff : doff+evalLen : doff+evalLen]
							} else {
								evalSlice = src[rawStart:rawEnd:rawEnd]
							}
							b64Outcome = w.runB64ZeroPendingEOF(k.native.cp, ap, z, evalSlice, b64Slice)
						}
						if b64Outcome == 0 {
							so := &surfs[rec.surf_idx]
							var win SyntaxWindow
							if so.win_known != 0 {
								we := int(so.win_end)
								wb := uint64(so.win_best)
								ws := ((we-1)/32 - 1) * 32
								if ws < 0 {
									ws = 0
								}
								win = SyntaxWindow{
									Start: ws, End: we,
									Quotes: uint8(wb), Brackets: uint8(wb >> 8), Escapes: uint8(wb >> 16), Operators: uint8(wb >> 24),
									Separators: uint8(wb >> 32), Spaces: uint8(wb >> 40), Controls: uint8(wb >> 48), Punctuation: uint8(wb >> 56),
								}
							}
							keyStart, keyEnd := 0, 0
							if recFlags&C.PK_F_HAS_SCOPED != 0 {
								keyStart, keyEnd = int(rec.key_start), int(rec.key_end)
							}
							var evalSlice []byte
							var keyOff uint32
							var byteRef uint8
							if inlineDec {
								doff := uint32(rec.dec_off)
								evalSlice = decArena[doff : doff+uint32(evalLen) : doff+uint32(evalLen)]
								keyOff = doff
								byteRef = 2
							} else {
								evalSlice = src[rawStart:rawEnd:rawEnd]
								keyOff = uint32(rawStart)
								byteRef = 1
							}
							cz := w.fillCompactZero(ap.prog, z, int32(rec.scalar_idx), evalSlice, keyOff, byteRef)
							cz.B64Buf = b64Slice
							if fastSink.CommitZeroAction(fid, Role(rec.bound_role), rawStart, rawEnd, view, isAlias, hasItem, keyStart, keyEnd, so.unclosed != 0, int(so.imbalance), win, cz) {
								if hasItem {
									if recFlags&(C.PK_F_ITEM_BAD_NAME|C.PK_F_ITEM_UNBAL) != 0 {
										curStatus |= Invalid | Recovered
									}
								}
								if inlineDec {
									derivedUsed += evalLen
								} else if isAlias {
									derivedUsed += flen
									f.stats.SharedBytes += flen
								}
								f.stats.ActionStarts++
								f.stats.ActionBytes += evalLen
								f.stats.Fields++
								f.stats.FieldBytes += flen
								continue
							}
						}
						skipZeroFast = true
					}
				case C.PK_OUT_ACTION_DEC_ZERO:
					if ap != nil && fSt == 0 && recFlags&C.PK_F_HAS_SURFACE != 0 {
						z := &zeroActs[rec.scalar_idx]
						dz := &decZeroActs[z.dec_zero_idx]
						decOutcome := 0
						if z.pending_eof_subs != 0 || dz.dec_pending_eof_subs != 0 {
							var evalSlice []byte
							if inlineDec {
								doff := int(rec.dec_off)
								evalSlice = decArena[doff : doff+evalLen : doff+evalLen]
							} else {
								evalSlice = src[rawStart:rawEnd:rawEnd]
							}
							var normSlice []byte
							if dz.has_norm_buf != 0 {
								noff := int(dz.norm_arena_off)
								nlen := int(dz.norm_len)
								normSlice = decZeroBuf[noff : noff+nlen : noff+nlen]
							}
							decOutcome = w.runDecZeroPendingEOF(k.native.cp, ap, z, dz, evalSlice, normSlice)
						}
						if decOutcome == 0 {
							so := &surfs[rec.surf_idx]
							var win SyntaxWindow
							if so.win_known != 0 {
								we := int(so.win_end)
								wb := uint64(so.win_best)
								ws := ((we-1)/32 - 1) * 32
								if ws < 0 {
									ws = 0
								}
								win = SyntaxWindow{
									Start: ws, End: we,
									Quotes: uint8(wb), Brackets: uint8(wb >> 8), Escapes: uint8(wb >> 16), Operators: uint8(wb >> 24),
									Separators: uint8(wb >> 32), Spaces: uint8(wb >> 40), Controls: uint8(wb >> 48), Punctuation: uint8(wb >> 56),
								}
							}
							keyStart, keyEnd := 0, 0
							if recFlags&C.PK_F_HAS_SCOPED != 0 {
								keyStart, keyEnd = int(rec.key_start), int(rec.key_end)
							}
							if fastSink.CommitZeroAction(fid, Role(rec.bound_role), rawStart, rawEnd, view, isAlias, hasItem, keyStart, keyEnd, so.unclosed != 0, int(so.imbalance), win, w.fillCompactDecZero(ap.prog, z, dz, int32(rec.scalar_idx))) {
								if hasItem {
									if recFlags&(C.PK_F_ITEM_BAD_NAME|C.PK_F_ITEM_UNBAL) != 0 {
										curStatus |= Invalid | Recovered
									}
								}
								if inlineDec {
									derivedUsed += evalLen
								} else if isAlias {
									derivedUsed += flen
									f.stats.SharedBytes += flen
								}
								f.stats.ActionStarts++
								f.stats.ActionBytes += evalLen
								f.stats.Fields++
								f.stats.FieldBytes += flen
								continue
							}
							if w.loadDecZeroReady(k.native.cp, z, dz) {
								decEOFReady = true
							} else {
								skipZeroFast = true
							}
						} else if decOutcome == 1 {
							decEOFReady = true
						} else {
							skipZeroFast = true
						}
					}
				}
			}

			st, dUsed := r.feedPacketKernelSlowField(
				k, w, src, srcPtr, rec, i, surfs, scalars, decArena, zeroActs, decZeroActs, compactHits, compactChains, decZeroBuf,
				ap, dst, useFast, needGoField, skipZeroFast, zeroEOFReady, decEOFReady, derivedUsed,
			)
			curStatus |= st
			derivedUsed = dUsed
		}

		batchStart = batchEnd
		if batchStart < nf && useInplace {
			if !hasMoreActions {
				eres.next_idx = C.int32_t(nf)
				eres.has_live = 0
			} else {
				if !w.execClean {
					w.resetExecLane(ap)
				}
				C.ragel_pk_exec_actions(
					k.native.cp, w.cw, srcPtr, C.int32_t(len(src)),
					C.int32_t(batchStart), C.int32_t(nf),
					cgoP, tfP, sfP, rolesP, caP,
					nbP, nsP, normStride, stageCap, stageBytes, stageWords,
					dtfP, dcaP, eres,
				)
			}
		}
	}

	r.machine.pos = int(res.consumed)
	r.machine.done = res.done != 0
	r.machine.flags = uint64(res.flags)
	r.machine.status = GrammarStatus(res.status) | curStatus
	r.machine.ledgerOverflow = res.ledger_overflow != 0 || curLedgerOverflow || f.ledgerOverflow
	r.machine.dropped = int(res.dropped)
	r.machine.stream.stats.RawBytes += int(res.raw_bytes)
	r.machine.stream.stats.Fields = nf + int(res.dropped)
	r.machine.stream.stats.Recoveries += int(res.recoveries)
	r.machine.stream.stats.DerivedBytes = derivedUsed
	if r.projDirty {
		f.release()
		r.projDirty = false
	}
	return int(res.consumed), true
}

//go:noinline
func (r *FlowCursor) feedPacketKernelSlowField(
	k *PacketKernel,
	w *pkWorkerNative,
	src []byte,
	srcPtr *C.uint8_t,
	rec *C.pk_field_rec,
	i int,
	surfs []C.pk_surface_out,
	scalars []C.pk_scalar_out,
	decArena []byte,
	zeroActs []C.pk_action_zero_out,
	decZeroActs []C.pk_action_dec_zero_out,
	compactHits []C.pk_action_compact_hit,
	compactChains []C.pk_compact_chain,
	decZeroBuf []byte,
	ap *FlowActionPlan,
	dst FlowSink,
	useFast bool,
	needGoField bool,
	skipZeroFast bool,
	zeroEOFReady bool,
	decEOFReady bool,
	derivedUsed int,
) (GrammarStatus, int) {
	f := &r.projection
	r.projDirty = true
	x := &f.field
	s := &r.machine.stream
	mp := f.source.plan
	routes := &f.plan.fields
	eres := &w.eres
	var gate ActionGate
	hasGate := false
	if dst != nil {
		gate, hasGate = dst.(ActionGate)
	}
	var sub ActionSubscriber
	hasSub := false
	if dst != nil {
		sub, hasSub = dst.(ActionSubscriber)
	}
	var curStatus GrammarStatus

	role := Role(rec.role)
	part := FlowPart(rec.part)
	rawStart := int(rec.raw_start)
	rawEnd := int(rec.raw_end)
	flen := rawEnd - rawStart

	var scope Scope
	if rec.scope_depth != 0 {
		scope = Scope{
			ID:     int(rec.scope_id),
			Parent: int(rec.scope_parent),
			Depth:  uint8(rec.scope_depth),
			Tag:    uint8(rec.scope_tag),
		}
	}
	id := FlowIdentity{
		Scope: scope,
		Input: f.kind,
		Property: PropertyIdentity{
			ID:        uint16(rec.prop_id),
			Role:      Role(rec.prop_role),
			ValueMask: uint16(rec.prop_val_mask),
			Class:     Class(rec.prop_class),
		},
		Part:    part,
		Ordinal: int(rec.ordinal),
		Parent:  int(rec.parent_ord),
		Bare:    rec.rec_flags&C.PK_F_BARE != 0,
	}

	route := &routes[part]

	// Populate optional ListEvent when this field closes a list group.
	var itemPtr *ListEvent
	if rec.rec_flags&C.PK_F_HAS_ITEM != 0 {
		f.item = ListEvent{
			ValueID:      uint16(rec.exact_tok),
			ValueIndexed: rec.rec_flags&C.PK_F_ITEM_VAL_IDX != 0,
			ListPair: ListPair{
				Start:            int(rec.item_start),
				Equal:            int(rec.item_equal),
				End:              int(rec.item_end),
				NameShape:        uint32(rec.item_name_shape),
				First:            rec.rec_flags&C.PK_F_ITEM_FIRST != 0,
				NameMatch:        rec.rec_flags&C.PK_F_ITEM_MATCH != 0,
				BadName:          rec.rec_flags&C.PK_F_ITEM_BAD_NAME != 0,
				Quoted:           rec.rec_flags&C.PK_F_ITEM_QUOTED != 0,
				Unbalanced:       rec.rec_flags&C.PK_F_ITEM_UNBAL != 0,
				Duplicate:        rec.rec_flags&C.PK_F_ITEM_DUP != 0,
				DuplicateUnknown: rec.rec_flags&C.PK_F_ITEM_DUP_UNK != 0,
			},
		}
		f.item.setStatus()
		if f.item.DuplicateUnknown {
			f.ledgerOverflow = true
			r.machine.ledgerOverflow = true
		}
		curStatus |= f.item.coreStatus()
		itemPtr = &f.item
	}

	if needGoField {
		r.kernelFastClean = false
		if rec.outcome == C.PK_OUT_ACTION_LIVE {
			w.execClean = false
		}
		// Single-field fallback to Go GrammarStream (derived fork, >=selMin, or expr>=limit).
		gp := mp.program(role)
		s.plan = gp
		s.active = false
		if s.derivedDirty || s.field.Derived.View != RawView {
			clearDirtyView(&s.field.Derived)
			s.derivedDirty = false
		}
		s.stats.DerivedBytes = derivedUsed
		_ = s.Begin(role, rawStart)
		if int(role) < len(mp.guards) {
			s.guard = mp.guards[role]
		}
		x.open(s, route, id)
		if !route.plain && route.effective {
			f.column.open(x, rawStart)
			x.effective = &f.column
		}
		if rec.exact_tok != 0 || (rec.rec_flags&C.PK_F_ITEM_VAL_IDX != 0) {
			x.raw.committed = uint16(rec.exact_tok)
			x.raw.hasCommitted = true
			x.rawDirty = true
		} else if rec.rec_flags&C.PK_F_HAS_ITEM == 0 && rec.prop_id != 0 {
			x.raw.committed = uint16(rec.exact_tok)
			x.raw.hasCommitted = rec.exact_tok != 0
		}
		x.item = itemPtr
		if rec.rec_flags&C.PK_F_HAS_SCOPED != 0 {
			x.keyStart = int(rec.key_start)
			x.keyEnd = int(rec.key_end)
		} else {
			x.keyEnd = -1
		}
		if flen >= 16 && gp.surface != nil && gp.surfaceNative != nil && gp.lex.ids == 0 &&
			!s.terminalActive && s.field.Derived.View == RawView && s.guard == nil && s.sequence == nil && !s.emitting() {
			s.leanSurface = useFast && route.effectiveOnly && route.actions != nil
			for off := 0; off < flen; {
				nstep, _ := s.surfaceOnlySpan(&pkUniversalRow, 0, src[rawStart+off:rawEnd], src[rawStart+off], rawStart+off)
				if nstep > 0 {
					off += nstep
				} else {
					s.acceptByte(src[rawStart+off])
					s.stats.RawBytes++
					off++
				}
			}
			s.leanSurface = false
		} else if flen > 0 {
			_ = s.Feed(src[rawStart:rawEnd])
		}
		derivedUsed = s.stats.DerivedBytes
		baseSt := GrammarStatus(rec.field_status)
		s.field.Status |= baseSt
		s.commitView()
		s.active = false
		ff := &s.field.FieldFacts
		if int(role) < len(mp.isolated) && mp.isolated[role] && ff.Derived.View != RawView {
			ff.Status = baseSt | ff.Derived.Transform | (ff.Status &^ (Invalid | Recovered))
		}
		curStatus |= ff.Status
		if x.effective != nil {
			if flen == 0 && x.actions.status == 0 {
				x.actions.reset(nil)
			} else if failure := x.actionSource().Transform; failure != 0 {
				x.actions.status |= failure
			}
		}
		x.close(dst, &f.stats)
		curStatus |= x.actions.status
		return curStatus, derivedUsed
	}

	// Native C99 fast field delivery (fallback / live / observation fields).
	inlineDec := rec.dec_off >= 0
	ff := &s.field.FieldFacts
	ff.RawStart = rawStart
	ff.RawEnd = rawEnd
	ff.Role = role
	ff.Status = GrammarStatus(rec.field_status)
	ff.Known = 0
	ff.Facts = 0
	curStatus |= ff.Status

	var tv *ViewFacts
	var evalLen int
	if inlineDec {
		ff.Raw.View = RawView
		ff.Raw.Bytes = flen
		ff.Raw.Mask = [4]uint64{}
		ff.Raw.Status = 0
		ff.Raw.Transform = 0
		ff.Raw.HasTerminal = false
		tv = &ff.Derived
		tv.View = GrammarView(rec.view)
		s.derivedDirty = true
		evalLen = int(rec.dec_len)
		x.alias = RawView
		derivedUsed += evalLen
	} else {
		tv = &ff.Raw
		tv.View = RawView
		evalLen = flen
		if rec.rec_flags&C.PK_F_ALIAS != 0 {
			dv := GrammarView(rec.view)
			ff.Derived.View = dv
			ff.Derived.Transform = 0
			ff.Derived.Status = GrammarStatus(rec.raw_status)
			ff.Derived.Bytes = flen
			s.derivedDirty = true
			x.alias = dv
			derivedUsed += flen
		} else {
			if s.derivedDirty || ff.Derived.View != RawView {
				clearDirtyView(&ff.Derived)
				s.derivedDirty = false
			}
			x.alias = RawView
		}
	}

	tv.Bytes = evalLen
	tv.Mask[0] = uint64(rec.mask[0])
	tv.Mask[1] = uint64(rec.mask[1])
	tv.Mask[2] = uint64(rec.mask[2])
	tv.Mask[3] = uint64(rec.mask[3])
	tv.Status = GrammarStatus(rec.raw_status)
	tv.Transform = 0
	tv.Delivery = 0

	if rec.rec_flags&C.PK_F_HAS_SURFACE != 0 {
		if rec.aux_flags&(C.PK_AF_DEFER_IMB|C.PK_AF_DEFER_UTF8) != 0 {
			C.ragel_pk_fill_surface(k.native.cp, w.cw, C.int32_t(i), srcPtr)
		}
		so := &surfs[rec.surf_idx]
		tv.Words = uint64(so.words)
		tv.Classes = Class(so.classes)
		tv.Boundaries = uint32(so.boundaries)
		tv.Atoms = int(so.atoms)
		tv.Groups = 0
		sf := &tv.Surface
		sf.Count = int(so.count)
		sf.Distinct = int(so.distinct)
		sf.Totals[0] = uint32(so.totals[0])
		sf.Totals[1] = uint32(so.totals[1])
		sf.Totals[2] = uint32(so.totals[2])
		sf.Totals[3] = uint32(so.totals[3])
		sf.Totals[4] = uint32(so.totals[4])
		sf.Totals[5] = uint32(so.totals[5])
		sf.Totals[6] = uint32(so.totals[6])
		sf.Totals[7] = uint32(so.totals[7])
		sf.Trimmed = int(so.trimmed)
		sf.Depth = int(so.depth)
		sf.Quotes = int(so.quotes)
		sf.Imbalance = int(so.imbalance)
		sf.Flags = uint16(so.surf_flags)
		sf.Committed = so.committed != 0
		sf.UTF8Checked = so.utf8_checked != 0
		sf.ValidUTF8 = so.valid_utf8 != 0
		sf.Unclosed = so.unclosed != 0
		sf.Marked = so.marked != 0
		sf.WindowKnown = so.win_known != 0
		if sf.WindowKnown {
			we := int(so.win_end)
			wb := uint64(so.win_best)
			ws := ((we-1)/32 - 1) * 32
			if ws < 0 {
				ws = 0
			}
			sf.Window = SyntaxWindow{
				Start:       ws,
				End:         we,
				Quotes:      uint8(wb),
				Brackets:    uint8(wb >> 8),
				Escapes:     uint8(wb >> 16),
				Operators:   uint8(wb >> 24),
				Separators:  uint8(wb >> 32),
				Spaces:      uint8(wb >> 40),
				Controls:    uint8(wb >> 48),
				Punctuation: uint8(wb >> 56),
			}
		}
	} else {
		tv.Words = 0
		tv.Classes = 0
		tv.Boundaries = MorphBoundEOF
		tv.Atoms = 0
		tv.Groups = 0
		if tv.Surface.Committed {
			tv.Surface = SurfaceFacts{}
		}
	}

	if rec.rec_flags&C.PK_F_HAS_SCALAR != 0 {
		sc := &scalars[rec.scalar_idx]
		tv.HasTerminal = true
		t := &tv.Terminal
		t.StatisticsOnly = false
		t.Forms = uint64(sc.forms)
		t.RunHits = uint8(sc.run_hits)
		t.FollowedHits = uint8(sc.followed_hits)
		t.Word = FlowWord{
			Tags:  uint8(sc.word_tags),
			Hits:  uint8(sc.word_hits),
			Whole: sc.word_whole != 0,
		}
		ro := &t.Rollup
		ro.Width = int(sc.width)
		ro.Counts = uint64(sc.counts)
		ro.Channels = uint64(sc.channels)
		ro.Entropy = float64(sc.entropy)
		ro.Spread = float64(sc.spread)
		for j := 0; j < 12; j++ {
			ro.Sketch[j] = int16(sc.sketch[j])
		}
		ro.Split[0] = RollupSplit{Head: uint8(sc.split_head[0]), Total: uint8(sc.split_total[0])}
		ro.Split[1] = RollupSplit{Head: uint8(sc.split_head[1]), Total: uint8(sc.split_total[1])}
		ro.Partitioned = sc.partitioned != 0
		if ro.Partitioned {
			for j := 0; j < 6; j++ {
				ro.Groups[j] = RollupSplit{Head: uint8(sc.group_head[j]), Total: uint8(sc.group_total[j])}
			}
		}
		ro.Adjacent = uint8(sc.adjacent)
		ro.Lag3 = uint8(sc.lag3)
		ro.Lag2Only = uint8(sc.lag2_only)
		ro.Tags = uint8(sc.tags)
		ro.Complete = sc.complete != 0
		ro.EntropyKnown = sc.entropy_known != 0
	} else {
		tv.HasTerminal = false
	}

	x.stream = s
	s.plan = mp.program(role)
	x.id = id
	x.role = Role(rec.bound_role)
	x.item = itemPtr
	x.effectiveOnly = route.effectiveOnly
	x.forkAt = -1
	x.selActive = false
	x.raw.committed = uint16(rec.exact_tok)
	x.raw.hasCommitted = rec.exact_tok != 0 || route.exact != nil || (rec.rec_flags&C.PK_F_ITEM_VAL_IDX != 0)
	x.raw.exact = nil
	x.rawDirty = true

	if rec.rec_flags&C.PK_F_HAS_SCOPED != 0 {
		x.keyStart = int(rec.key_start)
		x.keyEnd = int(rec.key_end)
	} else {
		x.keyEnd = -1
	}

	if rec.outcome == C.PK_OUT_WIRE || rec.outcome == C.PK_OUT_EMPTY || route.actions == nil {
		x.actions.plan = nil
		x.actions.deferred = false
		x.actions.cursor = 0
		x.actions.dropped = 0
		x.actions.status = 0
		x.actions.trackOnly = false
		x.actions.compactStats = false
		x.actions.trackRejected = false
		x.effective = nil
		f.stats.Fields++
		f.stats.FieldBytes += flen
		if x.alias != RawView {
			f.stats.SharedBytes += flen
		} else if inlineDec {
			f.stats.DerivedStarts++
			f.stats.DerivedBytes += evalLen
		}
		if dst != nil {
			dst.CommitField(FlowOutput{field: x})
		}
		return curStatus, derivedUsed
	}

	var evalSlice []byte
	if inlineDec {
		doff := int(rec.dec_off)
		evalSlice = decArena[doff : doff+evalLen : doff+evalLen]
	} else {
		evalSlice = src[rawStart:rawEnd:rawEnd]
	}
	if rec.outcome == C.PK_OUT_ACTION_SAMPLED {
		if hasGate {
			x.actions.plan = route.actions
			x.actions.status = 0
			x.selActive = true
			if x.selection == nil {
				x.selection = new(actionSelection)
			}
			x.selection.report = ActionSpelling{Width: route.actions.max, SourceWidth: evalLen, Sampled: true}
			if gate.SkipFieldActions(FlowOutput{field: x}) {
				x.actions.plan = nil
				x.actions.deferred = false
				x.selActive = false
				f.stats.Fields++
				f.stats.FieldBytes += flen
				if x.alias != RawView {
					f.stats.SharedBytes += flen
				} else if inlineDec {
					f.stats.DerivedStarts++
					f.stats.DerivedBytes += evalLen
				}
				if dst != nil {
					dst.CommitField(FlowOutput{field: x})
				}
				return curStatus, derivedUsed
			}
			x.selActive = false
		}
		if cap(x.actions.ownedRaw) < route.actions.max {
			x.actions.ownedRaw = make([]byte, 0, route.actions.max)
		}
		dstBuf := x.actions.ownedRaw[:cap(x.actions.ownedRaw)]
		w.sampleBandCnt = 0
		sampledLen := int(C.ragel_pk_sample_windows(
			k.native.cp,
			(*C.uint8_t)(unsafe.Pointer(&evalSlice[0])),
			C.int32_t(evalLen),
			&rec.mask[0],
			(*C.uint8_t)(unsafe.Pointer(&dstBuf[0])),
			C.int32_t(len(dstBuf)),
			&w.sampleBands[0],
			&w.sampleBandCnt,
		))
		if sampledLen >= 0 {
			x.actions.bindOwnedRaw(route.actions, dstBuf[:sampledLen])
			x.actions.skipSubs = route.skipSubs
			x.actions.trackOnly = false
			x.actions.compactStats = false
			x.actions.trackRejected = false
			if route.effective {
				f.column.open(x, rawEnd)
				x.effective = &f.column
			} else {
				x.effective = nil
			}
			x.selActive = true
			if x.selection == nil {
				x.selection = new(actionSelection)
			}
			x.selection.reset(route.actions.selection)
			x.selection.report = ActionSpelling{Width: sampledLen, SourceWidth: evalLen, Sampled: true}
			x.selection.sampler.n = evalLen
			x.selection.sampler.count = int(w.sampleBandCnt)
			for bi := 0; bi < int(w.sampleBandCnt) && bi < 16; bi++ {
				x.selection.sampler.bands[bi] = sampleBand{
					from:   int(w.sampleBands[bi].from),
					to:     int(w.sampleBands[bi].to),
					source: int(w.sampleBands[bi].source),
				}
			}
			var fold ActionFold
			if hasSub && x.actions.plan != nil && x.actions.plan.views != 0 {
				fold = sub.ColumnFold()
			}
			x.deliverWithSel(dst, &f.stats, fold, true, sampledLen, tv.Surface)
			curStatus |= x.actions.status
			return curStatus, derivedUsed
		}
	}
	x.actions.bindBorrowedRaw(route.actions, evalSlice)
	x.actions.skipSubs = route.skipSubs
	x.actions.trackOnly = false
	x.actions.compactStats = false
	x.actions.trackRejected = false
	if route.effective {
		f.column.open(x, rawEnd)
		x.effective = &f.column
	} else {
		x.effective = nil
	}

	if hasGate && gate.SkipFieldActions(FlowOutput{field: x}) {
		if decEOFReady {
			z := &zeroActs[rec.scalar_idx]
			w.cleanupDecEOFReady(k.native.cp, ap, z, &decZeroActs[z.dec_zero_idx])
		} else if zeroEOFReady {
			w.cleanupZeroEOFReady(k.native.cp, &zeroActs[rec.scalar_idx])
		}
		if rec.outcome == C.PK_OUT_ACTION_LIVE {
			w.execClean = false
		}
		x.actions.plan = nil
		x.actions.deferred = false
		f.stats.Fields++
		f.stats.FieldBytes += flen
		if x.alias != RawView {
			f.stats.SharedBytes += flen
		}
		if dst != nil {
			dst.CommitField(FlowOutput{field: x})
		}
		return curStatus, derivedUsed
	}

	var fold ActionFold
	if hasSub && x.actions.plan != nil && x.actions.plan.views != 0 {
		fold = sub.ColumnFold()
	}

	// Fast-path 1a: PK_OUT_ACTION_ZERO or PK_OUT_ACTION_DEC_ZERO whose EOFOnly submachine(s)
	// ran in-place on w.zeroLane (or had fSt != 0) without any C99 re-scan!
	if (zeroEOFReady || decEOFReady) && ap != nil {
		z := &zeroActs[rec.scalar_idx]
		var dz *C.pk_action_dec_zero_out
		var savedNormBuf []byte
		if decEOFReady {
			dz = &decZeroActs[z.dec_zero_idx]
			noff := int(dz.norm_arena_off)
			nlen := int(dz.norm_len)
			savedNormBuf = w.zeroLane.normBuf
			w.zeroLane.normBuf = decZeroBuf[noff : noff+nlen : noff+nlen]
			for j := 0; j < 12; j++ {
				w.zeroLane.Stats.NormSketch12[j] = float32(dz.norm_sketch12[j])
			}
			w.zeroLane.statsDirtyNormSketch = true
		}
		if rec.aux_flags&(C.PK_AF_SKIP_SURF|C.PK_AF_DEFER_WIN) != 0 && s.plan != nil && s.plan.surface != nil {
			var sw syntaxWindowAccum
			for bi := 0; bi < evalLen; bi++ {
				sw.push(bi, evalSlice[bi])
			}
			tv.Surface.Window = sw.finish(evalLen)
			tv.Surface.WindowKnown = true
		}
		var keyOff uint32
		var byteRef uint8
		if inlineDec {
			keyOff = uint32(rec.dec_off)
			byteRef = 2
		} else {
			keyOff = uint32(rawStart)
			byteRef = 1
		}
		w.populateZeroLaneBody(ap, z, evalSlice, keyOff, byteRef)
		a := &x.actions
		savedLane, savedOwner := a.lane, a.owner
		effPlan := ap
		if ap.long != nil && evalLen > ap.limit {
			effPlan = ap.long
		}
		a.plan = effPlan
		a.owner = ap.prog
		a.lane = w.zeroLane
		a.deferred = false
		a.sized = true
		a.status = 0
		a.dropped = 0
		a.partitioned = false
		a.cursor = evalLen
		a.runHit = z.run_hit != 0
		a.trackOnly = false
		a.compactStats = false
		a.trackRejected = false
		a.plainPart[0] = Partition{Start: 0, End: evalLen, Kind: PartPlain}
		a.plainFacts = PartitionFacts{parts: a.plainPart[:], Unclosed: tv.Surface.Unclosed, Imbalance: tv.Surface.Imbalance}
		a.plainPartReady = true
		a.indexDeferred = effPlan.window != nil
		a.dirDeferred = effPlan.window != nil || effPlan.intervals != nil
		a.intervalsDeferred = effPlan.intervals != nil
		a.openLanguagesDeferred()

		f.stats.ActionStarts++
		f.stats.ActionBytes += evalLen
		f.stats.Fields++
		f.stats.FieldBytes += flen
		if x.alias != RawView {
			f.stats.SharedBytes += flen
		}
		if fold != nil {
			x.dispatch(fold, &f.stats)
		}
		if dst != nil {
			dst.CommitField(FlowOutput{field: x})
		}
		curStatus |= a.status
		a.lane, a.owner = savedLane, savedOwner
		a.plan = nil
		a.cursor = 0
		a.sized = false
		if decEOFReady {
			w.zeroLane.normBuf = savedNormBuf
			w.cleanupDecEOFReady(k.native.cp, ap, z, dz)
		} else {
			w.cleanupZeroEOFReady(k.native.cp, z)
		}
		return curStatus, derivedUsed
	}

	// Fast-path 1b: PK_OUT_ACTION_COMPACT_HIT or PK_OUT_ACTION_DEC_COMPACT_HIT
	// Completed chain-free C99 hit dispatched directly on w.zeroLane without PK_CONT or resetExecLane!
	if (rec.outcome == C.PK_OUT_ACTION_COMPACT_HIT || rec.outcome == C.PK_OUT_ACTION_DEC_COMPACT_HIT) && ap != nil {
		ch := &compactHits[rec.scalar_idx]
		z := &zeroActs[ch.zero_idx]
		var dz *C.pk_action_dec_zero_out
		var normSlice []byte
		var savedNormBuf []byte
		isDec := rec.outcome == C.PK_OUT_ACTION_DEC_COMPACT_HIT && ch.dec_zero_idx >= 0
		if isDec {
			dz = &decZeroActs[ch.dec_zero_idx]
			noff := int(dz.norm_arena_off)
			nlen := int(dz.norm_len)
			normSlice = decZeroBuf[noff : noff+nlen : noff+nlen]
			savedNormBuf = w.zeroLane.normBuf
			w.zeroLane.normBuf = normSlice
		}
		if rec.aux_flags&(C.PK_AF_SKIP_SURF|C.PK_AF_DEFER_WIN) != 0 && s.plan != nil && s.plan.surface != nil {
			var sw syntaxWindowAccum
			for bi := 0; bi < evalLen; bi++ {
				sw.push(bi, evalSlice[bi])
			}
			tv.Surface.Window = sw.finish(evalLen)
			tv.Surface.WindowKnown = true
		}
		var keyOff uint32
		var byteRef uint8
		if inlineDec {
			keyOff = uint32(rec.dec_off)
			byteRef = 2
		} else {
			keyOff = uint32(rawStart)
			byteRef = 1
		}
		if w.loadAndRunCompactHit(ap, ch, compactChains, z, dz, evalSlice, normSlice, keyOff, byteRef) {
			a := &x.actions
			savedLane, savedOwner := a.lane, a.owner
			effPlan := ap
			if ap.long != nil && evalLen > ap.limit {
				effPlan = ap.long
			}
			a.plan = effPlan
			a.owner = ap.prog
			a.lane = w.zeroLane
			a.deferred = false
			a.sized = true
			a.status = 0
			a.dropped = 0
			a.partitioned = false
			a.cursor = evalLen
			a.runHit = z.run_hit != 0
			a.trackOnly = false
			a.compactStats = false
			a.trackRejected = false
			a.plainPart[0] = Partition{Start: 0, End: evalLen, Kind: PartPlain}
			a.plainFacts = PartitionFacts{parts: a.plainPart[:], Unclosed: tv.Surface.Unclosed, Imbalance: tv.Surface.Imbalance}
			a.plainPartReady = true
			a.indexDeferred = effPlan.window != nil
			a.dirDeferred = effPlan.window != nil || effPlan.intervals != nil
			a.intervalsDeferred = effPlan.intervals != nil
			a.openLanguagesDeferred()

			f.stats.ActionStarts++
			f.stats.ActionBytes += evalLen
			f.stats.Fields++
			f.stats.FieldBytes += flen
			if x.alias != RawView {
				f.stats.SharedBytes += flen
			}
			if fold != nil {
				x.dispatch(fold, &f.stats)
			}
			if dst != nil {
				dst.CommitField(FlowOutput{field: x})
			}
			curStatus |= a.status
			a.lane, a.owner = savedLane, savedOwner
			a.plan = nil
			a.cursor = 0
			a.sized = false
			if isDec {
				w.zeroLane.normBuf = savedNormBuf
			}
			w.cleanupCompactHit(ap, z, isDec)
			return curStatus, derivedUsed
		}
		if isDec {
			w.zeroLane.normBuf = savedNormBuf
		}
	}

	// Fast-path 1: In-place C99 ZeroEff or Track-Only Dropped field!
	if !skipZeroFast && (rec.outcome == C.PK_OUT_ACTION_ZERO || rec.outcome == C.PK_OUT_DROPPED) && ap != nil && zeroActs[rec.scalar_idx].has_allow_slots == 0 {
		z := &zeroActs[rec.scalar_idx]
		w.populateZeroLane(k.native.cp, ap, z, evalSlice)
		eofNeedFull := false
		if z.pending_eof_subs != 0 {
			if ap.prog.regionEOF == nil {
				eofNeedFull = true
			} else {
				zl := w.zeroLane
				zl.actx = ActionCtx{
					sc: zl, tr: &zl.rawTrack, trackKind: TrackRaw,
					raw: evalSlice, trackBuf: evalSlice,
					mFrom: evalLen, mTo: evalLen, rawFrom: evalLen, rawTo: evalLen,
				}
				if ap.prog.regionEOF(&zl.actx, uint64(z.pending_eof_subs), 0) != 0 {
					eofNeedFull = true
				}
			}
		}
		if z.pending_eof_subs != 0 {
			for ri := 0; ri < int(k.native.cp.act.num_region_eof_regs); ri++ {
				w.zeroLane.rawTrack.regs[k.native.cp.act.region_eof_regs[ri]] = 0
			}
		}
		if !eofNeedFull {
			a := &x.actions
			savedLane, savedOwner := a.lane, a.owner
			effPlan := ap
			if ap.long != nil && evalLen > ap.limit {
				effPlan = ap.long
			}
			a.plan = effPlan
			a.owner = ap.prog
			a.lane = w.zeroLane
			a.deferred = false
			a.sized = true
			a.status = 0
			a.dropped = 0
			a.partitioned = false
			a.cursor = evalLen
			a.runHit = z.run_hit != 0
			a.trackOnly = z.track_only != 0
			a.compactStats = z.track_only == 0
			a.trackRejected = false
			a.plainPart[0] = Partition{Start: 0, End: evalLen, Kind: PartPlain}
			a.plainFacts = PartitionFacts{parts: a.plainPart[:], Unclosed: tv.Surface.Unclosed, Imbalance: tv.Surface.Imbalance}
			a.plainPartReady = true
			a.indexDeferred = effPlan.window != nil
			a.dirDeferred = effPlan.window != nil || effPlan.intervals != nil
			a.intervalsDeferred = effPlan.intervals != nil
			a.openLanguagesDeferred()

			if fold != nil {
				x.dispatch(fold, &f.stats)
			}
			rejected := a.trackRejected
			a.lane, a.owner = savedLane, savedOwner
			a.trackOnly = false
			a.compactStats = false
			a.trackRejected = false
			if !rejected {
				f.stats.ActionStarts++
				f.stats.ActionBytes += evalLen
				f.stats.Fields++
				f.stats.FieldBytes += flen
				if x.alias != RawView {
					f.stats.SharedBytes += flen
				}
				if dst != nil {
					a.lane, a.owner = w.zeroLane, ap.prog
					dst.CommitField(FlowOutput{field: x})
					a.lane, a.owner = savedLane, savedOwner
				}
				a.plan = nil
				a.cursor = 0
				a.sized = false
				return curStatus, derivedUsed
			}
		}
		// Rare regionEOF hit (~0.2%) or track-only witness fallback (<=0.003%):
		// if surface window was skipped for a dropped role, recompute it via Go surfaceOnlySpan.
		if rec.aux_flags&(C.PK_AF_SKIP_SURF|C.PK_AF_DEFER_WIN) != 0 && s.plan != nil && s.plan.surface != nil {
			var sw syntaxWindowAccum
			for bi := 0; bi < evalLen; bi++ {
				sw.push(bi, evalSlice[bi])
			}
			tv.Surface.Window = sw.finish(evalLen)
			tv.Surface.WindowKnown = true
		}
		x.actions.bindBorrowedRaw(route.actions, evalSlice)
		x.actions.skipSubs = route.skipSubs
		x.deliverWithSel(dst, &f.stats, fold, false, 0, SurfaceFacts{})
		curStatus |= x.actions.status
		return curStatus, derivedUsed
	}
	if skipZeroFast {
		if rec.aux_flags&(C.PK_AF_SKIP_SURF|C.PK_AF_DEFER_WIN) != 0 && s.plan != nil && s.plan.surface != nil {
			var sw syntaxWindowAccum
			for bi := 0; bi < evalLen; bi++ {
				sw.push(bi, evalSlice[bi])
			}
			tv.Surface.Window = sw.finish(evalLen)
			tv.Surface.WindowKnown = true
		}
		x.deliverWithSel(dst, &f.stats, fold, false, 0, SurfaceFacts{})
		curStatus |= x.actions.status
		return curStatus, derivedUsed
	}

	// Fast-path 2: In-place C99 NonZero field ALREADY scanned into w.execLane!
	if rec.outcome == C.PK_OUT_ACTION_LIVE && ap != nil {
		a := &x.actions
		savedLane, savedOwner := a.lane, a.owner
		effPlan := ap
		if eres.live_is_long != 0 && ap.long != nil {
			effPlan = ap.long
		}
		el := w.execLane
		a.plan = effPlan
		a.owner = ap.prog
		a.lane = el
		a.deferred = false
		a.sized = true
		a.status = 0
		a.dropped = 0
		a.partitioned = false
		a.trackOnly = false
		a.compactStats = false
		a.trackRejected = false
		a.plainPart[0] = Partition{Start: 0, End: evalLen, Kind: PartPlain}
		a.plainFacts = PartitionFacts{parts: a.plainPart[:], Unclosed: tv.Surface.Unclosed, Imbalance: tv.Surface.Imbalance}
		a.plainPartReady = true
		a.indexDeferred = effPlan.window != nil
		a.dirDeferred = effPlan.window != nil || effPlan.intervals != nil
		a.intervalsDeferred = effPlan.intervals != nil
		a.openLanguagesDeferred()

		// Populate Go scanLoopVars & track metadata to match C99 run, then unmarshal + seal!
		el.Stats.BytesTotal = evalLen
		el.statsDirtyMorph = true
		el.statsDirtyRoles = effPlan.options.RoleLUT != nil
		el.statsDirtySketch = effPlan.options.EnableSketch12
		if eres.live_sketch_deferred == 2 {
			el.rawSketchKeys = nil
			el.rawSketchBytes = evalSlice
			el.packedRawKeys = false
			if inlineDec {
				el.actionSketchKeyOff = uint32(rec.dec_off)
				el.actionSketchByteRef = 2
			} else {
				el.actionSketchKeyOff = uint32(rawStart)
				el.actionSketchByteRef = 1
			}
			el.actionSketchPacked = uint16(evalLen)
			el.actionSketchArena = true
		} else if eres.live_sketch_deferred == 1 && w.cw.sketch_keys != nil {
			off := uint32(eres.live_sketch_off)
			nwords := uint32(eres.live_sketch_len)
			allKeys := unsafe.Slice((*uint32)(unsafe.Pointer(w.cw.sketch_keys)), off+nwords)
			el.rawSketchKeys = allKeys[off : off+nwords]
			el.rawSketchBytes = nil
			el.packedRawKeys = true
			el.actionSketchKeyOff = off
			el.actionSketchPacked = uint16(evalLen)
			el.actionSketchArena = true
			el.actionSketchByteRef = 0
		} else {
			el.rawSketchKeys = nil
			el.rawSketchBytes = nil
			el.packedRawKeys = false
			el.actionSketchKeyOff = 0
			el.actionSketchPacked = 0
			el.actionSketchArena = false
			el.actionSketchByteRef = 0
		}
		tr := &el.rawTrack
		tr.trackKind = TrackRaw
		el.roleSkipSubs = route.skipSubs
		tr.skipSubMask = effPlan.options.SkipSubMachines | route.skipSubs
		tr.activateSubs(effPlan.loop.autoSubs&^route.skipSubs, effPlan.loop.liveSubs&^route.skipSubs)
		tr.activeProdMask = uint64(eres.live_pre_prod)
		tr.activeDFAMask = uint64(eres.live_pre_dfa)
		tr.dfaEnteredMask = uint64(eres.live_pre_dfa)
		if pruned := uint64(k.native.cp.act.active_prod_init) &^ uint64(eres.live_pre_prod); pruned != 0 {
			for pm := pruned; pm != 0; pm &= pm - 1 {
				pi := bits.TrailingZeros64(pm)
				tr.prodStates[pi] = uint16(k.native.cp.act.prod_dead_state[pi])
			}
		}
		if pruned := uint64(k.native.cp.act.active_dfa_init) &^ uint64(eres.live_pre_dfa); pruned != 0 {
			for dm := pruned; dm != 0; dm &= dm - 1 {
				id := bits.TrailingZeros64(dm)
				tr.dfaStates[id] = DeadDFAState
			}
		}

		lv := &a.state
		*lv = scanLoopVars{
			n:            evalLen,
			half:         evalLen / 2,
			decLimit:     min(evalLen, effPlan.loop.decodeCap),
			winStep:      12,
			nextWinEnd:   -1,
			collectMorph: true,
			needQB:       true,
			useC99:       true,
			closedNative: true,
			noDecode:     eres.live_no_dec != 0,
			noB64:        eres.live_no_b64 != 0,
			prevRole:     -1,
		}
		if evalLen > 512 {
			lv.winStep = evalLen / 32
		}
		if (effPlan.windows != nil || effPlan.options.EnableWindowEntropy) && evalLen >= 48 {
			lv.nextWinEnd = 23
			el.Stats.MinWinEntropy, el.Stats.MaxWinEntropy = 8, 0
		}
		lv.rawTrimAcc.firstNonWS = -1
		lv.rawTrimAcc.lastNonWS = -1
		if lv.noDecode && uint64(rec.mask[3])&^uint64(0xf) == 0 {
			el.cgoNarrowDone = true
		}
		preMasks := c99AutoMasks{prod: uint64(k.native.cp.act.active_prod_init), dfa: uint64(k.native.cp.act.active_dfa_init)}
		newI := effPlan.prog.unmarshalC99RawOut(evalSlice, el, 0, &effPlan.options, lv, preMasks)
		if newI < evalLen {
			if newI == 0 {
				lv.resetRaw()
				el.rawSketch.reset()
				el.curQuoteByte = 0
				el.curBracketDepth = 0
				if effPlan.options.EnableBase64Peek {
					el.b64State.resetWithPrefix(effPlan.b64Pfx, effPlan.b64PfxLen)
				}
			}
			effPlan.prog.advanceRaw(evalSlice, 0, evalLen, 0, &effPlan.options, el, lv, false, newI)
		}
		a.cursor = evalLen
		a.seal()

		f.stats.ActionStarts++
		f.stats.ActionBytes += evalLen
		f.stats.Fields++
		f.stats.FieldBytes += flen
		if x.alias != RawView {
			f.stats.SharedBytes += flen
		}
		if fold != nil {
			x.dispatch(fold, &f.stats)
		}
		if dst != nil {
			dst.CommitField(FlowOutput{field: x})
		}
		curStatus |= a.status
		el.rawSketchKeys = nil
		el.rawSketchBytes = nil
		el.packedRawKeys = false
		el.actionSketchKeyOff = 0
		el.actionSketchPacked = 0
		el.actionSketchArena = false
		el.actionSketchByteRef = 0
		el.roleSkipSubs = 0
		a.lane, a.owner = savedLane, savedOwner
		w.execClean = false
		return curStatus, derivedUsed
	}

	_ = i
	_ = srcPtr
	x.deliverWithSel(dst, &f.stats, fold, false, 0, SurfaceFacts{})
	curStatus |= x.actions.status
	return curStatus, derivedUsed
}
