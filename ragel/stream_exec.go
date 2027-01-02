package ragel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/bits"
	"unsafe"

	"github.com/yaklang/minirehs"
)

type c99AutoMasks struct {
	prod uint64
	dfa  uint64
}

var morphByteLUT [256]uint8

func init() {
	for c := 'a'; c <= 'z'; c++ {
		morphByteLUT[c] = 1
	}
	for c := 'A'; c <= 'Z'; c++ {
		morphByteLUT[c] = 2
	}
	morphByteLUT['('] = 3
	morphByteLUT[')'] = 4
	morphByteLUT['['] = 5
	morphByteLUT[']'] = 6
	morphByteLUT['{'] = 7
	morphByteLUT['}'] = 8
	morphByteLUT['\''] = 9
	morphByteLUT['"'] = 9
	morphByteLUT['`'] = 9
}

type callFrame struct {
	machine MachineID
	acState int
}

const maxRunners = 128
const maxSameRunners = 6 // also used by the C runner pool

type glushkovRunner struct {
	gIdx  uint16
	nword uint8
	_     uint8
	start int32
	state [8]uint64
}

// Starts can differ even when each runner is at the same fixed point.
// Compare the first two words inline for common short programs.
func sameRunnerState(runners []glushkovRunner, next *glushkovRunner) bool {
	for i := range runners {
		old := &runners[i]
		if old.gIdx != next.gIdx || old.nword != next.nword ||
			old.state[0] != next.state[0] || old.state[1] != next.state[1] ||
			next.nword > 2 && old.state != next.state {
			return false
		}
	}
	return true
}

// actionCells has the same ABI offsets as the corresponding leading
// fields of ragel_c_track_fixed. The lexer and machine state live outside
// this value and cannot be reached through a scalar subscription.
type actionCells struct {
	flags              [FlagWords]uint64
	unfFlags           [FlagWords]uint64
	pendingExactFlags  [PendingFlagWords]uint64
	pendingExactUnf    [PendingFlagWords]uint64
	pendingSuffixFlags [PendingFlagWords]uint64
	pendingSuffixUnf   [PendingFlagWords]uint64
	slots              [MaxSlots]int32
	regs               [MaxRegs]int32
}

type trackFixed struct {
	actionCells
	catHits   [MaxCategories]uint16
	bigram    [MaxCategories][MaxCategories]uint16
	positions chainPositions
	lexer     syntaxLexer
	fieldLex  fieldLexer
	layout    layoutAccum
}

type trackRuntime struct {
	pendingEdges uint64
	trailing     trailingCursor
	prog         *Program
	ctx          ContextFlag
	trackKind    TrackKind
	curMachine   MachineID
	callTop      int
	callStack    [MaxCallStack]callFrame

	trackFixed
	grammar     *SyntaxState
	localTokens bool

	prodStates     []uint16
	activeProdMask uint64

	dfaStates      [MaxParallelDFAs]DFAState
	activeDFAMask  uint64
	dfaEnteredMask uint64
	dfaStartedMask uint64 // activations on this byte, including restarts

	subs           []TrackState
	activeSubMask  uint64
	subEnteredMask uint64
	subAccessMask  uint64
	lazyEOFPending uint64
	c99EOFDone     bool
	skipSubMask    uint64

	rawSOIState    uint16
	trimSOIState   uint16
	inLeadTrim     bool
	trimStartIdx   int
	solStrictState uint16
	solStrictStart int
	solIndentState uint16
	solIndentStart int
	inLineIndent   bool

	hasPendingTrim bool

	chainArena      []int32
	chainI32        []int32
	chainU16        []uint16
	chainU8         []uint8
	stepLastTo      []int32
	stepUnfencedTo  []int32
	stepUnfStart    []int32
	maxStepReached  []uint8
	maxUnfencedStep []uint8
	lastHitEnd      []int32
	lastUnfencedEnd []int32

	chainHits        []uint16
	unfencedHits     []uint16
	fencedHits       []uint16
	chainDepth       []float32
	unfencedDepth    []float32
	unfencedSpanFrom []int32
	unfencedSpanTo   []int32
	firstUnfSpanFrom []int32
	firstUnfSpanTo   []int32
	firstEncl        []uint16
	lastEncl         []uint16
	rawEncl          []uint16
	cellClasses      []uint64
	rawCellClasses   []uint64

	totalFenceToggles uint16
	hasPrevCat        bool
	prevCat           CategoryID
	prevCatFrom       int32

	acState int
	runners []glushkovRunner

	initialized    bool
	narrowDirty    bool // Only the raw track owns the lane's Narrowing facts.
	dirtyFlagWords uint32
	dirtySlotMask  [2]uint64
	dirtyRegMask   [2]uint64
	dirtyChainMask [DirtyChainWords]uint64
	dirtyCatMask   uint16
	dirtyBigramRow uint16

	reuseResetMask uint64 // opted-in EOF observers on this lane
	freshSubs      uint64 // still reset, subject to subAccessMask

	octets          *octetDelivery
	octetsCommitted bool
	bounds          []LiteralBounds // empty until the first observed edge on this track
}

func (tr *trackRuntime) dfaStateOf(id DFAID) DFAState {
	if int(id) >= MaxParallelDFAs {
		return DeadDFAState
	}
	if tr.prog != nil {
		if pi := tr.prog.prodOfDFA[id]; pi >= 0 && int(pi) < len(tr.prodStates) && int(pi) < len(tr.prog.prodDFAs) {
			ps := tr.prodStates[pi]
			prod := &tr.prog.prodDFAs[pi]
			k := len(prod.compIDs)
			slot := int(tr.prog.prodSlotOfDFA[id])
			idx := int(ps)*k + slot
			if idx >= 0 && idx < len(prod.stateTuple) {
				return prod.stateTuple[idx]
			}
		}
	}
	return tr.dfaStates[id]
}

func (tr *trackRuntime) clearPendingTrim() {
	tr.hasPendingTrim = false
	tr.pendingExactFlags = [PendingFlagWords]uint64{}
	tr.pendingExactUnf = [PendingFlagWords]uint64{}
	tr.pendingSuffixFlags = [PendingFlagWords]uint64{}
	tr.pendingSuffixUnf = [PendingFlagWords]uint64{}
}

// Region lanes only need a complete second or third automaton when
// normalization actually produces a track, or its grammar is configured.
// Factories belong to the lane for its lifetime and are never pooled.
type derivedTrack struct {
	*trackRuntime
	dormant laneSubs
}

type laneSubs struct {
	states         []TrackState
	reuseResetMask uint64
}

func (p *Program) newSubStates(regionLane bool) laneSubs {
	var subs laneSubs
	if len(p.subFactories) == 0 {
		return subs
	}
	subs.states = make([]TrackState, len(p.subFactories))
	var eligible uint64
	if regionLane && p.regionEOF != nil {
		eligible = p.subAutoStartMask & p.subEOFOnlyMask &^ p.deferredSketchMask
	}
	for i, fn := range p.subFactories {
		if fn == nil {
			continue
		}
		subs.states[i] = fn()
		bit := uint64(1) << i
		if eligible&bit == 0 {
			continue
		}
		if state, ok := subs.states[i].(regionResetObserver); ok && state.ReuseUnchangedRegionReset() {
			subs.reuseResetMask |= bit
		}
	}
	return subs
}

func (tr *derivedTrack) ensure(p *Program) {
	if tr.trackRuntime == nil {
		tr.trackRuntime = new(trackRuntime)
		tr.init(p.numChains, p.totalStepSlots, p, tr.dormant)
		tr.dormant = laneSubs{}
	}
}

func (tr *derivedTrack) start(p *Program, kind TrackKind, ctx ContextFlag, opts *StreamOptions, lv *scanLoopVars) {
	tr.ensure(p)
	tr.trackKind = kind
	tr.positions.reset(opts.CollectChainPositions)
	if opts.CollectDecodedLayout && lv.decLimit == lv.n && lv.n > 0 {
		tr.layout.begin(opts.ExtendedLayout)
	}
	tr.reset(p.numChains, p.totalStepSlots, ctx, p, opts.SkipSubMachines)
	tr.skipSubMask = opts.SkipSubMachines
}

func (tr *trackRuntime) init(nc, ns int, p *Program, subs laneSubs) {
	tr.subs = subs.states
	tr.reuseResetMask = subs.reuseResetMask
	if p != nil && len(p.bounds) != 0 {
		tr.bounds = make([]LiteralBounds, 0, len(p.bounds))
	}
	tr.prog = p
	nHist := ns * stepHistSlots
	i32Words := 3*nHist + 6*nc
	u16Words := (3*nc + 1) >> 1
	u8Words := (2*nc + 3) >> 2
	if totalWords := i32Words + u16Words + u8Words; totalWords > 0 {
		tr.chainArena = make([]int32, totalWords)
		tr.chainI32 = tr.chainArena[:i32Words:i32Words]
		if nc > 0 {
			tr.chainU16 = unsafe.Slice((*uint16)(unsafe.Pointer(&tr.chainArena[i32Words])), 3*nc)
			tr.chainU8 = unsafe.Slice((*uint8)(unsafe.Pointer(&tr.chainArena[i32Words+u16Words])), 2*nc)
		}
	}
	tr.stepLastTo = tr.chainI32[0:nHist]
	tr.stepUnfencedTo = tr.chainI32[nHist : 2*nHist]
	tr.stepUnfStart = tr.chainI32[2*nHist : 3*nHist]
	tr.lastHitEnd = tr.chainI32[3*nHist : 3*nHist+nc]
	tr.lastUnfencedEnd = tr.chainI32[3*nHist+nc : 3*nHist+2*nc]
	tr.unfencedSpanFrom = tr.chainI32[3*nHist+2*nc : 3*nHist+3*nc]
	tr.unfencedSpanTo = tr.chainI32[3*nHist+3*nc : 3*nHist+4*nc]
	tr.firstUnfSpanFrom = tr.chainI32[3*nHist+4*nc : 3*nHist+5*nc]
	tr.firstUnfSpanTo = tr.chainI32[3*nHist+5*nc : 3*nHist+6*nc]

	tr.chainHits = tr.chainU16[0:nc]
	tr.unfencedHits = tr.chainU16[nc : 2*nc]
	tr.fencedHits = tr.chainU16[2*nc : 3*nc]
	tr.maxStepReached = tr.chainU8[0:nc]
	tr.maxUnfencedStep = tr.chainU8[nc : 2*nc]

	tr.chainDepth = make([]float32, nc)
	tr.unfencedDepth = make([]float32, nc)
	tr.firstEncl = make([]uint16, nc)
	tr.lastEncl = make([]uint16, nc)
	tr.rawEncl = make([]uint16, nc)
	tr.cellClasses = make([]uint64, nc)
	tr.rawCellClasses = make([]uint64, nc)

	if p != nil {
		if len(p.prodDFAs) > 0 {
			tr.prodStates = make([]uint16, len(p.prodDFAs))
		}
	}
}

func (tr *trackRuntime) reset(nc, ns int, initCtx ContextFlag, p *Program, skipSubMask uint64) {
	tr.resetCore(nc, ns, initCtx, p)
	tr.resetSubs(p, skipSubMask)
}

func (tr *trackRuntime) resetSubs(p *Program, skipSubMask uint64) {
	var autoSubs, live uint64
	if p != nil {
		autoSubs = p.subAutoStartMask &^ skipSubMask
		live = autoSubs &^ p.subEOFOnlyMask
	}
	tr.activateSubs(autoSubs, live)
}

func (tr *trackRuntime) activateSubs(autoSubs, live uint64) {
	if autoSubs != 0 && len(tr.subs) > 0 {
		// A previous reset is still valid only if the observer was never
		// borrowed, entered or called. A skipped observer starts cold next time.
		m := autoSubs &^ (tr.freshSubs &^ tr.subAccessMask)
		tr.freshSubs = autoSubs & tr.reuseResetMask
		tr.subAccessMask = 0
		for m != 0 {
			bit := bits.TrailingZeros64(m)
			m &= m - 1
			if tr.subs[bit] != nil {
				tr.subs[bit].Reset()
			}
		}
		tr.activeSubMask = live
		tr.subEnteredMask = autoSubs
	} else {
		tr.activeSubMask = 0
		tr.subEnteredMask = 0
		tr.freshSubs = 0
		tr.subAccessMask = 0
	}
}

func (tr *trackRuntime) resetCore(nc, ns int, initCtx ContextFlag, p *Program) {
	tr.pendingEdges = 0
	tr.trailing.plan = nil
	if len(tr.bounds) != 0 {
		tr.bounds = tr.bounds[:0]
	}
	if tr.octetsCommitted {
		tr.octetsCommitted = false
		if tr.octets != nil {
			tr.octets.release()
		}
	}
	if tr.grammar != nil && tr.grammar.opts.Languages != 0 {
		tr.beginSyntax()
	}
	tr.prog = p
	tr.ctx = initCtx
	tr.curMachine = MachineMain
	tr.callTop = 0
	tr.lazyEOFPending = 0
	tr.c99EOFDone = false

	if !tr.initialized {
		tr.initialized = true
		clear(tr.dfaStates[:])
		tr.flags = [FlagWords]uint64{}
		tr.unfFlags = [FlagWords]uint64{}
		tr.slots = [MaxSlots]int32{}
		if p != nil && p.numRegs > 0 {
			for i := 0; i < p.numRegs; i++ {
				tr.regs[i] = 0
			}
		}
		nSlots := ns * stepHistSlots
		for i := 0; i < nSlots; i++ {
			tr.stepLastTo[i] = -1
			tr.stepUnfencedTo[i] = -1
			tr.stepUnfStart[i] = -1
		}
		for i := 0; i < nc; i++ {
			tr.maxStepReached[i] = 0
			tr.maxUnfencedStep[i] = 0
			tr.lastHitEnd[i] = -1
			tr.lastUnfencedEnd[i] = -1
			tr.chainHits[i] = 0
			tr.unfencedHits[i] = 0
			tr.fencedHits[i] = 0
			tr.chainDepth[i] = 0
			tr.unfencedDepth[i] = 0
			tr.unfencedSpanFrom[i] = -1
			tr.unfencedSpanTo[i] = -1
			tr.firstUnfSpanFrom[i] = -1
			tr.firstUnfSpanTo[i] = -1
			tr.firstEncl[i] = 0
			tr.lastEncl[i] = 0
			tr.rawEncl[i] = 0
			tr.cellClasses[i] = 0
			tr.rawCellClasses[i] = 0
		}
		tr.catHits = [MaxCategories]uint16{}
		tr.bigram = [MaxCategories][MaxCategories]uint16{}
	} else {
		// Bulk zero fixed DFA state array (128B SIMD clear) instead of bit-loop.
		if (tr.dfaEnteredMask | tr.activeDFAMask) != 0 {
			clear(tr.dfaStates[:])
		}
		if fw := tr.dirtyFlagWords; fw != 0 {
			for fw != 0 {
				w := bits.TrailingZeros32(fw)
				fw &= fw - 1
				tr.flags[w] = 0
				tr.unfFlags[w] = 0
			}
			tr.dirtyFlagWords = 0
		}
		for w := 0; w < 2; w++ {
			if sm := tr.dirtySlotMask[w]; sm != 0 {
				base := w * 64
				for sm != 0 {
					bit := bits.TrailingZeros64(sm)
					sm &= sm - 1
					tr.slots[base+bit] = 0
				}
				tr.dirtySlotMask[w] = 0
			}
			if rm := tr.dirtyRegMask[w]; rm != 0 {
				base := w * 64
				for rm != 0 {
					bit := bits.TrailingZeros64(rm)
					rm &= rm - 1
					tr.regs[base+bit] = 0
				}
				tr.dirtyRegMask[w] = 0
			}
		}
		if nc <= DirtyChainWords*64 {
			for cw := 0; cw < DirtyChainWords; cw++ {
				if cm := tr.dirtyChainMask[cw]; cm != 0 {
					wBase := cw << 6
					for cm != 0 {
						cid := wBase + bits.TrailingZeros64(cm)
						cm &= cm - 1
						if cid >= nc {
							break
						}
						base := int(p.chainStepBase[cid])
						L := int(p.totalSteps[cid])
						offLo := base << 2
						offHi := (base + L) << 2
						for s := offLo; s < offHi; s++ {
							tr.stepLastTo[s] = -1
							tr.stepUnfencedTo[s] = -1
							tr.stepUnfStart[s] = -1
						}
						tr.maxStepReached[cid] = 0
						tr.maxUnfencedStep[cid] = 0
						tr.lastHitEnd[cid] = -1
						tr.lastUnfencedEnd[cid] = -1
						tr.chainHits[cid] = 0
						tr.unfencedHits[cid] = 0
						tr.fencedHits[cid] = 0
						tr.chainDepth[cid] = 0
						tr.unfencedDepth[cid] = 0
						tr.unfencedSpanFrom[cid] = -1
						tr.unfencedSpanTo[cid] = -1
						tr.firstUnfSpanFrom[cid] = -1
						tr.firstUnfSpanTo[cid] = -1
						tr.firstEncl[cid] = 0
						tr.lastEncl[cid] = 0
						tr.rawEncl[cid] = 0
						tr.cellClasses[cid] = 0
						tr.rawCellClasses[cid] = 0
					}
					tr.dirtyChainMask[cw] = 0
				}
			}
		} else {
			nSlots := ns * stepHistSlots
			for i := 0; i < nSlots; i++ {
				tr.stepLastTo[i] = -1
				tr.stepUnfencedTo[i] = -1
				tr.stepUnfStart[i] = -1
			}
			for i := 0; i < nc; i++ {
				tr.maxStepReached[i] = 0
				tr.maxUnfencedStep[i] = 0
				tr.lastHitEnd[i] = -1
				tr.lastUnfencedEnd[i] = -1
				tr.chainHits[i] = 0
				tr.unfencedHits[i] = 0
				tr.fencedHits[i] = 0
				tr.chainDepth[i] = 0
				tr.unfencedDepth[i] = 0
				tr.unfencedSpanFrom[i] = -1
				tr.unfencedSpanTo[i] = -1
				tr.firstUnfSpanFrom[i] = -1
				tr.firstUnfSpanTo[i] = -1
				tr.firstEncl[i] = 0
				tr.lastEncl[i] = 0
				tr.rawEncl[i] = 0
				tr.cellClasses[i] = 0
				tr.rawCellClasses[i] = 0
			}
			tr.dirtyChainMask = [DirtyChainWords]uint64{}
		}
		if catM := tr.dirtyCatMask; catM != 0 {
			for catM != 0 {
				c := bits.TrailingZeros16(catM)
				catM &= catM - 1
				tr.catHits[c] = 0
			}
			tr.dirtyCatMask = 0
		}
		if rowM := tr.dirtyBigramRow; rowM != 0 {
			for rowM != 0 {
				r := bits.TrailingZeros16(rowM)
				rowM &= rowM - 1
				tr.bigram[r] = [MaxCategories]uint16{}
			}
			tr.dirtyBigramRow = 0
		}
	}

	if len(tr.prodStates) <= 4 {
		for i := range tr.prodStates {
			tr.prodStates[i] = 0
		}
	} else {
		clear(tr.prodStates)
	}
	if p != nil && len(p.prodDFAs) > 0 {
		if len(p.prodDFAs) == 64 {
			tr.activeProdMask = ^uint64(0)
		} else {
			tr.activeProdMask = (uint64(1) << len(p.prodDFAs)) - 1
		}
	} else {
		tr.activeProdMask = 0
	}
	if p != nil && p.numParallelDFAs > 0 {
		starts := p.trackStarts[tr.trackKind]
		tr.activeDFAMask = p.standaloneAutoMask | starts
		tr.dfaEnteredMask = p.standaloneAutoMask | starts
	} else {
		tr.activeDFAMask = 0
		tr.dfaEnteredMask = 0
	}
	if p != nil && len(p.machines) > 0 {
		cm0 := &p.machines[0]
		tbit := uint8(1) << tr.trackKind
		if cm0.rawSOITrie.enabled && (cm0.rawSOITrie.trackMask&tbit) != 0 {
			tr.rawSOIState = 0
		} else {
			tr.rawSOIState = uint16(DeadDFAState)
		}
		if cm0.trimSOITrie.enabled && (cm0.trimSOITrie.trackMask&tbit) != 0 {
			tr.trimSOIState = 0
			tr.inLeadTrim = true
		} else {
			tr.trimSOIState = uint16(DeadDFAState)
			tr.inLeadTrim = false
		}
		// An after-break-only trie is dormant until CR or LF. C99
		// receives the same initial state and needs no callback at SOI.
		if cm0.solStrictTrie.enabled && (cm0.solStrictTrie.soiTrackMask&tbit) != 0 {
			tr.solStrictState = 0
		} else {
			tr.solStrictState = uint16(DeadDFAState)
		}
		if cm0.solIndentTrie.enabled && (cm0.solIndentTrie.trackMask&tbit) != 0 {
			tr.solIndentState = 0
			tr.inLineIndent = true
		} else {
			tr.solIndentState = uint16(DeadDFAState)
			tr.inLineIndent = false
		}
	} else {
		tr.rawSOIState = uint16(DeadDFAState)
		tr.trimSOIState = uint16(DeadDFAState)
		tr.solStrictState = uint16(DeadDFAState)
		tr.solIndentState = uint16(DeadDFAState)
		tr.inLeadTrim = false
		tr.inLineIndent = false
	}
	tr.trimStartIdx = 0
	tr.solStrictStart = 0
	tr.solIndentStart = 0
	if tr.hasPendingTrim {
		tr.clearPendingTrim()
	}
	tr.totalFenceToggles = 0
	tr.hasPrevCat = false
	tr.prevCat = 0
	tr.prevCatFrom = -1
	tr.acState = 0
	tr.runners = tr.runners[:0]
}

// ==================== Zero-Width Boundaries & Match Guards ====================

func computeZWFlags(buf []byte, boundary int) uint8 {
	n := len(buf)
	var m uint8
	if boundary == 0 {
		m |= zwBeginText | zwBeginLine
	} else if buf[boundary-1] == '\n' {
		m |= zwBeginLine
	}
	if boundary == n {
		m |= zwEndText | zwEndLine
	} else if buf[boundary] == '\n' {
		m |= zwEndLine
	}
	leftWord := boundary > 0 && isWordByteASCII(buf[boundary-1])
	rightWord := boundary < n && isWordByteASCII(buf[boundary])
	if leftWord != rightWord {
		m |= zwWordBound
	} else {
		m |= zwNoWordBnd
	}
	return m
}

func isAtLineStartBuf(buf []byte, i int) bool {
	if i <= 0 {
		return true
	}
	prev := buf[i-1]
	if prev == '\n' || prev == '\r' || prev == '\t' {
		return true
	}
	if prev == ' ' && i >= 2 {
		p2 := buf[i-2]
		return p2 == ' ' || p2 == '\n' || p2 == '\t'
	}
	return false
}

func evalGuardNotEntitySemicolon(buf []byte, mFrom int) bool {
	if mFrom < 0 || mFrom >= len(buf) || buf[mFrom] != ';' {
		return true
	}
	lo := mFrom - 9
	if lo < 0 {
		lo = 0
	}
	for k := mFrom - 1; k >= lo; k-- {
		c := buf[k]
		if c == '&' {
			// Match prefixes like &#34;, &#x3c;, &quot;, &lt;, etc. (at least 2 chars between '&' and ';')
			return mFrom-k < 3
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '#') {
			return true
		}
	}
	return true
}

// Search backwards to the closing delimiter or the configured limit.
// A malformed inner '<' does not close an earlier tag.
func inTagAttribute(buf []byte, from, to, back, width, reach int) bool {
	if from < 2 || to <= from || to > len(buf) || width == 0 || to-from > reach {
		return false
	}
	lo := max(0, from-back)
	for k := from - 1; k >= lo; k-- {
		if buf[k] == '>' {
			return false
		}
		if buf[k] != '<' || k+1 == from || (buf[k+1]|32)-'a' >= 26 {
			continue
		}
		j := k + 2
		for j < from && j-k <= width {
			b := buf[j]
			if (b|32)-'a' >= 26 && b-'0' >= 10 && b != '-' && b != ':' {
				break
			}
			j++
		}
		if b := buf[j]; to-j <= reach && (b <= ' ' || b == '/' || b == '"' || b == '\'') {
			return true
		}
	}
	return false
}

func evalGuards(guards []guardSpec, tr *trackRuntime, trackKind TrackKind, buf []byte, mFrom, mTo int) bool {
	regs := &tr.regs
	for i := 0; i < len(guards); i++ {
		g := &guards[i]
		switch g.kind {
		case guardLineStart:
			if !isAtLineStartBuf(buf, mFrom) {
				return false
			}
		case guardNewlineStart:
			if mFrom > 0 && buf[mFrom-1] != '\n' {
				return false
			}
		case guardExactLineStart:
			if mFrom > 0 && buf[mFrom-1] != '\n' && buf[mFrom-1] != '\r' {
				return false
			}
		case guardPrevNot:
			if mFrom > 0 && buf[mFrom-1] == g.argByte {
				return false
			}
		case guardNextNot:
			if mTo < len(buf) && buf[mTo] == g.argByte {
				return false
			}
		case guardNotEntitySemicolon:
			if !evalGuardNotEntitySemicolon(buf, mFrom) {
				return false
			}
		case guardPrevInSet:
			if mFrom <= 0 {
				return false
			}
			pb := buf[mFrom-1]
			if (g.argMask[pb>>6] & (uint64(1) << (pb & 63))) == 0 {
				return false
			}
		case guardNextInSet:
			if mTo >= len(buf) {
				return false
			}
			nb := buf[mTo]
			if (g.argMask[nb>>6] & (uint64(1) << (nb & 63))) == 0 {
				return false
			}
		case guardPrevBoundary:
			if mFrom > 0 {
				pb := buf[mFrom-1]
				if (g.argMask[pb>>6] & (uint64(1) << (pb & 63))) == 0 {
					return false
				}
			}
		case guardNextBoundary:
			if mTo < len(buf) {
				nb := buf[mTo]
				if (g.argMask[nb>>6] & (uint64(1) << (nb & 63))) == 0 {
					return false
				}
			}
		case guardMinRemaining:
			if len(buf)-mTo < int(g.argLimit) {
				return false
			}
		case guardOffsetBelowReg:
			lim := int(g.argLimit)
			if int(g.argReg) < MaxRegs && regs != nil && regs[g.argReg] > 0 {
				lim = int(regs[g.argReg])
			}
			if mFrom >= lim {
				return false
			}
		case guardTrack:
			if (g.argByte & (uint8(1) << trackKind)) == 0 {
				return false
			}
		case guardNotInFence:
			if (tr.ctx & CtxCodeFenceMask) != 0 {
				return false
			}
		case guardFlagClear:
			f := FlagID(g.argReg)
			if f>>6 < FlagWords && (tr.flags[f>>6]&(uint64(1)<<(f&63))) != 0 {
				return false
			}
		case guardFlagSet:
			f := FlagID(g.argReg)
			if f>>6 >= FlagWords || (tr.flags[f>>6]&(uint64(1)<<(f&63))) == 0 {
				return false
			}
		case guardAtEnd:
			if mTo != len(buf) {
				return false
			}
		case guardMaxEnd:
			if mTo > int(g.argLimit) {
				return false
			}
		case guardAtEndOrOffset:
			if mTo != min(len(buf), int(g.argLimit)) {
				return false
			}
		case guardChainUnfencedHit:
			cid := int(g.argReg)
			if cid >= len(tr.unfencedHits) || tr.unfencedHits[cid] == 0 {
				return false
			}
		case guardTagAttribute:
			if !inTagAttribute(buf, mFrom, mTo, int(g.argLimit), int(g.argByte), int(g.argReg)) {
				return false
			}
		case guardPrevTrimInSet:
			if mFrom < int(g.argLimit) {
				break
			}
			k := mFrom
			minK := 0
			if mFrom > 40 {
				minK = mFrom - 40
			}
			for k > minK && (buf[k-1] == ' ' || buf[k-1] == '\t') {
				k--
			}
			if k == 0 {
				if g.argByte == 0 {
					return false
				}
				break
			}
			pb := buf[k-1]
			if (g.argMask[pb>>6] & (uint64(1) << (pb & 63))) == 0 {
				return false
			}
		}
	}
	return true
}

// ==================== Streaming DFA + Glushkov Match Firing ====================

func (p *Program) fireLocalPattern(
	sc *Scratch,
	tr *trackRuntime,
	trackKind TrackKind,
	raw []byte,
	trackBuf []byte,
	cm *compiledMachine,
	localPatIdx uint16,
	mFrom, mTo int,
	rawFrom, rawTo int,
) (jmpOp uint8, jmpTarget MachineID, hold bool) {
	binds := cm.localPatBinds[localPatIdx]
	if len(binds) == 0 {
		return jmpNone, 0, false
	}

	mFrom32 := int32(mFrom)
	mTo32 := int32(mTo)
	var curB byte
	if mTo > 0 && mTo <= len(trackBuf) {
		curB = trackBuf[mTo-1]
	}

	for bi := 0; bi < len(binds); bi++ {
		b := &binds[bi]
		if len(b.guards) > 0 && !evalGuards(b.guards, tr, trackKind, trackBuf, mFrom, mTo) {
			continue
		}

		// A matched gate or chain binding cannot be certified, even
		// when it closes a gate or no earlier chain step was active.
		if sc.zero != nil && (b.gOp != gateNone || b.advanceStart != b.advanceEnd || b.entryStart != b.entryEnd) {
			sc.cancelZeroSignal()
		}

		// Execute user Ragel ActionFunc callbacks (supports Lookaround, SetFlag/AddSlot, Veto, FGoto/FCall/FRet/FHold)
		if len(b.actions) > 0 {
			if !b.flagTest {
				sc.cancelZeroSignal()
			}
			sc.actx = ActionCtx{
				sc:        sc,
				tr:        tr,
				trackKind: trackKind,
				raw:       raw,
				trackBuf:  trackBuf,
				curByte:   curB,
				mFrom:     mFrom,
				mTo:       mTo,
				rawFrom:   rawFrom,
				rawTo:     rawTo,
			}
			for ai := 0; ai < len(b.actions); ai++ {
				b.actions[ai](&sc.actx)
				if sc.actx.vetoed || sc.actx.jmpOp != jmpNone {
					break
				}
			}
			if sc.actx.vetoed {
				if sc.actx.jmpOp != jmpNone {
					return sc.actx.jmpOp, sc.actx.jmpTarget, sc.actx.hold
				}
				continue
			}
			if sc.actx.jmpOp != jmpNone {
				// Apply remaining automatic effects before transitioning unless suppressed; in standard Ragel,
				// auto Mark/Count/Gate apply and then transition takes effect.
				p.applyBindingEffects(tr, b, mFrom32, mTo32, trackBuf)
				return sc.actx.jmpOp, sc.actx.jmpTarget, sc.actx.hold
			}
		}

		p.applyBindingEffects(tr, b, mFrom32, mTo32, trackBuf)
	}
	return jmpNone, 0, false
}

func (p *Program) applyBindingEffects(tr *trackRuntime, b *patBinding, mFrom, mTo int32, view []byte) {
	// 1. ContextFlag Gate transitions
	if b.gOp != gateNone {
		switch b.gOp {
		case gateToggle:
			tr.ctx ^= b.gFlag
			if b.gFlag&CtxCodeFenceMask != 0 {
				tr.totalFenceToggles++
			}
		case gateEnter:
			if tr.ctx&b.gFlag == 0 {
				tr.ctx |= b.gFlag
				if b.gFlag&CtxCodeFenceMask != 0 {
					tr.totalFenceToggles++
				}
			}
		case gateExit:
			if tr.ctx&b.gFlag != 0 {
				tr.ctx &^= b.gFlag
				if b.gFlag&CtxCodeFenceMask != 0 {
					tr.totalFenceToggles++
				}
			}
		}
	}

	isFenced := (tr.ctx & CtxCodeFenceMask) != 0

	// 2. Compiled FlagIDs & SlotIDs
	for _, f := range b.flags {
		if w := f >> 6; w < FlagWords {
			bit := uint64(1) << (f & 63)
			tr.flags[w] |= bit
			if !isFenced {
				tr.unfFlags[w] |= bit
			}
			tr.dirtyFlagWords |= uint32(1) << w
		}
	}
	for _, sd := range b.slots {
		if int(sd.slot) < MaxSlots {
			tr.slots[sd.slot] += sd.delta
			tr.dirtySlotMask[sd.slot>>6] |= uint64(1) << (sd.slot & 63)
		}
	}

	// 3. 1st-order Category hits & 2nd-order Bigram matrix
	if b.primaryCat > 0 {
		cat := CategoryID(b.primaryCat - 1)
		if int(mFrom) != int(tr.prevCatFrom) || !tr.hasPrevCat || cat != tr.prevCat {
			if tr.catHits[cat] < 0xffff {
				tr.catHits[cat]++
			}
			tr.dirtyCatMask |= uint16(1) << cat
			if tr.hasPrevCat {
				if tr.bigram[tr.prevCat][cat] < 0xffff {
					tr.bigram[tr.prevCat][cat]++
				}
				tr.dirtyBigramRow |= uint16(1) << tr.prevCat
			}
			tr.prevCat = cat
			tr.prevCatFrom = mFrom
			tr.hasPrevCat = true
		}
	}

	// 4. Advance active multi-step chains
	for aIdx := b.advanceStart; aIdx < b.advanceEnd; aIdx++ {
		adv := p.advanceTable[aIdx]
		cid := int(adv.chainID)
		base := int(p.chainStepBase[cid])
		k := int(adv.stepIdx)
		L := int(p.totalSteps[cid])
		optMask := p.chainOptMask[cid]

		if matchPrevStepTo(tr.stepLastTo, base+k-1, mFrom, mTo, adv.maxGap, false) {
			if (cid >> 6) < DirtyChainWords {
				tr.dirtyChainMask[cid>>6] |= uint64(1) << (cid & 63)
			}
			reachK := propagateOptionalSteps(tr.stepLastTo, base, k, L, optMask, mTo)
			if uint8(reachK+1) > tr.maxStepReached[cid] {
				tr.maxStepReached[cid] = uint8(reachK + 1)
			}
			if reachK+1 == L && mTo > tr.lastHitEnd[cid] {
				tr.lastHitEnd[cid] = mTo
				if tr.chainHits[cid] < 0xffff {
					tr.chainHits[cid]++
				}
				if isFenced && tr.fencedHits[cid] < 0xffff {
					tr.fencedHits[cid]++
				}
			}
		}

		if !isFenced {
			if origStart, ok := matchPrevStepToWithStart(tr.stepUnfencedTo, tr.stepUnfStart, base+k-1, mFrom, mTo, adv.maxGap, false); ok {
				if (cid >> 6) < DirtyChainWords {
					tr.dirtyChainMask[cid>>6] |= uint64(1) << (cid & 63)
				}
				if origStart < 0 {
					origStart = mFrom
				}
				reachUK := propagateOptionalStepsWithStart(tr.stepUnfencedTo, tr.stepUnfStart, base, k, L, optMask, mTo, origStart)
				if uint8(reachUK+1) >= tr.maxUnfencedStep[cid] {
					if uint8(reachUK+1) > tr.maxUnfencedStep[cid] || tr.unfencedSpanFrom[cid] < 0 {
						tr.unfencedSpanFrom[cid] = origStart
						tr.unfencedSpanTo[cid] = mTo
					}
					tr.maxUnfencedStep[cid] = uint8(reachUK + 1)
				}
				if reachUK+1 == L && mTo > tr.lastUnfencedEnd[cid] {
					if tr.unfencedHits[cid] == 0 {
						tr.firstUnfSpanFrom[cid] = origStart
						tr.firstUnfSpanTo[cid] = mTo
					}
					tr.lastUnfencedEnd[cid] = mTo
					if b.edge {
						p.edgeByChain[cid].complete(tr, view, int(mTo))
						p.nearByChain[cid].activate(tr, view, int(origStart), int(mTo))
					}
					tr.unfencedSpanFrom[cid] = origStart
					tr.unfencedSpanTo[cid] = mTo
					if tr.positions.state == positionsOn {
						tr.positions.add(origStart, mTo)
					}
					if tr.unfencedHits[cid] < 0xffff {
						tr.unfencedHits[cid]++
					}
				}
			}
		}
	}

	// 5. Shared entry triggers (step 0)
	for eIdx := b.entryStart; eIdx < b.entryEnd; eIdx++ {
		cid := int(p.entryTable[eIdx].chainID)
		base := int(p.chainStepBase[cid])
		L := int(p.totalSteps[cid])
		optMask := p.chainOptMask[cid]
		if (cid >> 6) < DirtyChainWords {
			tr.dirtyChainMask[cid>>6] |= uint64(1) << (cid & 63)
		}

		reach0 := propagateOptionalSteps(tr.stepLastTo, base, 0, L, optMask, mTo)
		if uint8(reach0+1) > tr.maxStepReached[cid] {
			tr.maxStepReached[cid] = uint8(reach0 + 1)
		}
		if reach0+1 == L && mTo > tr.lastHitEnd[cid] {
			tr.lastHitEnd[cid] = mTo
			if tr.chainHits[cid] < 0xffff {
				tr.chainHits[cid]++
			}
			if isFenced && tr.fencedHits[cid] < 0xffff {
				tr.fencedHits[cid]++
			}
		}

		if !isFenced {
			reachU0 := propagateOptionalStepsWithStart(tr.stepUnfencedTo, tr.stepUnfStart, base, 0, L, optMask, mTo, mFrom)
			if uint8(reachU0+1) > tr.maxUnfencedStep[cid] {
				tr.maxUnfencedStep[cid] = uint8(reachU0 + 1)
				tr.unfencedSpanFrom[cid] = mFrom
				tr.unfencedSpanTo[cid] = mTo
			} else if uint8(reachU0+1) == tr.maxUnfencedStep[cid] && tr.maxUnfencedStep[cid] < uint8(L) &&
				mTo == tr.unfencedSpanTo[cid] && (tr.unfencedSpanFrom[cid] < 0 || mFrom < tr.unfencedSpanFrom[cid]) {
				tr.unfencedSpanFrom[cid] = mFrom
			}
			if reachU0+1 == L && mTo > tr.lastUnfencedEnd[cid] {
				if tr.unfencedHits[cid] == 0 {
					tr.firstUnfSpanFrom[cid] = mFrom
					tr.firstUnfSpanTo[cid] = mTo
				}
				tr.lastUnfencedEnd[cid] = mTo
				if b.edge {
					p.edgeByChain[cid].complete(tr, view, int(mTo))
					p.nearByChain[cid].activate(tr, view, int(mFrom), int(mTo))
				}
				tr.unfencedSpanFrom[cid] = mFrom
				tr.unfencedSpanTo[cid] = mTo
				if tr.positions.state == positionsOn {
					tr.positions.add(mFrom, mTo)
				}
				if tr.unfencedHits[cid] < 0xffff {
					tr.unfencedHits[cid]++
				}
			} else if reachU0+1 == L && mTo == tr.lastUnfencedEnd[cid] && mTo == tr.unfencedSpanTo[cid] && mFrom < tr.unfencedSpanFrom[cid] {
				if tr.unfencedHits[cid] == 1 && mTo == tr.firstUnfSpanTo[cid] && mFrom < tr.firstUnfSpanFrom[cid] {
					tr.firstUnfSpanFrom[cid] = mFrom
					if b.edge {
						p.nearByChain[cid].activate(tr, view, int(mFrom), int(mTo))
					}
				}
				tr.unfencedSpanFrom[cid] = mFrom
				if tr.positions.state == positionsOn {
					tr.positions.add(mFrom, mTo)
				}
			}
		}
	}
}

// Only the retained capacity varies with use. A region that first needs
// runner state can grow to the same 128 slots as a standalone scan.
func (tr *trackRuntime) reserveRunners(n int) {
	if n > cap(tr.runners) {
		size := 8
		if n > size {
			size = maxRunners
		}
		runners := make([]glushkovRunner, len(tr.runners), size)
		copy(runners, tr.runners)
		tr.runners = runners
	}
}

func spawnGlushkovRunner(tr *trackRuntime, gIdx uint16, nword uint8, start int32, state [8]uint64) {
	sameG := 0
	oldestSameIdx := -1
	for i := 0; i < len(tr.runners); i++ {
		r := &tr.runners[i]
		if r.gIdx == gIdx {
			if r.start == start {
				for w := 0; w < int(nword); w++ {
					r.state[w] |= state[w]
				}
				return
			}
			if oldestSameIdx < 0 {
				oldestSameIdx = i
			}
			sameG++
		}
	}
	if sameG >= maxSameRunners && oldestSameIdx >= 0 {
		// Merge excess concurrent runners of identical pattern to bound work O(1) against ReDoS
		r := &tr.runners[oldestSameIdx]
		for w := 0; w < int(nword); w++ {
			r.state[w] |= state[w]
		}
		return
	}
	nr := glushkovRunner{
		gIdx:  gIdx,
		nword: nword,
		start: start,
		state: state,
	}
	if len(tr.runners) < maxRunners {
		tr.reserveRunners(len(tr.runners) + 1)
		tr.runners = append(tr.runners, nr)
		return
	}
	if oldestSameIdx >= 0 {
		tr.runners[oldestSameIdx] = nr
	} else {
		tr.runners[0] = nr
	}
}

func applyMachineJump(tr *trackRuntime, jmpOp uint8, jmpTarget MachineID, numMachines int) {
	switch jmpOp {
	case jmpGoto:
		if int(jmpTarget) < numMachines {
			tr.curMachine = jmpTarget
			tr.acState = 0
			tr.runners = tr.runners[:0]
			tr.rawSOIState = uint16(DeadDFAState)
			tr.trimSOIState = uint16(DeadDFAState)
			tr.solStrictState = uint16(DeadDFAState)
			tr.solIndentState = uint16(DeadDFAState)
			tr.inLeadTrim = false
			tr.inLineIndent = false
			if tr.hasPendingTrim {
				tr.clearPendingTrim()
			}
		}
	case jmpCall:
		if int(jmpTarget) < numMachines {
			if tr.callTop < MaxCallStack {
				tr.callStack[tr.callTop] = callFrame{
					machine: tr.curMachine,
					acState: tr.acState,
				}
				tr.callTop++
			}
			tr.curMachine = jmpTarget
			tr.acState = 0
			tr.runners = tr.runners[:0]
			tr.rawSOIState = uint16(DeadDFAState)
			tr.trimSOIState = uint16(DeadDFAState)
			tr.solStrictState = uint16(DeadDFAState)
			tr.solIndentState = uint16(DeadDFAState)
			tr.inLeadTrim = false
			tr.inLineIndent = false
			if tr.hasPendingTrim {
				tr.clearPendingTrim()
			}
		}
	case jmpRet:
		if tr.callTop > 0 {
			tr.callTop--
			fr := tr.callStack[tr.callTop]
			tr.curMachine = fr.machine
			tr.acState = fr.acState
			tr.runners = tr.runners[:0]
			tr.rawSOIState = uint16(DeadDFAState)
			tr.trimSOIState = uint16(DeadDFAState)
			tr.solStrictState = uint16(DeadDFAState)
			tr.solIndentState = uint16(DeadDFAState)
			tr.inLeadTrim = false
			tr.inLineIndent = false
			if tr.hasPendingTrim {
				tr.clearPendingTrim()
			}
		}
	}
}

func (p *Program) resolveRawSpan(sc *Scratch, trackKind TrackKind, mFrom, mTo int) (int, int) {
	if trackKind != TrackDecoded {
		return mFrom, mTo
	}
	return sc.NormRawRange(mFrom, mTo)
}

func (p *Program) fireTrieOutputs(
	sc *Scratch,
	tr *trackRuntime,
	trackKind TrackKind,
	raw, trackBuf []byte,
	trie *pureTrieDFA,
	state uint16,
	startIdx, i int,
	isExactSOI bool,
) (jmpOp uint8, jmpTarget MachineID, hold bool) {
	os := trie.outStart[state]
	oe := trie.outEnd[state]
	tbit := uint8(1) << trackKind
	isFenced := (tr.ctx & CtxCodeFenceMask) != 0
	for oi := os; oi < oe; oi++ {
		ent := &trie.outFlat[oi]
		if (ent.trackMask & tbit) == 0 {
			continue
		}
		if ent.afterBreak && startIdx == 0 { // shared trie with ordinary prefixes
			continue
		}
		if ent.maxLen != 0 && len(trackBuf) > int(ent.maxLen) {
			continue
		}
		if ent.skipSub != 0 && (tr.skipSubMask&(uint64(1)<<(ent.skipSub-1))) != 0 {
			continue
		}
		if isExactSOI && ent.exactTrim {
			w := ent.exactBit >> 6
			bit := uint64(1) << (ent.exactBit & 63)
			tr.pendingExactFlags[w] |= bit
			if !isFenced {
				tr.pendingExactUnf[w] |= bit
			}
			tr.hasPendingTrim = true
			continue
		}
		if ent.hasFlag {
			f := ent.flag
			if w := f >> 6; w < FlagWords {
				bit := uint64(1) << (f & 63)
				tr.flags[w] |= bit
				if !isFenced {
					tr.unfFlags[w] |= bit
				}
				tr.dirtyFlagWords |= uint32(1) << w
			}
		}
		if ent.fn != nil {
			sc.cancelZeroSignal()
			mFrom := startIdx
			mTo := i + 1
			if mFrom < 0 {
				mFrom = i + 1 - int(ent.litLen)
			}
			rf, rt := p.resolveRawSpan(sc, trackKind, mFrom, mTo)
			sc.actx = ActionCtx{
				sc:        sc,
				tr:        tr,
				trackKind: trackKind,
				raw:       raw,
				trackBuf:  trackBuf,
				curByte:   trackBuf[i],
				mFrom:     mFrom,
				mTo:       mTo,
				rawFrom:   rf,
				rawTo:     rt,
			}
			ent.fn(&sc.actx)
			if sc.actx.jmpOp != jmpNone {
				return sc.actx.jmpOp, sc.actx.jmpTarget, sc.actx.hold
			}
		}
	}
	return jmpNone, 0, false
}

func (p *Program) stepTrackTries(
	sc *Scratch,
	tr *trackRuntime,
	trackKind TrackKind,
	raw, trackBuf []byte,
	cm *compiledMachine,
	i int,
	b byte,
) (jmpOp uint8, jmpTarget MachineID, hold bool) {
	tbit := uint8(1) << trackKind
	if (cm.rawSOITrie.trackMask&tbit) != 0 && tr.rawSOIState != uint16(DeadDFAState) {
		v := cm.rawSOITrie.trans[(int(tr.rawSOIState)<<int(cm.rawSOITrie.alphaShift))|int(cm.rawSOITrie.alphaMap[b])]
		tr.rawSOIState = uint16(v)
		if (v & 0x80000000) != 0 {
			if jOp, jTgt, h := p.fireTrieOutputs(sc, tr, trackKind, raw, trackBuf, &cm.rawSOITrie, tr.rawSOIState, 0, i, false); jOp != jmpNone {
				return jOp, jTgt, h
			}
		}
	}
	if (cm.trimSOITrie.trackMask & tbit) != 0 {
		if tr.inLeadTrim {
			if !trimWSLUT[b] {
				tr.inLeadTrim = false
				tr.trimStartIdx = i
				if tr.trimSOIState != uint16(DeadDFAState) {
					v := cm.trimSOITrie.trans[(int(tr.trimSOIState)<<int(cm.trimSOITrie.alphaShift))|int(cm.trimSOITrie.alphaMap[b])]
					tr.trimSOIState = uint16(v)
					if (v & 0x80000000) != 0 {
						if jOp, jTgt, h := p.fireTrieOutputs(sc, tr, trackKind, raw, trackBuf, &cm.trimSOITrie, tr.trimSOIState, tr.trimStartIdx, i, true); jOp != jmpNone {
							return jOp, jTgt, h
						}
					}
				}
			}
		} else if tr.trimSOIState != uint16(DeadDFAState) {
			v := cm.trimSOITrie.trans[(int(tr.trimSOIState)<<int(cm.trimSOITrie.alphaShift))|int(cm.trimSOITrie.alphaMap[b])]
			tr.trimSOIState = uint16(v)
			if (v & 0x80000000) != 0 {
				if jOp, jTgt, h := p.fireTrieOutputs(sc, tr, trackKind, raw, trackBuf, &cm.trimSOITrie, tr.trimSOIState, tr.trimStartIdx, i, true); jOp != jmpNone {
					return jOp, jTgt, h
				}
			}
		}
	}
	if (cm.solStrictTrie.trackMask & tbit) != 0 {
		if tr.solStrictState != uint16(DeadDFAState) {
			v := cm.solStrictTrie.trans[(int(tr.solStrictState)<<int(cm.solStrictTrie.alphaShift))|int(cm.solStrictTrie.alphaMap[b])]
			tr.solStrictState = uint16(v)
			if (v & 0x80000000) != 0 {
				if jOp, jTgt, h := p.fireTrieOutputs(sc, tr, trackKind, raw, trackBuf, &cm.solStrictTrie, tr.solStrictState, tr.solStrictStart, i, false); jOp != jmpNone {
					return jOp, jTgt, h
				}
			}
		}
		if b == '\n' || b == '\r' {
			tr.solStrictState = 0
			tr.solStrictStart = i + 1
		}
	}
	if (cm.solIndentTrie.trackMask & tbit) != 0 {
		if b == '\n' || b == '\r' {
			if tr.solIndentState != uint16(DeadDFAState) && !tr.inLineIndent {
				v := cm.solIndentTrie.trans[(int(tr.solIndentState)<<int(cm.solIndentTrie.alphaShift))|int(cm.solIndentTrie.alphaMap[b])]
				tr.solIndentState = uint16(v)
				if (v & 0x80000000) != 0 {
					if jOp, jTgt, h := p.fireTrieOutputs(sc, tr, trackKind, raw, trackBuf, &cm.solIndentTrie, tr.solIndentState, tr.solIndentStart, i, false); jOp != jmpNone {
						return jOp, jTgt, h
					}
				}
			}
			tr.solIndentState = 0
			tr.inLineIndent = true
			tr.solIndentStart = i + 1
		} else if tr.inLineIndent {
			if b != ' ' && b != '\t' {
				tr.inLineIndent = false
				tr.solIndentStart = i
				v := cm.solIndentTrie.trans[int(cm.solIndentTrie.alphaMap[b])]
				tr.solIndentState = uint16(v)
				if (v & 0x80000000) != 0 {
					if jOp, jTgt, h := p.fireTrieOutputs(sc, tr, trackKind, raw, trackBuf, &cm.solIndentTrie, tr.solIndentState, tr.solIndentStart, i, false); jOp != jmpNone {
						return jOp, jTgt, h
					}
				}
			}
		} else if tr.solIndentState != uint16(DeadDFAState) {
			v := cm.solIndentTrie.trans[(int(tr.solIndentState)<<int(cm.solIndentTrie.alphaShift))|int(cm.solIndentTrie.alphaMap[b])]
			tr.solIndentState = uint16(v)
			if (v & 0x80000000) != 0 {
				if jOp, jTgt, h := p.fireTrieOutputs(sc, tr, trackKind, raw, trackBuf, &cm.solIndentTrie, tr.solIndentState, tr.solIndentStart, i, false); jOp != jmpNone {
					return jOp, jTgt, h
				}
			}
		}
	}
	return jmpNone, 0, false
}

func (p *Program) applyDFAEffects(
	sc *Scratch,
	tr *trackRuntime,
	trackKind TrackKind,
	raw, trackBuf []byte,
	i int,
	selfID DFAID,
	effects []compiledDFAEffect,
) {
	isFenced := (tr.ctx & CtxCodeFenceMask) != 0
	for ei := 0; ei < len(effects); ei++ {
		eff := effects[ei]
		switch eff.op {
		case dfaEffSetFlag:
			if int(eff.id) < MaxFlags {
				w := eff.id >> 6
				bit := uint64(1) << (eff.id & 63)
				tr.flags[w] |= bit
				if !isFenced {
					tr.unfFlags[w] |= bit
				}
				tr.dirtyFlagWords |= uint32(1) << w
			}
		case dfaEffClearFlag:
			if int(eff.id) < MaxFlags {
				if z := sc.activeZero(); z != nil && z.rejects(tr, eff.id) {
					sc.cancelZeroSignal()
				}
				w := eff.id >> 6
				bit := uint64(1) << (eff.id & 63)
				tr.flags[w] &^= bit
				tr.unfFlags[w] &^= bit
			}
		case dfaEffAddSlot:
			if int(eff.id) < MaxSlots {
				tr.slots[eff.id] += eff.val
				tr.dirtySlotMask[eff.id>>6] |= uint64(1) << (eff.id & 63)
			}
		case dfaEffSetSlotMax:
			if int(eff.id) < MaxSlots && eff.val > tr.slots[eff.id] {
				tr.slots[eff.id] = eff.val
				tr.dirtySlotMask[eff.id>>6] |= uint64(1) << (eff.id & 63)
			}
		case dfaEffSetReg:
			if int(eff.id) < MaxRegs {
				tr.regs[eff.id] = eff.val
				tr.dirtyRegMask[eff.id>>6] |= uint64(1) << (eff.id & 63)
			}
		case dfaEffAddReg:
			if int(eff.id) < MaxRegs {
				tr.regs[eff.id] += eff.val
				tr.dirtyRegMask[eff.id>>6] |= uint64(1) << (eff.id & 63)
			}
		case dfaEffSetRegMax:
			if int(eff.id) < MaxRegs && eff.val > tr.regs[eff.id] {
				tr.regs[eff.id] = eff.val
				tr.dirtyRegMask[eff.id>>6] |= uint64(1) << (eff.id & 63)
			}
		case dfaEffPark:
			if int(selfID) < MaxParallelDFAs {
				tr.activeDFAMask &^= uint64(1) << selfID
			}
		case dfaEffEnterDFA:
			if int(eff.id) < MaxParallelDFAs {
				bit := uint64(1) << eff.id
				if (tr.activeDFAMask & bit) == 0 {
					tr.startDFA(DFAID(eff.id))
				}
			}
		case dfaEffRestartDFA:
			if int(eff.id) < MaxParallelDFAs {
				tr.startDFA(DFAID(eff.id))
			}
		case dfaEffEnterSub:
			sc.cancelZeroSignal()
			if int(eff.id) < len(tr.subs) {
				bit := uint64(1) << eff.id
				if (tr.activeSubMask & bit) == 0 {
					if tr.subs[eff.id] != nil {
						tr.subs[eff.id].Reset()
					}
					tr.freshSubs &^= bit
					tr.activeSubMask |= bit
					tr.subEnteredMask |= bit
				}
			}
		case dfaEffAction:
			if eff.fn != nil {
				sc.cancelZeroSignal()
				var curB byte
				mFrom, mTo := len(trackBuf), len(trackBuf)
				rf, rt := len(raw), len(raw)
				if i >= 0 && i < len(trackBuf) {
					curB = trackBuf[i]
					mFrom = i
					mTo = i + 1
					rf, rt = p.resolveRawSpan(sc, trackKind, mFrom, mTo)
				}
				sc.actx = ActionCtx{
					sc:        sc,
					tr:        tr,
					trackKind: trackKind,
					raw:       raw,
					trackBuf:  trackBuf,
					curByte:   curB,
					mFrom:     mFrom,
					mTo:       mTo,
					rawFrom:   rf,
					rawTo:     rt,
				}
				eff.fn(&sc.actx)
			}
		}
	}
}

func (tr *trackRuntime) livePrefix() bool {
	return tr.inLeadTrim || tr.inLineIndent ||
		tr.rawSOIState&tr.trimSOIState&tr.solStrictState&tr.solIndentState != uint16(DeadDFAState)
}

func (cm *compiledMachine) mayStart(b byte, data []byte, i int) bool {
	if i == 0 && cm.soiStarters[b] {
		return true
	}
	if i+1 < len(data) {
		return cm.starterPairs.first[b]&cm.starterPairs.second[data[i+1]] != 0
	}
	return cm.starterAccept1Mask[b>>6]&(uint64(1)<<(b&63)) != 0
}

func (p *Program) stepTrackExtras(
	sc *Scratch,
	tr *trackRuntime,
	trackKind TrackKind,
	raw, trackBuf []byte,
	i int,
	b byte,
	preDFAMask uint64,
	preSubMask uint64,
) {
	if pm := tr.activeProdMask; pm != 0 {
		for pm != 0 {
			pi := bits.TrailingZeros64(pm)
			pm &= pm - 1
			prod := &p.prodDFAs[pi]
			ps := tr.prodStates[pi]
			v := prod.trans[(int(ps)<<int(prod.alphaShift))|int(prod.alphaMap[b])]
			var nextState uint16
			if (v & 0x80000000) == 0 {
				nextState = uint16(v)
			} else {
				ed := prod.effTable[v&0x7fffffff]
				nextState = ed.nextState
				p.applyDFAEffects(sc, tr, trackKind, raw, trackBuf, i, 0, prod.effects[ed.effStart:ed.effEnd])
			}
			tr.prodStates[pi] = nextState
			if nextState == prod.deadState {
				tr.activeProdMask &^= uint64(1) << pi
			}
		}
	}
	if dm := preDFAMask; dm != 0 {
		for dm != 0 {
			id := bits.TrailingZeros64(dm)
			dm &= dm - 1
			// A prefix action or an earlier transition may have parked
			// or restarted this DFA since the pre-byte snapshot.
			bit := uint64(1) << id
			if tr.activeDFAMask&^tr.dfaStartedMask&bit == 0 {
				continue
			}
			sIdx := p.dfaToStandalone[id]
			if sIdx < 0 {
				continue
			}
			dfa := &p.standaloneDFAs[sIdx]
			st := tr.dfaStates[id]
			if st == DeadDFAState {
				tr.activeDFAMask &^= uint64(1) << id
				continue
			}
			v := dfa.trans[(int(st)<<int(dfa.alphaShift))|int(dfa.alphaMap[b])]
			var nextState uint16
			if (v & 0x80000000) == 0 {
				nextState = uint16(v)
				tr.dfaStates[id] = DFAState(nextState)
			} else {
				ed := dfa.effTable[v&0x7fffffff]
				nextState = ed.nextState
				tr.dfaStates[id] = DFAState(nextState)
				p.applyDFAEffects(sc, tr, trackKind, raw, trackBuf, i, DFAID(id), dfa.effects[ed.effStart:ed.effEnd])
			}
			if nextState == uint16(DeadDFAState) && tr.dfaStartedMask&bit == 0 {
				tr.activeDFAMask &^= uint64(1) << id
			}
		}
	}
	if preSubMask != 0 {
		rf, rt := i, i+1
		if trackKind == TrackDecoded {
			rf, rt = sc.NormRawRange(i, i+1)
		}
		if sc.actx.tr != tr || sc.actx.trackKind != trackKind || len(sc.actx.trackBuf) != len(trackBuf) {
			sc.actx.sc = sc
			sc.actx.tr = tr
			sc.actx.trackKind = trackKind
			sc.actx.raw = raw
			sc.actx.trackBuf = trackBuf
		}
		sc.actx.curByte = b
		sc.actx.mFrom = i
		sc.actx.mTo = i + 1
		sc.actx.rawFrom = rf
		sc.actx.rawTo = rt
		sc.actx.jmpOp = jmpNone
		sc.actx.hold = false
		sm := preSubMask
		for sm != 0 {
			id := bits.TrailingZeros64(sm)
			sm &= sm - 1
			sub := tr.subs[id]
			if sub == nil || !sub.Step(&sc.actx, b) {
				tr.activeSubMask &^= uint64(1) << id
			}
		}
	}
}

func (p *Program) fireACOutputs(
	sc *Scratch,
	tr *trackRuntime,
	trackKind TrackKind,
	raw, trackBuf []byte,
	cm *compiledMachine,
	i int,
	postZW *uint8,
	hasPostZW *bool,
) (retryHold bool) {
	os := cm.ac.outStart[tr.acState]
	oe := cm.ac.outEnd[tr.acState]
	for oi := os; oi < oe; oi++ {
		ent := &cm.ac.outFlat[oi]
		if ent.viewFork {
			continue
		}
		mFrom := i + 1 - int(ent.litLen)
		if mFrom < 0 {
			continue
		}
		if ent.caseExact && !bytes.Equal(trackBuf[mFrom:i+1], ent.rawBytes) {
			continue
		}
		if ent.isTrimSuffix {
			w := ent.suffixBit >> 6
			bit := uint64(1) << (ent.suffixBit & 63)
			tr.pendingSuffixFlags[w] |= bit
			if (tr.ctx & CtxCodeFenceMask) == 0 {
				tr.pendingSuffixUnf[w] |= bit
			}
			tr.hasPendingTrim = true
			continue
		}
		if !ent.isGlushkov {
			rf, rt := p.resolveRawSpan(sc, trackKind, mFrom, i+1)
			jmpOp, jmpTarget, hold := p.fireLocalPattern(sc, tr, trackKind, raw, trackBuf, cm, ent.targetIdx, mFrom, i+1, rf, rt)
			if jmpOp != jmpNone {
				applyMachineJump(tr, jmpOp, jmpTarget, len(p.machines))
				if hold {
					return true
				}
				return false
			}
		} else {
			if ent.hasPreClass {
				width := ent.prefixWidth(cm, trackBuf[:mFrom])
				if width == 0 {
					continue
				}
				mFrom -= width
			}
			if ent.leadZW != 0 {
				mFromZW := computeZWFlags(trackBuf, mFrom)
				if (mFromZW & ent.leadZW) != ent.leadZW {
					continue
				}
			}
			gp := &cm.glushkovs[ent.targetIdx]
			acc := ent.instantAccept
			if !acc && ent.hasCondAccept {
				if !*hasPostZW {
					*postZW = computeZWFlags(trackBuf, i+1)
					*hasPostZW = true
				}
				for _, ca := range gp.condAccept {
					if (*postZW & ca.reqMask) == ca.reqMask {
						for w := 0; w < int(ent.nword); w++ {
							if (ent.initWords[w] & ca.bits[w]) != 0 {
								acc = true
								break
							}
						}
						if acc {
							break
						}
					}
				}
			}
			if acc {
				rf, rt := p.resolveRawSpan(sc, trackKind, mFrom, i+1)
				jmpOp, jmpTarget, hold := p.fireLocalPattern(sc, tr, trackKind, raw, trackBuf, cm, gp.localPat, mFrom, i+1, rf, rt)
				if jmpOp != jmpNone {
					applyMachineJump(tr, jmpOp, jmpTarget, len(p.machines))
					if hold {
						return true
					}
					return false
				}
			} else if ent.canContinue {
				spawnGlushkovRunner(tr, ent.targetIdx, ent.nword, int32(mFrom), ent.initWords)
			}
		}
	}
	return false
}

func (p *Program) stepTrackByte(
	sc *Scratch,
	tr *trackRuntime,
	trackKind TrackKind,
	raw []byte,
	trackBuf []byte,
	i int,
) {
	b := trackBuf[i]
	preDFAMask := tr.activeDFAMask
	tr.dfaStartedMask = 0
	preSubMask := tr.activeSubMask
	if !trimWSLUT[b] && tr.hasPendingTrim {
		tr.clearPendingTrim()
	}

	cm := &p.machines[tr.curMachine]
	tbit := uint8(1) << trackKind
	solTrack := ((cm.solStrictTrie.trackMask | cm.solIndentTrie.trackMask) & tbit) != 0
	if (cm.rawSOITrie.enabled || cm.trimSOITrie.enabled || cm.solStrictTrie.enabled || cm.solIndentTrie.enabled) &&
		(tr.inLeadTrim || tr.inLineIndent || ((b == '\n' || b == '\r') && solTrack) || (tr.rawSOIState&tr.trimSOIState&tr.solStrictState&tr.solIndentState) != uint16(DeadDFAState)) {
		if jOp, jTgt, hold := p.stepTrackTries(sc, tr, trackKind, raw, trackBuf, cm, i, b); jOp != jmpNone {
			applyMachineJump(tr, jOp, jTgt, len(p.machines))
			if hold {
				p.stepTrackByteSlow(sc, tr, trackKind, raw, trackBuf, i, 1)
			}
			if tr.activeProdMask != 0 || preDFAMask != 0 || preSubMask != 0 {
				p.stepTrackExtras(sc, tr, trackKind, raw, trackBuf, i, b, preDFAMask, preSubMask)
			}
			return
		}
	}

	if cm.onAnyByte == nil && len(tr.runners) == 0 {
		if !cm.mayStart(b, trackBuf, i) {
			var hasOut bool
			if !cm.ac.use32 {
				nxt := cm.ac.trans16[tr.acState*cm.ac.stride+int(cm.ac.alphaMap[b])]
				tr.acState = int(nxt & 0x7fff)
				hasOut = nxt >= 0x8000
			} else {
				nxt := cm.ac.trans32[tr.acState*cm.ac.stride+int(cm.ac.alphaMap[b])]
				tr.acState = int(nxt & 0x7fffffff)
				hasOut = nxt >= 0x80000000
			}
			if hasOut {
				var postZW uint8
				var hasPostZW bool
				if p.fireACOutputs(sc, tr, trackKind, raw, trackBuf, cm, i, &postZW, &hasPostZW) {
					p.stepTrackByteSlow(sc, tr, trackKind, raw, trackBuf, i, 1)
				}
			}
			if tr.activeProdMask != 0 || preDFAMask != 0 || preSubMask != 0 {
				p.stepTrackExtras(sc, tr, trackKind, raw, trackBuf, i, b, preDFAMask, preSubMask)
			}
			return
		}
	}
	p.stepTrackByteSlow(sc, tr, trackKind, raw, trackBuf, i, 0)
	if tr.activeProdMask != 0 || preDFAMask != 0 || preSubMask != 0 {
		p.stepTrackExtras(sc, tr, trackKind, raw, trackBuf, i, b, preDFAMask, preSubMask)
	}
}

func (p *Program) stepTrackByteSlow(
	sc *Scratch,
	tr *trackRuntime,
	trackKind TrackKind,
	raw []byte,
	trackBuf []byte,
	i int,
	startIter int,
) {
	b := trackBuf[i]
	for iter := startIter; iter < 5; iter++ {
		cm := &p.machines[tr.curMachine]
		var hasOut bool

		if iter > startIter && (cm.rawSOITrie.enabled || cm.trimSOITrie.enabled || cm.solStrictTrie.enabled || cm.solIndentTrie.enabled) {
			if jOp, jTgt, hold := p.stepTrackTries(sc, tr, trackKind, raw, trackBuf, cm, i, b); jOp != jmpNone {
				applyMachineJump(tr, jOp, jTgt, len(p.machines))
				if hold {
					continue
				}
				return
			}
		}

		// 1. Per-byte machine hook (e.g. lexer / nested machine delimiters)
		if cm.onAnyByte != nil {
			sc.actx = ActionCtx{
				sc:        sc,
				tr:        tr,
				trackKind: trackKind,
				raw:       raw,
				trackBuf:  trackBuf,
				curByte:   b,
				mFrom:     i,
				mTo:       i + 1,
				rawFrom:   i,
				rawTo:     i + 1,
			}
			if trackKind == TrackDecoded {
				sc.actx.rawFrom, sc.actx.rawTo = sc.NormRawRange(i, i+1)
			}
			cm.onAnyByte(&sc.actx)
			if sc.actx.jmpOp != jmpNone {
				applyMachineJump(tr, sc.actx.jmpOp, sc.actx.jmpTarget, len(p.machines))
				if sc.actx.hold {
					continue
				}
				return
			}
			if sc.actx.hold {
				continue
			}
		}

		// Lazy boundary zero-width flags cache (computed at most once per byte if needed)
		var preZW, postZW uint8
		hasPreZW, hasPostZW := false, false

		// 2. Advance active Glushkov runners on byte b
		if len(tr.runners) > 0 {
			writeIdx := 0
			nRun := len(tr.runners)
			for ri := 0; ri < nRun; ri++ {
				r := tr.runners[ri]
				gp := &cm.glushkovs[r.gIdx]
				accepted := false
				alive := false

				if gp.single && !gp.hasZW {
					prev := r.state[0]
					next := (prev << 1) & gp.chainTarget1
					exc := prev & gp.excMask1
					for exc != 0 {
						bit := bits.TrailingZeros64(exc)
						exc &= exc - 1
						next |= gp.excFollow1[bit]
					}
					next &= gp.reach1[b]
					if next != 0 {
						alive = true
						r.state[0] = next
						accepted = (next & gp.lastAny1) != 0
					}
				} else if !gp.hasZW {
					nw := gp.nword
					var next [8]uint64
					var carry uint64
					for w := 0; w < nw; w++ {
						next[w] = ((r.state[w] << 1) | carry) & gp.chainTgt[w]
						carry = r.state[w] >> 63
					}
					for w := 0; w < nw; w++ {
						exc := r.state[w] & gp.excMask[w]
						for exc != 0 {
							bit := bits.TrailingZeros64(exc)
							exc &= exc - 1
							p := w*64 + bit
							for ww := 0; ww < nw; ww++ {
								next[ww] |= gp.excFlw[p][ww]
							}
						}
					}
					base := int(b) * nw
					var anyNonZero uint64
					for w := 0; w < nw; w++ {
						next[w] &= gp.reachFlat[base+w]
						anyNonZero |= next[w]
					}
					if anyNonZero != 0 {
						alive = true
						r.state = next
						for w := 0; w < nw; w++ {
							if (next[w] & gp.lastAny[w]) != 0 {
								accepted = true
								break
							}
						}
					}
				} else {
					// Zero-width guarded multi-position / single-position Glushkov step
					if !hasPreZW {
						preZW = computeZWFlags(trackBuf, i)
						hasPreZW = true
					}
					nw := gp.nword
					var next [8]uint64
					var carry uint64
					for w := 0; w < nw; w++ {
						next[w] = ((r.state[w] << 1) | carry) & gp.chainTgt[w]
						carry = r.state[w] >> 63
					}
					for w := 0; w < nw; w++ {
						exc := r.state[w] & gp.excMask[w]
						for exc != 0 {
							bit := bits.TrailingZeros64(exc)
							exc &= exc - 1
							pos := w*64 + bit
							for ww := 0; ww < nw; ww++ {
								next[ww] |= gp.excFlw[pos][ww]
							}
						}
						// Apply conditional follow edges matching boundary i (preZW)
						mAll := r.state[w]
						for mAll != 0 {
							bit := bits.TrailingZeros64(mAll)
							mAll &= mAll - 1
							pos := w*64 + bit
							if pos < len(gp.condFollow) {
								for _, cf := range gp.condFollow[pos] {
									if (preZW & cf.reqMask) == cf.reqMask {
										for ww := 0; ww < nw; ww++ {
											next[ww] |= cf.bits[ww]
										}
									}
								}
							}
						}
					}
					var anyNonZero uint64
					if gp.single {
						next[0] &= gp.reach1[b]
						anyNonZero = next[0]
					} else {
						base := int(b) * nw
						for w := 0; w < nw; w++ {
							next[w] &= gp.reachFlat[base+w]
							anyNonZero |= next[w]
						}
					}
					if anyNonZero != 0 {
						alive = true
						r.state = next
						for w := 0; w < nw; w++ {
							if (next[w] & gp.lastAny[w]) != 0 {
								accepted = true
								break
							}
						}
						if !accepted && len(gp.condAccept) > 0 {
							if !hasPostZW {
								postZW = computeZWFlags(trackBuf, i+1)
								hasPostZW = true
							}
							for _, ca := range gp.condAccept {
								if (postZW & ca.reqMask) == ca.reqMask {
									for w := 0; w < nw; w++ {
										if (next[w] & ca.bits[w]) != 0 {
											accepted = true
											break
										}
									}
									if accepted {
										break
									}
								}
							}
						}
					}
				}

				if alive && !accepted {
					// Include the first runner in the comparison. None may
					// move or fire, and all original spans remain live.
					if ri == 0 && nRun > 1 && !gp.hasZW && sameRunnerState(tr.runners, &r) {
						writeIdx = nRun
						break
					}
					tr.runners[writeIdx] = r
					writeIdx++
				}
				if accepted {
					mFrom := int(r.start)
					mTo := i + 1
					rf, rt := p.resolveRawSpan(sc, trackKind, mFrom, mTo)
					jmpOp, jmpTarget, hold := p.fireLocalPattern(sc, tr, trackKind, raw, trackBuf, cm, gp.localPat, mFrom, mTo, rf, rt)
					if jmpOp != jmpNone {
						applyMachineJump(tr, jmpOp, jmpTarget, len(p.machines))
						if hold {
							goto retryHold
						}
						return
					}
				}
			}
			tr.runners = tr.runners[:writeIdx]
		}

		// 3. Check dormant non-AC starter triggers for byte b
		if (cm.starterMask[b>>6] & (uint64(1) << (b & 63))) != 0 {
			stList := cm.starters[b]
			for si := 0; si < len(stList); si++ {
				st := &stList[si]
				if !st.canAccept1 {
					if i+1 >= len(trackBuf) {
						continue
					}
					bn := trackBuf[i+1]
					if (st.nextValid[bn>>6] & (uint64(1) << (bn & 63))) == 0 {
						continue
					}
				}
				gp := &cm.glushkovs[st.gIdx]
				var init [8]uint64
				nw := gp.nword
				if !st.hasZW {
					if gp.single {
						init[0] = st.initBits[0] & gp.reach1[b]
					} else {
						base := int(b) * nw
						for w := 0; w < nw; w++ {
							init[w] = gp.first[w] & gp.reachFlat[base+w]
						}
					}
				} else {
					if !hasPreZW {
						preZW = computeZWFlags(trackBuf, i)
						hasPreZW = true
					}
					for w := 0; w < nw; w++ {
						init[w] = gp.first[w]
					}
					for _, cf := range gp.condFirst {
						if (preZW & cf.reqMask) == cf.reqMask {
							for w := 0; w < nw; w++ {
								init[w] |= cf.bits[w]
							}
						}
					}
					if gp.single {
						init[0] &= gp.reach1[b]
					} else {
						base := int(b) * nw
						for w := 0; w < nw; w++ {
							init[w] &= gp.reachFlat[base+w]
						}
					}
				}

				var anyNZ uint64
				var accepted bool
				for w := 0; w < nw; w++ {
					anyNZ |= init[w]
					if (init[w] & gp.lastAny[w]) != 0 {
						accepted = true
					}
				}
				if anyNZ == 0 {
					continue
				}
				if !accepted && gp.hasZW && len(gp.condAccept) > 0 {
					if !hasPostZW {
						postZW = computeZWFlags(trackBuf, i+1)
						hasPostZW = true
					}
					for _, ca := range gp.condAccept {
						if (postZW & ca.reqMask) == ca.reqMask {
							for w := 0; w < nw; w++ {
								if (init[w] & ca.bits[w]) != 0 {
									accepted = true
									break
								}
							}
							if accepted {
								break
							}
						}
					}
				}
				if !accepted {
					spawnGlushkovRunner(tr, st.gIdx, uint8(nw), int32(i), init)
				} else {
					rf, rt := p.resolveRawSpan(sc, trackKind, i, i+1)
					jmpOp, jmpTarget, hold := p.fireLocalPattern(sc, tr, trackKind, raw, trackBuf, cm, gp.localPat, i, i+1, rf, rt)
					if jmpOp != jmpNone {
						applyMachineJump(tr, jmpOp, jmpTarget, len(p.machines))
						if hold {
							goto retryHold
						}
						return
					}
				}
			}
		}

		// 4. Advance case-folded alphabet-compressed AC DFA on byte b
		if !cm.ac.use32 {
			nxt := cm.ac.trans16[tr.acState*cm.ac.stride+int(cm.ac.alphaMap[b])]
			tr.acState = int(nxt & 0x7fff)
			hasOut = nxt >= 0x8000
		} else {
			nxt := cm.ac.trans32[tr.acState*cm.ac.stride+int(cm.ac.alphaMap[b])]
			tr.acState = int(nxt & 0x7fffffff)
			hasOut = nxt >= 0x80000000
		}

		if hasOut {
			if p.fireACOutputs(sc, tr, trackKind, raw, trackBuf, cm, i, &postZW, &hasPostZW) {
				goto retryHold
			}
		}
		return

	retryHold:
	}
	return
}

func (p *Program) filterGuardedSubs(sc *Scratch, tr *trackRuntime, trackKind TrackKind, buf []byte, trackLen int, liveSubs uint64) uint64 {
	hasChain := tr.dirtyChainMask != [DirtyChainWords]uint64{}
	if !hasChain && tr.dirtyFlagWords&p.subEOFFlagWordsUnion == 0 {
		liveSubs &^= p.subEOFFlagOnlyMask
	}
	rem := liveSubs & p.subEOFGuardMask
	if rem == 0 {
		return liveSubs
	}
	var bm *[4]uint64
	var b64BM [4]uint64
	var haveBM bool
	var firstNonWS int32 = -1
	var maxWSRun int32
	var firstByte, lastByte byte
	var decEscBits int
	switch trackKind {
	case TrackRaw:
		bm = &sc.Stats.RawByteMask
		haveBM = (bm[0] | bm[1] | bm[2] | bm[3]) != 0
		if sc.Stats.BytesTotal == trackLen {
			firstNonWS = int32(sc.Stats.RawTrim.FirstNonWS)
			firstByte = sc.Stats.RawTrim.FirstByte
			lastByte = sc.Stats.RawTrim.LastByte
			maxWSRun = int32(sc.Stats.RawMaxWSRun)
		}
	case TrackDecoded:
		bm = &sc.Stats.NormByteMask
		haveBM = (bm[0] | bm[1] | bm[2] | bm[3]) != 0
		if sc.Stats.HasDecoded && sc.Stats.NormLen == trackLen {
			firstNonWS = int32(sc.Stats.NormTrim.FirstNonWS)
			firstByte = sc.Stats.NormTrim.FirstByte
			lastByte = sc.Stats.NormTrim.LastByte
			maxWSRun = int32(sc.Stats.NormMaxWSRun)
		}
		if sc.Stats.HexUniEsc != 0 || sc.Stats.EvasionUnicodeHits != 0 {
			decEscBits |= 1
		}
		if sc.Stats.CommentHits != 0 {
			decEscBits |= 2
		}
	case TrackBase64:
		if len(buf) > 0 {
			for _, b := range buf {
				b64BM[b>>6] |= uint64(1) << (b & 63)
			}
			bm = &b64BM
			haveBM = true
		}
	}
	trackBit := uint8(1) << uint(trackKind)
	for rem != 0 {
		id := bits.TrailingZeros64(rem)
		bit := uint64(1) << id
		rem &^= bit
		gi := p.subEOFGuardIdx[id]
		if gi < 0 {
			continue
		}
		g := &p.subEOFGuards[gi]
		if g.orAccessed && tr.subAccessMask&bit != 0 {
			continue
		}
		if g.skipTracks&trackBit != 0 || trackLen < g.minLen || (g.maxLen > 0 && trackLen > g.maxLen) {
			liveSubs &^= bit
			continue
		}
		if g.hasRejectByteMask && haveBM &&
			((bm[0]&g.rejectByteMask[0])|(bm[1]&g.rejectByteMask[1])|(bm[2]&g.rejectByteMask[2])|(bm[3]&g.rejectByteMask[3])) != 0 &&
			(!g.hasRejectByteMask2 ||
				((bm[0]&g.rejectByteMask2[0])|(bm[1]&g.rejectByteMask2[1])|(bm[2]&g.rejectByteMask2[2])|(bm[3]&g.rejectByteMask2[3])) != 0) {
			liveSubs &^= bit
			continue
		}
		if g.rejectFirstByte != 0 && firstNonWS >= 0 && firstByte == g.rejectFirstByte {
			liveSubs &^= bit
			continue
		}
		if g.orActiveChain && hasChain {
			continue
		}
		if g.orMinNest != 0 && trackKind == TrackRaw && sc.Stats.RawMaxBracketNest >= int(g.orMinNest) {
			continue
		}
		if g.hasOrSubset && haveBM {
			subHit := false
			for si := 0; si < 2; si++ {
				ss := &g.orSubsets[si]
				if !ss.enabled || ss.tracks&trackBit == 0 ||
					trackLen < ss.minLen || trackLen > ss.maxLen ||
					(ss.lenModMask != 0 && trackLen&int(ss.lenModMask) != 0) ||
					((bm[0]&^ss.byteMask[0])|(bm[1]&^ss.byteMask[1])|
						(bm[2]&^ss.byteMask[2])|(bm[3]&^ss.byteMask[3])) != 0 {
					continue
				}
				reqOK := true
				for k := 0; k < 3; k++ {
					rm := &ss.reqMasks[k]
					if (rm[0]|rm[1]|rm[2]|rm[3]) != 0 &&
						((bm[0]&rm[0])|(bm[1]&rm[1])|(bm[2]&rm[2])|(bm[3]&rm[3])) == 0 {
						reqOK = false
						break
					}
				}
				if reqOK && ss.stepStride != 0 && len(buf) == trackLen {
					stride := int(ss.stepStride)
					for idx := 0; idx < trackLen; idx += stride {
						ch := buf[idx]
						if ss.stepMask[ch>>6]&(uint64(1)<<(ch&63)) == 0 {
							reqOK = false
							break
						}
					}
				}
				if reqOK && ss.decodedKind != 0 && len(buf) == trackLen {
					reqOK = evalSubEOFSubsetDecoded(ss, buf)
				}
				if reqOK {
					subHit = true
					break
				}
			}
			if subHit {
				continue
			}
		}
		if g.hasFlags {
			hit := false
			if mw := tr.dirtyFlagWords & g.flagWordsMask; mw != 0 {
				for mw != 0 {
					w := bits.TrailingZeros32(mw)
					mw &= mw - 1
					if tr.flags[w]&g.flagMask[w] != 0 {
						hit = true
						break
					}
				}
			}
			if !hit {
				liveSubs &^= bit
				continue
			}
		}
		if g.hasReg && tr.regs[g.regID] == 0 {
			liveSubs &^= bit
			continue
		}
		if g.allowOnDecodedEscape && trackKind == TrackDecoded && (decEscBits&1) != 0 {
			continue
		}
		if g.allowOnDecodedComment && trackKind == TrackDecoded && (decEscBits&2) != 0 {
			continue
		}
		if g.hasByteMask && haveBM {
			if (bm[0]&g.byteMask[0])|(bm[1]&g.byteMask[1])|(bm[2]&g.byteMask[2])|(bm[3]&g.byteMask[3]) == 0 {
				if !(g.allowWrapByte != 0 && trackLen >= g.allowWrapMinLen &&
					firstNonWS >= 0 && firstByte == g.allowWrapByte && lastByte == g.allowWrapByte) {
					liveSubs &^= bit
					continue
				}
			}
		}
		if g.clauseCount > 0 && haveBM {
			if g.orMinWSRun > 0 && maxWSRun >= g.orMinWSRun {
				continue
			}
			if g.orMinLen > 0 && int32(trackLen) >= g.orMinLen {
				continue
			}
			if g.hasOrFlags {
				hit := false
				if mw := tr.dirtyFlagWords & g.orFlagWordsMask; mw != 0 {
					for mw != 0 {
						w := bits.TrailingZeros32(mw)
						mw &= mw - 1
						if tr.flags[w]&g.orFlagMask[w] != 0 {
							hit = true
							break
						}
					}
				}
				if hit {
					continue
				}
			}
			hit := false
			tl := int32(trackLen)
			hasBuf := len(buf) == trackLen
			if g.bpIdx >= 0 && trackKind < 3 {
				bp := &p.subEOFClauseBPs[g.bpIdx]
				baseMask := bp.trackMask[trackKind]
				if firstNonWS < 0 {
					if bp.allWSMask&baseMask != 0 {
						hit = true
					} else {
						baseMask &= bp.noFNWOK
					}
				} else {
					if firstNonWS == 0 {
						baseMask &= bp.leadWS0OK
					} else {
						baseMask &= bp.leadWSGt0OK
					}
					baseMask &= bp.firstOK[firstByte]
					if lastByte < 128 {
						baseMask &= bp.lastOK[lastByte]
					} else {
						baseMask &= bp.noLastMask
					}
				}
				if !hit && baseMask != 0 {
					cand := bp.alwaysCand
					for t0 := bm[0] & bp.trigUnion[0]; t0 != 0; t0 &= t0 - 1 {
						cand |= bp.byteEnables[bits.TrailingZeros64(t0)]
					}
					for t1 := bm[1] & bp.trigUnion[1]; t1 != 0; t1 &= t1 - 1 {
						cand |= bp.byteEnables[64+bits.TrailingZeros64(t1)]
					}
					for t2 := bm[2] & bp.trigUnion[2]; t2 != 0; t2 &= t2 - 1 {
						cand |= bp.byteEnables[128+bits.TrailingZeros64(t2)]
					}
					for t3 := bm[3] & bp.trigUnion[3]; t3 != 0; t3 &= t3 - 1 {
						cand |= bp.byteEnables[192+bits.TrailingZeros64(t3)]
					}
					cand &= baseMask
					for cand != 0 {
						c := bits.TrailingZeros64(cand)
						cand &= cand - 1
						cl := &p.subEOFClauses[int(g.clauseStart)+c]
						if (cl.minLen != 0 && tl < cl.minLen) || (cl.maxLen != 0 && tl > cl.maxLen) {
							continue
						}
						if (bm[0]&cl.reqAll[0]) != cl.reqAll[0] || (bm[1]&cl.reqAll[1]) != cl.reqAll[1] {
							continue
						}
						ok := true
						for k := uint8(0); k < cl.numReqAny; k++ {
							rm := &cl.reqAny[k]
							if ((bm[0] & rm[0]) | (bm[1] & rm[1]) | (bm[2] & rm[2]) | (bm[3] & rm[3])) == 0 {
								ok = false
								break
							}
						}
						if !ok {
							continue
						}
						if cl.numPos > 0 && hasBuf {
							for pi := uint8(0); pi < cl.numPos; pi++ {
								idx := firstNonWS + int32(cl.posOff[pi])
								if idx >= tl || buf[idx] != cl.posByte[pi] {
									ok = false
									break
								}
							}
							if !ok {
								continue
							}
						}
						hit = true
						break
					}
				}
			} else {
				end := int(g.clauseStart) + int(g.clauseCount)
				for ci := int(g.clauseStart); ci < end; ci++ {
					cl := &p.subEOFClauses[ci]
					if cl.tracks != 0 && cl.tracks&trackBit == 0 {
						continue
					}
					if cl.allowAllWS {
						if firstNonWS < 0 {
							hit = true
							break
						}
						continue
					}
					if (cl.minLen != 0 && tl < cl.minLen) || (cl.maxLen != 0 && tl > cl.maxLen) {
						continue
					}
					if (bm[0]&cl.reqAll[0]) != cl.reqAll[0] || (bm[1]&cl.reqAll[1]) != cl.reqAll[1] {
						continue
					}
					if cl.reqNoLeadWS && firstNonWS != 0 {
						continue
					}
					if cl.reqLeadWS && firstNonWS == 0 {
						continue
					}
					if cl.hasFirst {
						if firstNonWS < 0 || (cl.firstMask[firstByte>>6]&(uint64(1)<<(firstByte&63))) == 0 {
							continue
						}
					}
					if cl.hasLast {
						if firstNonWS < 0 || lastByte >= 128 || (cl.lastMask[lastByte>>6]&(uint64(1)<<(lastByte&63))) == 0 {
							continue
						}
					}
					ok := true
					for k := uint8(0); k < cl.numReqAny; k++ {
						rm := &cl.reqAny[k]
						if ((bm[0] & rm[0]) | (bm[1] & rm[1]) | (bm[2] & rm[2]) | (bm[3] & rm[3])) == 0 {
							ok = false
							break
						}
					}
					if !ok {
						continue
					}
					if cl.numPos > 0 {
						if firstNonWS < 0 {
							continue
						}
						if hasBuf {
							for pi := uint8(0); pi < cl.numPos; pi++ {
								idx := firstNonWS + int32(cl.posOff[pi])
								if idx >= tl || buf[idx] != cl.posByte[pi] {
									ok = false
									break
								}
							}
							if !ok {
								continue
							}
						}
					}
					hit = true
					break
				}
			}
			if !hit {
				liveSubs &^= bit
				continue
			}
		}
	}
	return liveSubs
}

func (p *Program) finalizeTrackEOF(sc *Scratch, tr *trackRuntime, trackKind TrackKind, raw, trackBuf []byte) {
	if tr.pendingEdges != 0 {
		p.resumeEdges(tr, trackBuf, true)
	}
	if jobs := p.windows[trackKind]; len(jobs) != 0 {
		commitTrackWindows(jobs, tr, &sc.Stats, trackKind, trackBuf)
	}
	if trackKind == TrackRaw && tr.lexer.limit != 0 {
		if tr.fieldLex.only != 0 && tr.fieldLex.state != fieldPrefix {
			// finishField needs the raw length for errors at EOF. Its
			// lexer now owns the parser, including the last partial word.
			tr.grammar.out.Bytes = uint64(len(trackBuf))
		} else {
			tr.grammar.finish(&tr.lexer, uint64(len(trackBuf)), false)
		}
		if tr.fieldLex.mode != FieldIdentity {
			tr.grammar.finishField(&tr.fieldLex, len(trackBuf) > int(tr.lexer.limit))
		}
		if tr.fieldLex.profile != 0 {
			if profile := tr.grammar.rawProfile(); profile.reuseRaw {
				q := &profile.out
				q.Frequency, q.Sketch = sc.rawFreq, sc.Stats.RawSketch12
				q.Repeats, q.AdjacentLetters = uint32(sc.Stats.RepeatAdj), uint32(sc.Stats.AlphaAdj)
				q.CaseFlips, q.ValidUTF8 = uint32(sc.Stats.CaseFlips), sc.Stats.ValidUTF8
			}
			tr.grammar.finishProfile()
			if tr.fieldLex.profile == alternativeProfile {
				tr.grammar.finishAlternatives()
			}
		}
	}
	cm := &p.machines[tr.curMachine]
	allSubs := (tr.subEnteredMask &^ p.subNoEOFMask) &^ (sc.roleSkipSubs & p.subEOFOnlyMask)
	if trackKind == TrackRaw {
		allSubs &^= p.subPostDecodeEOFMask
	}
	var deferredSubs uint64
	if sc.regionLane && sc.lazyEOFSubs != 0 {
		deferredSubs = allSubs & sc.lazyEOFSubs
		tr.lazyEOFPending = deferredSubs
	}
	liveSubs := allSubs &^ deferredSubs
	if tr.c99EOFDone && liveSubs&p.subEOFGuardMask != 0 {
		liveSubs = p.filterGuardedSubs(sc, tr, trackKind, trackBuf, len(trackBuf), liveSubs)
	}
	if (tr.c99EOFDone || (!tr.hasPendingTrim && len(p.eofProds) == 0 && (tr.dfaEnteredMask&p.standaloneEOFMask) == 0)) &&
		liveSubs == 0 && cm.onEOF == nil &&
		p.numChains <= DirtyChainWords*64 &&
		tr.dirtyChainMask == [DirtyChainWords]uint64{} {
		return
	}

	n := len(trackBuf)
	if !tr.c99EOFDone {
		// 1. Commit pending ExactTrimFlag and TrimSuffixFlag bits (only whitespace followed until EOF).
		if tr.hasPendingTrim {
			for w := 0; w < PendingFlagWords; w++ {
				if pm := tr.pendingExactFlags[w]; pm != 0 && len(cm.exactFlagMap) > 0 {
					for pm != 0 {
						bit := bits.TrailingZeros64(pm)
						pm &= pm - 1
						idx := w*64 + bit
						if idx < len(cm.exactFlagMap) {
							f := cm.exactFlagMap[idx]
							if fw := f >> 6; fw < FlagWords {
								tr.flags[fw] |= uint64(1) << (f & 63)
								tr.dirtyFlagWords |= uint32(1) << fw
							}
						}
					}
				}
				if pum := tr.pendingExactUnf[w]; pum != 0 && len(cm.exactFlagMap) > 0 {
					for pum != 0 {
						bit := bits.TrailingZeros64(pum)
						pum &= pum - 1
						idx := w*64 + bit
						if idx < len(cm.exactFlagMap) {
							f := cm.exactFlagMap[idx]
							if fw := f >> 6; fw < FlagWords {
								tr.unfFlags[fw] |= uint64(1) << (f & 63)
								tr.dirtyFlagWords |= uint32(1) << fw
							}
						}
					}
				}
				if sm := tr.pendingSuffixFlags[w]; sm != 0 && len(cm.suffixFlagMap) > 0 {
					for sm != 0 {
						bit := bits.TrailingZeros64(sm)
						sm &= sm - 1
						idx := w*64 + bit
						if idx < len(cm.suffixFlagMap) {
							f := cm.suffixFlagMap[idx]
							if fw := f >> 6; fw < FlagWords {
								tr.flags[fw] |= uint64(1) << (f & 63)
								tr.dirtyFlagWords |= uint32(1) << fw
							}
						}
					}
				}
				if sum := tr.pendingSuffixUnf[w]; sum != 0 && len(cm.suffixFlagMap) > 0 {
					for sum != 0 {
						bit := bits.TrailingZeros64(sum)
						sum &= sum - 1
						idx := w*64 + bit
						if idx < len(cm.suffixFlagMap) {
							f := cm.suffixFlagMap[idx]
							if fw := f >> 6; fw < FlagWords {
								tr.unfFlags[fw] |= uint64(1) << (f & 63)
								tr.dirtyFlagWords |= uint32(1) << fw
							}
						}
					}
				}
			}
		}

		// 2. Product states remain packed. Both callbacks and TrackDFAState
		// resolve the component through dfaStateOf, including during EOF.
		for _, pi := range p.eofProds {
			prod := &p.prodDFAs[pi]
			ps := tr.prodStates[pi]
			if int(ps) < len(prod.eofStart) {
				es := prod.eofStart[ps]
				ee := prod.eofEnd[ps]
				if es < ee {
					p.applyDFAEffects(sc, tr, trackKind, raw, trackBuf, n, 0, prod.effects[es:ee])
				}
			}
		}

		// 3. Apply standalone ParallelDFA EOF effects for all DFAs entered during this track.
		if tr.dfaEnteredMask&p.standaloneEOFMask != 0 {
			for sIdx := range p.standaloneDFAs {
				dfa := &p.standaloneDFAs[sIdx]
				id := dfa.id
				if (tr.dfaEnteredMask & (uint64(1) << id)) == 0 {
					continue
				}
				st := tr.dfaStates[id]
				if st == DeadDFAState || int(st) >= len(dfa.eofStart) {
					continue
				}
				es := dfa.eofStart[st]
				ee := dfa.eofEnd[st]
				if es < ee {
					p.applyDFAEffects(sc, tr, trackKind, raw, trackBuf, n, id, dfa.effects[es:ee])
				}
			}
		}
	}

	// 4. Invoke OnEOF on all TrackState sub-machines entered during this track.
	if !tr.c99EOFDone && liveSubs&p.subEOFGuardMask != 0 {
		liveSubs = p.filterGuardedSubs(sc, tr, trackKind, trackBuf, n, liveSubs)
	}
	if liveSubs != 0 {
		sc.actx = ActionCtx{
			sc:        sc,
			tr:        tr,
			trackKind: trackKind,
			raw:       raw,
			trackBuf:  trackBuf,
			curByte:   0,
			mFrom:     n,
			mTo:       n,
			rawFrom:   len(raw),
			rawTo:     len(raw),
		}
		sm := liveSubs
		if (sc.regionLane || sc.filterEOF) && p.regionEOF != nil {
			sm &= p.regionEOF(&sc.actx, sm, tr.subAccessMask) | ^p.subEOFOnlyMask
			tr.freshSubs &^= sm
		}
		for sm != 0 {
			id := bits.TrailingZeros64(sm)
			sm &= sm - 1
			if id < len(tr.subs) && tr.subs[id] != nil {
				tr.subs[id].OnEOF(&sc.actx)
			}
		}
	}

	// 5. Materialize chain depth fractions & machine onEOF.
	if p.numChains <= DirtyChainWords*64 {
		if tr.dirtyChainMask != [DirtyChainWords]uint64{} {
			for cw := 0; cw < DirtyChainWords; cw++ {
				cmask := tr.dirtyChainMask[cw]
				wBase := cw << 6
				for cmask != 0 {
					cid := wBase + bits.TrailingZeros64(cmask)
					cmask &= cmask - 1
					if cid >= p.numChains {
						break
					}
					inv := p.invTotalSteps[cid]
					if ms := tr.maxStepReached[cid]; ms > 0 {
						tr.chainDepth[cid] = float32(ms) * inv
					}
					if mu := tr.maxUnfencedStep[cid]; mu > 0 {
						tr.unfencedDepth[cid] = float32(mu) * inv
					}
				}
			}
		}
	} else {
		for cid := 0; cid < p.numChains; cid++ {
			inv := p.invTotalSteps[cid]
			if ms := tr.maxStepReached[cid]; ms > 0 {
				tr.chainDepth[cid] = float32(ms) * inv
			}
			if mu := tr.maxUnfencedStep[cid]; mu > 0 {
				tr.unfencedDepth[cid] = float32(mu) * inv
			}
		}
	}
	if cm.onEOF != nil {
		sc.actx = ActionCtx{
			sc:        sc,
			tr:        tr,
			trackKind: trackKind,
			raw:       raw,
			trackBuf:  trackBuf,
			curByte:   0,
			mFrom:     n,
			mTo:       n,
			rawFrom:   len(raw),
			rawTo:     len(raw),
		}
		cm.onEOF(&sc.actx)
	}
}

// collectAllMatchesStream collects sorted minirehs.Match hits across data into sc.hitBuf
// using MachineMain when p.db == nil (for ScanAllMatches parity).
func (p *Program) collectAllMatchesStream(data []byte, sc *Scratch) {
	if len(p.machines) == 0 || len(data) == 0 {
		return
	}
	cm := &p.machines[MachineMain]
	tr := &sc.rawTrack
	tr.acState = 0
	tr.runners = tr.runners[:0]

	n := len(data)
	for i := 0; i < n; i++ {
		b := data[i]
		var preZW, postZW uint8
		hasPreZW, hasPostZW := false, false

		if len(tr.runners) > 0 {
			writeIdx := 0
			for ri := 0; ri < len(tr.runners); ri++ {
				r := tr.runners[ri]
				gp := &cm.glushkovs[r.gIdx]
				accepted, alive := false, false
				nw := gp.nword
				if gp.single && !gp.hasZW {
					prev := r.state[0]
					next := (prev << 1) & gp.chainTarget1
					exc := prev & gp.excMask1
					for exc != 0 {
						bit := bits.TrailingZeros64(exc)
						exc &= exc - 1
						next |= gp.excFollow1[bit]
					}
					next &= gp.reach1[b]
					if next != 0 {
						alive = true
						r.state[0] = next
						accepted = (next & gp.lastAny1) != 0
					}
				} else {
					if gp.hasZW && !hasPreZW {
						preZW = computeZWFlags(data, i)
						hasPreZW = true
					}
					var next [8]uint64
					var carry uint64
					for w := 0; w < nw; w++ {
						next[w] = ((r.state[w] << 1) | carry) & gp.chainTgt[w]
						carry = r.state[w] >> 63
					}
					for w := 0; w < nw; w++ {
						exc := r.state[w] & gp.excMask[w]
						for exc != 0 {
							bit := bits.TrailingZeros64(exc)
							exc &= exc - 1
							pos := w*64 + bit
							for ww := 0; ww < nw; ww++ {
								next[ww] |= gp.excFlw[pos][ww]
							}
						}
						if gp.hasZW {
							mAll := r.state[w]
							for mAll != 0 {
								bit := bits.TrailingZeros64(mAll)
								mAll &= mAll - 1
								pos := w*64 + bit
								if pos < len(gp.condFollow) {
									for _, cf := range gp.condFollow[pos] {
										if (preZW & cf.reqMask) == cf.reqMask {
											for ww := 0; ww < nw; ww++ {
												next[ww] |= cf.bits[ww]
											}
										}
									}
								}
							}
						}
					}
					var anyNZ uint64
					if gp.single {
						next[0] &= gp.reach1[b]
						anyNZ = next[0]
					} else {
						base := int(b) * nw
						for w := 0; w < nw; w++ {
							next[w] &= gp.reachFlat[base+w]
							anyNZ |= next[w]
						}
					}
					if anyNZ != 0 {
						alive = true
						r.state = next
						for w := 0; w < nw; w++ {
							if (next[w] & gp.lastAny[w]) != 0 {
								accepted = true
								break
							}
						}
						if !accepted && gp.hasZW && len(gp.condAccept) > 0 {
							if !hasPostZW {
								postZW = computeZWFlags(data, i+1)
								hasPostZW = true
							}
							for _, ca := range gp.condAccept {
								if (postZW & ca.reqMask) == ca.reqMask {
									for w := 0; w < nw; w++ {
										if (next[w] & ca.bits[w]) != 0 {
											accepted = true
											break
										}
									}
									if accepted {
										break
									}
								}
							}
						}
					}
				}
				if alive && !accepted {
					tr.runners[writeIdx] = r
					writeIdx++
				}
				if accepted {
					pid := cm.localPatGlobal[gp.localPat]
					sc.hitBuf = append(sc.hitBuf, minirehs.Match{ID: pid, From: int(r.start), To: i + 1})
				}
			}
			tr.runners = tr.runners[:writeIdx]
		}

		if (cm.starterMask[b>>6] & (uint64(1) << (b & 63))) != 0 {
			for si := 0; si < len(cm.starters[b]); si++ {
				st := &cm.starters[b][si]
				if !st.canAccept1 {
					if i+1 >= n {
						continue
					}
					bn := data[i+1]
					if (st.nextValid[bn>>6] & (uint64(1) << (bn & 63))) == 0 {
						continue
					}
				}
				gp := &cm.glushkovs[st.gIdx]
				nw := gp.nword
				var init [8]uint64
				if !st.hasZW {
					if gp.single {
						init[0] = st.initBits[0] & gp.reach1[b]
					} else {
						base := int(b) * nw
						for w := 0; w < nw; w++ {
							init[w] = gp.first[w] & gp.reachFlat[base+w]
						}
					}
				} else {
					if !hasPreZW {
						preZW = computeZWFlags(data, i)
						hasPreZW = true
					}
					for w := 0; w < nw; w++ {
						init[w] = gp.first[w]
					}
					for _, cf := range gp.condFirst {
						if (preZW & cf.reqMask) == cf.reqMask {
							for w := 0; w < nw; w++ {
								init[w] |= cf.bits[w]
							}
						}
					}
					if gp.single {
						init[0] &= gp.reach1[b]
					} else {
						base := int(b) * nw
						for w := 0; w < nw; w++ {
							init[w] &= gp.reachFlat[base+w]
						}
					}
				}
				var anyNZ uint64
				var accepted bool
				for w := 0; w < nw; w++ {
					anyNZ |= init[w]
					if (init[w] & gp.lastAny[w]) != 0 {
						accepted = true
					}
				}
				if anyNZ == 0 {
					continue
				}
				if !accepted && gp.hasZW && len(gp.condAccept) > 0 {
					if !hasPostZW {
						postZW = computeZWFlags(data, i+1)
						hasPostZW = true
					}
					for _, ca := range gp.condAccept {
						if (postZW & ca.reqMask) == ca.reqMask {
							for w := 0; w < nw; w++ {
								if (init[w] & ca.bits[w]) != 0 {
									accepted = true
									break
								}
							}
							if accepted {
								break
							}
						}
					}
				}
				if !accepted {
					spawnGlushkovRunner(tr, st.gIdx, uint8(nw), int32(i), init)
				} else {
					pid := cm.localPatGlobal[gp.localPat]
					sc.hitBuf = append(sc.hitBuf, minirehs.Match{ID: pid, From: i, To: i + 1})
				}
			}
		}

		var hasOut bool
		if !cm.ac.use32 {
			nxt := cm.ac.trans16[tr.acState*cm.ac.stride+int(cm.ac.alphaMap[b])]
			tr.acState = int(nxt & 0x7fff)
			hasOut = nxt >= 0x8000
		} else {
			nxt := cm.ac.trans32[tr.acState*cm.ac.stride+int(cm.ac.alphaMap[b])]
			tr.acState = int(nxt & 0x7fffffff)
			hasOut = nxt >= 0x80000000
		}
		if hasOut {
			os := cm.ac.outStart[tr.acState]
			oe := cm.ac.outEnd[tr.acState]
			for oi := os; oi < oe; oi++ {
				ent := &cm.ac.outFlat[oi]
				if ent.viewFork {
					continue
				}
				mFrom := i + 1 - int(ent.litLen)
				if mFrom < 0 {
					continue
				}
				if ent.caseExact && !bytes.Equal(data[mFrom:i+1], ent.rawBytes) {
					continue
				}
				if ent.isTrimSuffix {
					continue
				}
				if !ent.isGlushkov {
					pid := cm.localPatGlobal[ent.targetIdx]
					sc.hitBuf = append(sc.hitBuf, minirehs.Match{ID: pid, From: mFrom, To: i + 1})
				} else {
					if ent.hasPreClass {
						width := ent.prefixWidth(cm, data[:mFrom])
						if width == 0 {
							continue
						}
						mFrom -= width
					}
					if ent.leadZW != 0 {
						mFromZW := computeZWFlags(data, mFrom)
						if (mFromZW & ent.leadZW) != ent.leadZW {
							continue
						}
					}
					gp := &cm.glushkovs[ent.targetIdx]
					acc := ent.instantAccept
					if !acc && ent.hasCondAccept {
						if !hasPostZW {
							postZW = computeZWFlags(data, i+1)
							hasPostZW = true
						}
						for _, ca := range gp.condAccept {
							if (postZW & ca.reqMask) == ca.reqMask {
								for w := 0; w < int(ent.nword); w++ {
									if (ent.initWords[w] & ca.bits[w]) != 0 {
										acc = true
										break
									}
								}
								if acc {
									break
								}
							}
						}
					}
					if acc {
						pid := cm.localPatGlobal[gp.localPat]
						sc.hitBuf = append(sc.hitBuf, minirehs.Match{ID: pid, From: mFrom, To: i + 1})
					} else if ent.canContinue {
						spawnGlushkovRunner(tr, ent.targetIdx, ent.nword, int32(mFrom), ent.initWords)
					}
				}
			}
		}
	}
}

// ==================== Program.ScanStream & ScanStreamBatch Engine ====================

// One field rarely needs the default 8192-byte allowance. Keep space
// for typical short fields in each lane, then grow by actual input length.
// This is a reserve size, never an additional decoding limit.
const regionDecodeMin = 256

func ensureStreamDecodeBufs(sc *Scratch, decCap int, compact bool) {
	if len(sc.normBuf) == decCap && !sc.bitmapNorm && decCap <= denseNormLimit && len(sc.normRawFrom) == decCap {
		return
	}
	// Each decoder stage emits at most one byte per byte consumed.
	// A short queue can therefore hold its entire input plus the four
	// reserved emission slots without triggering any early drains. Longer
	// inputs keep the original queue size and compaction points.
	// Both engines use the same byte and int32 tails. Cap the visible
	// normalized arrays so an append cannot reach either queue.
	q1, q2 := &sc.sd.q1, &sc.sd.q2
	if cap(sc.normBuf) < decCap {
		stage := decodeStageCapacity(decCap)
		buf := make([]byte, decCap+2*stage)
		sc.normBuf = buf[:decCap:decCap]
		q1.data = buf[decCap : decCap+stage : decCap+stage]
		q2.data = buf[decCap+stage:]
	}
	words := normEndpointWords(decCap)
	// Below the retained capacity for shorter dense lanes there is no
	// memory saving. Keep the faster random-access representation there.
	sc.bitmapNorm = compact && words > denseNormLimit
	if sc.bitmapNorm {
		words = bitmapEndpointWords(decCap)
	}
	if stage := len(q1.data); cap(sc.normSpan) < 2*words || len(q1.rawFrom) < stage {
		size := 2 * max(words, min(denseNormLimit, decCap))
		store := make([]int32, size+4*stage)
		sc.normSpan = store[:size:size]
		tail := store[size:]
		q1.rawFrom = tail[:stage:stage]
		q1.rawTo = tail[stage : 2*stage : 2*stage]
		q2.rawFrom = tail[2*stage : 3*stage : 3*stage]
		q2.rawTo = tail[3*stage:]
	}
	sc.normBuf = sc.normBuf[:decCap]
	sc.normSpan = sc.normSpan[:2*words]
	sc.normRawFrom = sc.normSpan[:words:words]
	sc.normRawTo = sc.normSpan[words : 2*words]
}

var (
	c99MinBytes      = 16
	c99MinChunk      = 16
	c99ArenaMinBytes = 12
	c99SkipBytes     = 1
)

func (p *Program) stepTrackSlice(sc *Scratch, tr *trackRuntime, trackKind TrackKind, raw, trackBuf []byte, cur, limit int) int {
	tr.trackKind = trackKind
	if tr.pendingEdges != 0 {
		p.resumeEdges(tr, trackBuf[:limit], false)
	}
	var lang *languageCursor
	if trackKind == TrackDecoded {
		lang = sc.decodedLanguages
		if cur == 0 {
			tr.trailing.begin(sc.rawTrack.trailing.plan)
		}
	}
	// The C decoder can hand off a prefix before finishC99Decoder publishes
	// its final statistics. Callbacks already need NormRawRange on it.
	if trackKind == TrackDecoded {
		sc.Stats.NormLen = len(trackBuf)
	}
	z := sc.activeZero()
	var ref *referenceLane
	if sc.references != nil && trackKind == TrackDecoded {
		if cur == 0 {
			sc.references.decoded.open(p.reference, trackBuf[:limit])
		}
		if !sc.references.decoded.closed {
			ref = &sc.references.decoded
		}
	}
	var variants *variantStream
	if sc.variants != nil && trackKind == TrackDecoded {
		variants = &sc.variants.decoded
		if cur == 0 {
			variants.start(p.viewTerms.variants, &p.machines[0].ac, false, sc.fieldRole, 0)
			if sc.scopes != nil {
				sc.scopes.norm.list.bindVariants(variants)
			}
		}
	}
	var scope *scopeLane
	if sc.scopes != nil && trackKind == TrackDecoded {
		scope = &sc.scopes.norm
	}
	var envelopes *envelopeColumn
	if sc.envelopes != nil && trackKind == TrackDecoded {
		envelopes = &sc.envelopes.decoded
		if cur == 0 {
			envelopes.start()
		}
	}
	short := trackKind == TrackDecoded && sc.positions.spec.short != nil
	useC99 := !short && tr.trailing.plan == nil && scope == nil && envelopes == nil && variants == nil && lang == nil && z == nil && p.hasC99Fast() && limit-cur >= c99MinChunk && len(trackBuf) <= 0x7fffffff
	skipUntil := cur
	end := min(limit, len(trackBuf)-1)
	plain := !short && tr.trailing.plan == nil && scope == nil && envelopes == nil && variants == nil && ref == nil && lang == nil && z == nil && !useC99 && p.plain != nil && tr.lexer.limit == 0 && tr.layout.limit == 0 && end-cur >= 6
	for cur < limit {
		if plain && cur > 0 && end-cur >= 6 && !tr.livePrefix() && tr.activeProdMask <= 3 && tr.activeDFAMask|tr.activeSubMask == 0 && len(tr.runners) == 0 && !tr.hasPendingTrim {
			cur = p.advancePlain(trackBuf, cur, end, plainLine, tr, nil)
			if cur >= limit {
				break
			}
		}
		if useC99 && ref == nil && cur >= skipUntil && limit-cur >= c99MinChunk &&
			tr.curMachine == MachineMain && len(tr.runners) <= c99RunnerCapacity &&
			(tr.activeDFAMask&^p.cPureDFAMask) == 0 && tr.activeSubMask == 0 {
			newCur, syntaxYield := p.runC99TrackFast(trackBuf, cur, limit, sc, tr)
			if newCur == cur {
				skipUntil = cur + 1
			} else if newCur > cur {
				cur = newCur
				if cur >= limit {
					break
				}
				if syntaxYield && tr.grammar.reduce == nil && tr.grammar.lexReduce == nil {
					continue
				}
			}
		}
		if ref != nil && cur >= ref.pos {
			ref.push(trackBuf[cur])
			if ref.closed {
				ref = nil
			}
		}
		if z != nil && z.active && trackKind == TrackDecoded && !z.decoded(trackBuf[cur], cur) {
			sc.cancelZeroSignal()
		}
		if tr.trailing.plan != nil {
			tr.trailing.put(trackBuf[cur], cur)
		}
		if short {
			sc.positions.decoded(trackBuf[cur], cur)
		}
		if lang != nil {
			lang.push(trackBuf[cur])
		}
		if variants != nil {
			variants.before(trackBuf[cur])
		}
		p.stepTrackByte(sc, tr, trackKind, raw, trackBuf, cur)
		if variants != nil {
			variants.after(trackBuf[cur], tr.acState)
		}
		if scope != nil && scope.activation != nil {
			scope.activation.normalized(trackBuf[cur], cur, sc)
		}
		if scope != nil && scope.needs(trackBuf[cur], tr.acState, cur) {
			scope.push(trackBuf[cur], tr.acState, cur)
		}
		if envelopes != nil && envelopes.active {
			envelopes.push(trackBuf[cur], tr.acState)
		}
		if tr.layout.limit != 0 {
			tr.layout.push(cur, trackBuf[cur])
		}
		if cur < int(tr.lexer.limit) {
			tr.lexer.push(trackBuf[cur], uint32(cur), tr.grammar)
		}
		cur++
	}
	return cur
}

type scanLoopVars struct {
	bound          *flowActionReader
	n              int
	half           int
	decLimit       int
	winStep        int
	nextWinEnd     int
	prevRole       int
	prevCase       uint8
	utf8State      uint8
	asciiStart     int
	longestASCII   int
	roundDepth     int
	sqDepth        int
	curlyDepth     int
	bracketImb     int
	rawMaxNest     int
	repeatAdj      int
	periodicAdj    int
	tokenSwitches  int
	caseFlips      int
	alphaAdj       int
	rawTrimAcc     trimAccum
	syntax         syntaxWindowAccum
	decSketchCur   int
	decTrackCur    int
	b64TrackCur    int
	decTrackReady  bool
	decSketchReady bool
	collectMorph   bool
	needQB         bool
	useC99         bool
	initialColumn  bool
	closedNative   bool
	noDecode       bool
	noB64          bool
	enableMorpheme bool
	batchStarted   bool
	syntaxYield    bool
	initCtx        ContextFlag
	preDecMask     c99AutoMasks
}

// Bound the key storage to the native transfer buffer. Syntax can reuse RawSketch12
// and owns the same native transfer buffer, so it always takes the eager path.
const (
	maxDeferredBytes       = 128
	maxWideDeferredBytes   = 768
	maxPackedDeferredBytes = (maxWideDeferredBytes - 2) * 4
)

func (sc *Scratch) deferredKeys(mask uint64, n int, decode bool) []uint32 {
	if n < 5 || sc.rawTrack.lexer.limit != 0 || mask == 0 || mask&(mask-1) != 0 {
		return nil
	}
	// A lane owns the same raw substates for its lifetime. Cache only
	// their interface conversion, never an output buffer or a size decision.
	// SkipSubMachines may change the sole receiver between scans.
	if sc.sketchOwnerMask != mask {
		sc.sketchOwner, _ = sc.rawTrack.subs[bits.TrailingZeros64(mask)].(regionSketchReceiver)
		sc.normKeyOwner, _ = sc.sketchOwner.(regionNormSketchReceiver)
		sc.compactOwner, _ = sc.sketchOwner.(regionCompactReceiver)
		sc.sketchOwnerMask = mask
	}
	if sc.sketchOwner != nil {
		if n > maxPackedDeferredBytes {
			if r, ok := sc.sketchOwner.(interface{ PreferRegionNormalizedSketch12(int) bool }); ok && decode {
				sc.preferNormSketch = r.PreferRegionNormalizedSketch12(n)
			}
			return nil
		}
		if sc.compactOwner != nil {
			if keys := sc.compactOwner.DeferRegionCompactSketch12(TrackRaw, n); len(keys) == (n+3)/4 {
				sc.packedRawKeys = true
				return keys
			}
		}
		if n > 2*maxDeferredBytes {
			if r, ok := sc.sketchOwner.(interface{ DeferRegionPackedSketch12(int) []uint32 }); ok {
				if keys := r.DeferRegionPackedSketch12(n); len(keys) == (n+3)/4 {
					sc.packedRawKeys = true
					return keys
				}
			}
			if n > maxWideDeferredBytes {
				return nil
			}
		}
		if n > maxDeferredBytes {
			wide, ok := sc.sketchOwner.(interface{ RegionRawSketchLimit() int })
			if !ok || n > wide.RegionRawSketchLimit() {
				return nil
			}
		}
		if keys := sc.sketchOwner.DeferRegionRawSketch12(n); len(keys) == n-2 {
			return keys
		}
	}
	return nil
}

// Replace the final sketch update, never an already consumed prefix.
// The receiver decides on this lane only, after seeing its raw EOF.
func (sc *Scratch) saveNormalizedKeys(n int) bool {
	if sc.rawSketchKeys == nil || sc.normKeyOwner == nil || n < 3 {
		return false
	}
	if sc.compactOwner != nil && n >= 5 && n <= maxPackedDeferredBytes {
		if dst := sc.compactOwner.DeferRegionCompactSketch12(TrackDecoded, n); len(dst) == (n+3)/4 {
			data := sc.normBuf[:n]
			for i := range dst {
				// The last partial group is the rolling word ending
				// at EOF, including its overlap with the previous word.
				j := min(4*i, n-4)
				b := data[j : j+4]
				dst[i] = uint32(asciiLowerLUT[b[0]])<<24 | uint32(asciiLowerLUT[b[1]])<<16 |
					uint32(asciiLowerLUT[b[2]])<<8 | uint32(asciiLowerLUT[b[3]])
			}
			return true
		}
	}
	dst := sc.normKeyOwner.DeferRegionNormSketch12(n)
	if len(dst) != n-2 {
		return false
	}
	data := sc.normBuf[:n]
	k := uint32(asciiLowerLUT[data[0]])<<8 | uint32(asciiLowerLUT[data[1]])
	for i, b := range data[2:] {
		k = k<<8 | uint32(asciiLowerLUT[b])
		dst[i] = k
	}
	return true
}

func (sa *sketchAccum) saveKey(keys []uint32, b byte, packed bool) {
	k := uint32(sa.g3)<<8 | uint32(asciiLowerLUT[b])
	if packed {
		keys[sa.cnt/4] = k
	} else if sa.cnt >= 2 {
		keys[sa.cnt-2] = k
	}
	sa.g3 = uint64(k)
	sa.cnt++
}

func (sc *Scratch) pushRawSketchBatch(data []byte) {
	if sc.actionSketchByteRef != 0 {
		return
	}
	if sc.rawSketchKeys == nil {
		// Only Go decoding uses this batch. An edit and a committed
		// byte in the append-only output guarantee a normalized view.
		if sc.preferNormSketch && sc.sd.s0Changed && sc.sd.normOut > 0 {
			return
		}
		sc.rawSketch.pushSlice(data)
		return
	}
	for _, b := range data {
		sc.rawSketch.saveKey(sc.rawSketchKeys, b, sc.packedRawKeys)
	}
}

func (p *Program) prepareScanStream(data []byte, initCtx ContextFlag, opts *StreamOptions, sc *Scratch, lv *scanLoopVars, forceC99 bool, mode regionMode) {
	k := p.laneKernel(opts)
	p.prepareLane(data, initCtx, opts, sc, lv, forceC99, mode, &k)
}

const (
	specWantWin       uint8 = 1 << 0
	specWantSketch    uint8 = 1 << 1
	specWantB64Sketch uint8 = 1 << 2
)

func (tr *trackRuntime) resetCleanTrack(p *Program) {
	tr.lazyEOFPending = 0
	if tr.c99EOFDone {
		tr.c99EOFDone = false
		// The next native scan can yield to Go before consuming a byte.
		clear(tr.prodStates)
		if (tr.dfaEnteredMask | tr.activeDFAMask) != 0 {
			clear(tr.dfaStates[:])
		}
		if p != nil && len(p.prodDFAs) > 0 {
			if len(p.prodDFAs) == 64 {
				tr.activeProdMask = ^uint64(0)
			} else {
				tr.activeProdMask = (uint64(1) << len(p.prodDFAs)) - 1
			}
		} else {
			tr.activeProdMask = 0
		}
		if p != nil && p.numParallelDFAs > 0 {
			starts := p.trackStarts[tr.trackKind]
			tr.activeDFAMask = p.standaloneAutoMask | starts
			tr.dfaEnteredMask = p.standaloneAutoMask | starts
		} else {
			tr.activeDFAMask = 0
			tr.dfaEnteredMask = 0
		}
	}
	if fw := tr.dirtyFlagWords; fw != 0 {
		for fw != 0 {
			w := bits.TrailingZeros32(fw)
			fw &= fw - 1
			tr.flags[w] = 0
			tr.unfFlags[w] = 0
		}
		tr.dirtyFlagWords = 0
	}
	if tr.dirtySlotMask[0]|tr.dirtySlotMask[1] != 0 {
		for w := 0; w < 2; w++ {
			for sm := tr.dirtySlotMask[w]; sm != 0; {
				bit := bits.TrailingZeros64(sm)
				sm &= sm - 1
				tr.slots[w*64+bit] = 0
			}
			tr.dirtySlotMask[w] = 0
		}
	}
	if tr.dirtyRegMask[0]|tr.dirtyRegMask[1] != 0 {
		for w := 0; w < 2; w++ {
			for rm := tr.dirtyRegMask[w]; rm != 0; {
				bit := bits.TrailingZeros64(rm)
				rm &= rm - 1
				tr.regs[w*64+bit] = 0
			}
			tr.dirtyRegMask[w] = 0
		}
	}
}

// NeedsStreamCursor tracks subscriptions that require every committed
// byte. Keep the inline decoder on that same cursor. Asking the native
// decoder to advance one byte at a time would cross the ABI per action.
func (sc *Scratch) needsStreamCursor() bool {
	return sc.reduction.active || sc.positions.active || sc.rawTrack.trailing.plan != nil || sc.printable != nil || sc.mapped != nil || sc.scopes != nil || sc.envelopes != nil || sc.variants != nil || sc.references != nil && !sc.references.raw.closed
}

func (p *Program) prepareLane(data []byte, initCtx ContextFlag, opts *StreamOptions, sc *Scratch, lv *scanLoopVars, forceC99 bool, mode regionMode, k *regionKernel) {
	n := len(data)
	lv.closedNative = false
	sc.resetStats(n, opts)
	if sc.printableStore != nil {
		sc.beginPrintable(p.viewTerms.printable, n)
	}
	if sc.mappedStorage != nil {
		sc.mapped = nil
		if m := p.viewTerms.mapped; n > 0 && n <= 3*m.limit {
			sc.mapped = sc.mappedStorage
			*sc.mapped = mappedPair{raw: mappedRun{plan: m, state: 1}}
		}
	}
	if store := sc.variantStorage; store != nil {
		sc.variants = store
		if limit := p.viewTerms.variants.spec.SourceLimit[sc.fieldRole]; limit != 0 && n > limit {
			sc.variants = nil
		}
	}
	if sc.envelopes != nil {
		sc.envelopes.raw.peer, sc.envelopes.decoded.peer = nil, nil
		if sc.variants != nil {
			sc.envelopes.raw.peer = &sc.variants.raw.base.radix.token.source
			sc.envelopes.decoded.peer = &sc.variants.decoded.base.radix.token.source
		}
		sc.envelopes.begin(n)
	}
	if sc.references != nil {
		sc.references.raw.open(p.reference, data)
		sc.references.decoded.closed = false
	}
	if sc.scopes != nil {
		sc.scopes.reset(sc.fieldRole, n)
	}
	sc.escaped.reset()
	sc.escaped.esc = jsonUnitStream{}
	sc.percentTerms = percentMaskState{viewTermLane: viewTermLane{data: sc.percentTerms.data[:0]}}
	if z := sc.followers; z != nil {
		if len(data) <= p.viewTerms.continueLimit || sc.variants != nil && n <= p.viewTerms.pctLimit {
			*z = percentFollowers{plan: p.viewTerms.continuePlan}
		} else {
			z.plan = nil
		}
	}
	if sc.variants != nil {
		linked := n <= p.viewTerms.pctLimit
		c := &sc.variants.raw
		c.start(p.viewTerms.variants, &p.machines[0].ac, linked, sc.fieldRole, n)
		c.continuation = sc.followers
		if sc.scopes != nil {
			sc.scopes.raw.list.bindVariants(c)
		}
		sc.variants.decoded.sealed = false
		if linked {
			sc.percentTerms.tap = &c.tree[0][0]
			sc.followers.strict.tap = &c.tree[0][1]
		}
	}
	tr := &sc.rawTrack
	fastClean := sc.rawTrackClean && forceC99 && k.start != nil && tr.prog == p &&
		(tr.grammar == nil || tr.grammar.opts.Languages == 0) &&
		len(tr.bounds) == 0 && !tr.octetsCommitted && tr.layout.limit == 0 && !opts.CollectRawLayout
	sc.rawTrackClean = false
	if !fastClean {
		sc.clearLayouts()
		if opts.CollectRawLayout && n > 0 && n <= MaxLayoutBytes {
			tr.layout.begin(opts.ExtendedLayout)
		}
	}
	sc.content.enabled = 0
	if opts.ContentMinBytes > 0 && n >= opts.ContentMinBytes && n <= 0x7fffffff {
		sc.content = contentAccum{enabled: 1}
	}
	sc.curQuoteByte = 0
	sc.curBracketDepth = 0
	if sc.regionLane {
		sc.lazyEOFSubs = opts.LazyEOFSubMachines & p.subEOFOnlyMask
	} else {
		sc.lazyEOFSubs = 0
	}

	tr.trackKind = TrackRaw
	tr.skipSubMask = opts.SkipSubMachines | sc.roleSkipSubs
	if fastClean {
		tr.resetCleanTrack(p)
		tr.ctx = initCtx
		if tr.subAccessMask != 0 || tr.subEnteredMask != k.autoSubs || tr.activeSubMask != k.liveSubs ||
			tr.freshSubs != k.autoSubs {
			tr.activateSubs(k.autoSubs, k.liveSubs)
		}
	} else {
		nc := p.numChains
		ns := p.totalStepSlots
		tr.resetCore(nc, ns, initCtx, p)
		tr.activateSubs(k.autoSubs, k.liveSubs)
	}
	tr.positions.reset(opts.CollectChainPositions)
	tr.pendingEdges = 0
	tr.trailing.plan = nil
	sc.positions.begin(sc.positionRequest, n)
	if q := opts.Trailing; q != nil && n > 0 && q.initial[data[0]] {
		tr.trailing.begin(q)
	}

	decCap := k.decodeCap
	decLimit := n
	if decLimit > decCap {
		decLimit = decCap
	}
	minC99 := c99MinBytes
	if opts.MinC99Bytes > minC99 && c99MinBytes > 1 {
		minC99 = opts.MinC99Bytes
	}
	// Only the explicitly requested compatibility observer needs every
	// committed byte. It shares the general Go cursor on either build.
	certifying := mode&regionCertifyZero != 0 && opts.EnableZeroSignalFast &&
		sc.beginZeroSignal(p, initCtx, opts, n)
	useC99 := !certifying && !sc.needsStreamCursor() && k.native && (forceC99 || n >= minC99) && n >= 1 && n <= 0x7fffffff
	if opts.EnableInlineDecode {
		// Each canonicalization step emits at most one byte per input byte.
		// Grow large lanes geometrically only when the actual input needs
		// the space. Keep a nonempty buffer for the batch ABI even at EOF.
		reserve := DefaultMaxDecodeBytes
		if sc.regionLane {
			reserve = regionDecodeMin
		}
		if decCap > reserve {
			size := reserve
			if decLimit > 1<<30 {
				// The next power of two no longer fits the int32 C ABI.
				size = decLimit
			} else if decLimit > size {
				size = 1 << bits.Len(uint(decLimit-1))
			}
			decCap = min(decCap, size)
		}
		ensureStreamDecodeBufs(sc, decCap, opts.CompactLargeOffsets)
		if z := sc.scopes; z != nil && z.norm.activation != nil {
			z.raw.activation.reserve(decLimit)
			z.norm.activation.marks = z.raw.activation.marks
		}
		if useC99 {
			p.initC99Decoder(sc, n, decLimit, decCap, mode&regionDecodeModeMask)
		} else {
			sc.sd.reset(decLimit)
			sc.sd.prefix.table = p.prefixTally
			sc.sd.splitPrefixes = p.splitPrefixes
			if sc.content.enabled != 0 {
				sc.sd.contentFreq = sc.normHistogram()
			}
			decMode := mode & regionDecodeModeMask
			sc.sd.s0.queryPlusChecked = decMode != regionAuto
			sc.sd.jsonString = decMode == regionJSONString
		}
	}
	if opts.EnableBase64Peek {
		pfx, pfxLen := p.b64PriorityPrefix()
		sc.b64State.resetWithPrefix(pfx, pfxLen)
	}
	lazyWin := opts.LazySpectrum && sc.content.enabled == 0
	lazySpec := lazyWin && !opts.EnableZeroSignalFast
	sc.spectrumPending = 0
	sc.rawSketchKeys = nil
	sc.rawSketchBytes = nil
	sc.actionSketchByteRef = 0
	sc.packedRawKeys = false
	sc.preferNormSketch = false
	// A derived spelling inherits its source prefix mask and UTF-8 DFA.
	// These are producer dependencies even for a terms-only subscriber.
	collectMorph := opts.CollectMorphology || sc.content.enabled != 0 || sc.printable != nil || (len(p.viewTerms.bindings) != 0 || p.viewTerms.envelope != nil || p.viewTerms.scopes != nil && p.viewTerms.scopes.fold != nil) && n <= max(p.viewTerms.jsonLimit, p.viewTerms.pctLimit)
	// The identity view can share the final statistics when the raw
	// scan and syntax cover the same bytes. Alternatives still need a
	// running prefix until their last possible fork.
	if opts.EnableSketch12 {
		if m := p.deferredSketchMask & sc.rawTrack.subEnteredMask; m != 0 && sc.regionLane {
			sc.rawSketchKeys = sc.deferredKeys(m, n, opts.EnableInlineDecode)
		}
		// Lazy publication defers the final, fixed-size reduction. The
		// cursor always owns the rolling gram state, including any decoder
		// handoff. A caller may release all spellings before materializing.
		if lazySpec {
			sc.spectrumPending |= specWantB64Sketch
			if sc.rawSketchKeys == nil && tr.fieldLex.profile == 0 {
				sc.spectrumPending |= specWantSketch
				sc.preferNormSketch = false
			}
		}
		sc.rawSketch.reset()
		sc.statsDirtySketch = sc.spectrumPending&specWantSketch == 0
	}

	if collectMorph && opts.EnableSketch12 && sc.spectrumPending&specWantSketch == 0 && n >= 16 && n <= int(tr.lexer.limit) {
		switch tr.fieldLex.profile {
		case singleProfile:
			tr.grammar.profile.reuseRaw = tr.fieldLex.mode == FieldIdentity
		case alternativeProfile:
			g := tr.grammar
			g.alternatives.reusePending = g.opts.FieldAlternatives | (1<<g.opts.Field)&^1
		}
	}
	if collectMorph && n > 0 {
		sc.statsDirtyMorph = true
		if opts.RoleLUT != nil {
			sc.statsDirtyRoles = true
		}
	}

	winStep := 12
	if n > 512 {
		winStep = n / 32
	}
	nextWinEnd := -1
	if opts.EnableWindowEntropy && n >= 48 {
		if lazyWin && !certifying {
			sc.spectrumPending |= specWantWin
		}
		nextWinEnd = 23
		sc.Stats.MinWinEntropy = 8
		sc.Stats.MaxWinEntropy = 0
	}

	lv.n, lv.half, lv.decLimit, lv.winStep, lv.nextWinEnd = n, n/2, decLimit, winStep, nextWinEnd
	lv.collectMorph, lv.needQB, lv.useC99 = collectMorph, collectMorph || k.needQB, useC99
	lv.enableMorpheme = k.eagerMorph && mode&regionNoMorpheme == 0
	lv.batchStarted, lv.syntaxYield = false, false
	lv.initCtx = initCtx
	lv.preDecMask = c99AutoMasks{}
	lv.decSketchCur, lv.decTrackCur, lv.b64TrackCur = 0, 0, 0
	lv.decTrackReady, lv.decSketchReady = false, false
	// On an initial native span, unmarshalC99RawOut supplies every raw
	// accumulator on progress. Defer Go initialization to a zero-byte
	// return, keeping the syntax yield and the field-local limits.
	if k.start == nil || !forceC99 {
		lv.resetRaw()
	}
}

func (lv *scanLoopVars) resetRaw() {
	lv.prevRole, lv.prevCase, lv.utf8State = -1, 0, 0
	lv.asciiStart, lv.longestASCII = 0, 0
	lv.roundDepth, lv.sqDepth, lv.curlyDepth, lv.bracketImb, lv.rawMaxNest = 0, 0, 0, 0, 0
	lv.repeatAdj, lv.periodicAdj, lv.tokenSwitches, lv.caseFlips, lv.alphaAdj = 0, 0, 0, 0, 0
	lv.rawTrimAcc.reset()
	lv.syntax = syntaxWindowAccum{}
}

func (st *StreamStats) observeWindowEntropy(h float64) {
	if h < st.MinWinEntropy {
		st.MinWinEntropy = h
	}
	if h > st.MaxWinEntropy {
		st.MaxWinEntropy = h
	}
	st.HasWinEntropy = true
}

func (p *Program) finishRawAndDecodeStage(data []byte, startI int, initCtx ContextFlag, opts *StreamOptions, sc *Scratch, lv *scanLoopVars) {
	n := lv.n
	if WorkEnabled && startI > 0 {
		sc.work.record(WorkNativeStart, ViewRaw, 0, startI, n)
	}
	resumeBatch := lv.syntaxYield
	if startI > 0 && startI < n && lv.useC99 && opts.EnableInlineDecode {
		normOut := p.c99NormOut(sc)
		if lv.decTrackCur+1024 <= normOut-decLookaheadLag || (lv.decTrackReady && lv.decTrackCur < normOut-decLookaheadLag) {
			resumeBatch = true
			sc.Stats.HasDecoded = true
			sc.statsDirtyNorm = true
			if !lv.decTrackReady {
				sc.decTrackClean = false
				sc.decTrackPristine = false
				sc.decTrack.start(p, TrackDecoded, initCtx, opts, lv)
				lv.decTrackReady = true
			}
			normView := sc.normBuf[:normOut]
			decLim := normOut - decLookaheadLag
			if sc.positions.spec.short == nil && sc.scopes == nil && sc.envelopes == nil && sc.variants == nil && sc.references == nil && sc.decodedLanguages == nil && sc.rawTrack.trailing.plan == nil && decLim-lv.decTrackCur >= c99MinChunk &&
				sc.decTrack.curMachine == MachineMain && len(sc.decTrack.runners) <= c99RunnerCapacity &&
				(sc.decTrack.activeDFAMask&^p.cPureDFAMask) == 0 && sc.decTrack.activeSubMask == 0 &&
				sc.decTrack.layout.limit == 0 {
				lv.decTrackCur, _ = p.runC99TrackFast(normView, lv.decTrackCur, decLim, sc, sc.decTrack.trackRuntime)
			}
			if lv.decTrackCur < decLim {
				lv.decTrackCur = p.stepTrackSlice(sc, sc.decTrack.trackRuntime, TrackDecoded, data, normView, lv.decTrackCur, decLim)
			}
		}
	}

	p.advanceRaw(data, startI, n, initCtx, opts, sc, lv, resumeBatch, -1)
	p.sealRaw(data, initCtx, opts, sc, lv)
}

// advanceRaw consumes exactly [startI, n). A suspended transition may
// see bounded lookahead beyond n. Neither EOF nor a second matcher is
// started by a continuation. firstStop >= 0 is a just-dispatched native
// span whose handoff has yet to run. Zero denotes a preflight yield.
func (p *Program) advanceRaw(data []byte, startI, n int, initCtx ContextFlag, opts *StreamOptions, sc *Scratch, lv *scanLoopVars, resumeBatch bool, firstStop int) {
	freq := &sc.rawFreq
	roleLUT := opts.RoleLUT
	collectSketch := opts.EnableSketch12

	if startI < n {
		decLimit := lv.decLimit
		winStep := lv.winStep
		collectMorph := lv.collectMorph
		needQuoteBracket := lv.needQB
		fork := sc.regionLane && n <= p.viewTerms.jsonLimit
		pctFork := sc.regionLane && n <= p.viewTerms.pctLimit
		pct := p.viewTerms.percent
		useC99 := lv.useC99
		c99SkipUntil := startI
		// A batch may have stopped for a Go action, even at position
		// zero. Retry only a drained queue, a decoded-track handoff
		// or a user reducer's bounded callback batch.
		if lv.batchStarted && !resumeBatch && (sc.rawTrack.lexer.limit == 0 || (sc.rawTrack.grammar.reduce == nil && sc.rawTrack.grammar.lexReduce == nil)) {
			c99SkipUntil++
		}
		cm := &p.machines[sc.rawTrack.curMachine]
		// Only a line break can restart a dormant prefix on this machine.
		live := sc.rawTrack.livePrefix()
		z := sc.activeZero()
		observers := lv.bound != nil || z != nil || sc.rawTrack.lexer.limit != 0 || sc.rawTrack.layout.limit != 0 || sc.content.enabled != 0 || opts.EnableSyntaxWindow
		curMach := sc.rawTrack.curMachine
		sc.actx.sc = sc
		sc.actx.tr = &sc.rawTrack
		sc.actx.trackKind = TrackRaw
		sc.actx.raw = data
		sc.actx.trackBuf = data

		// Only pure Go owns every byte here. A mixed scan must keep
		// the raw accumulator current at each possible native handoff.
		var sketchBytes [128]byte
		buffered := 0
		batchSketch := !useC99 && n >= 12
		var ref *referenceLane
		if sc.references != nil && !sc.references.raw.closed {
			ref = &sc.references.raw
		}
		plain := !sc.reduction.active && !sc.positions.active && sc.rawTrack.trailing.plan == nil && sc.printable == nil && sc.mapped == nil && sc.scopes == nil && sc.envelopes == nil && sc.variants == nil && ref == nil && !sc.escaped.active && !sc.percentTerms.active && lv.bound == nil && n == len(data) && z == nil && batchSketch && p.plain != nil && opts.EnableInlineDecode == opts.EnableBase64Peek &&
			collectMorph && sc.rawTrack.lexer.limit == 0 &&
			sc.rawTrack.layout.limit == 0 && sc.content.enabled == 0
		for i := startI; i < n; i++ {
			if firstStop >= 0 || useC99 && sc.printable == nil && sc.mapped == nil && sc.scopes == nil && sc.envelopes == nil && sc.variants == nil && ref == nil && i >= c99SkipUntil && (n-i >= c99MinChunk || (i == 0 && lv.initialColumn)) &&
				sc.rawTrack.curMachine == MachineMain && len(sc.rawTrack.runners) <= c99RunnerCapacity &&
				(sc.rawTrack.activeDFAMask&^p.cPureDFAMask) == 0 && sc.rawTrack.activeSubMask == 0 {
				newI := firstStop
				if newI < 0 {
					newI = p.runC99RawFast(data, i, opts, sc, lv)
				} else {
					firstStop = -1
				}
				if WorkEnabled {
					if newI > i {
						sc.work.record(WorkNativeResume, ViewRaw, i, newI, n)
					} else {
						sc.work.record(WorkNativeEmpty, ViewRaw, i, i, n)
					}
				}
				live = sc.rawTrack.livePrefix()
				if newI == i {
					c99SkipUntil = i + 1
				} else if newI > i {
					if sc.escaped.active {
						ac0 := &p.machines[0].ac
						for k := i; k < newI; k++ {
							sc.escaped.advance(ac0, data[k])
						}
					}
					if sc.percentTerms.active {
						ac0 := &p.machines[0].ac
						if z := sc.followers; z != nil && z.plan != nil {
							for k := i; k < newI; k++ {
								b := data[k]
								z.advance(ac0, &sc.percentTerms, b)
								sc.percentTerms.advance(ac0, pct, b)
							}
						} else {
							for k := i; k < newI; k++ {
								sc.percentTerms.advance(ac0, pct, data[k])
							}
						}
					}
					if opts.EnableInlineDecode && !lv.noDecode && newI < n {
						normOut := p.c99NormOut(sc)
						if lv.decTrackCur+1024 <= normOut-decLookaheadLag {
							sc.Stats.HasDecoded = true
							sc.statsDirtyNorm = true
							if !lv.decTrackReady {
								sc.decTrackClean = false
								sc.decTrack.start(p, TrackDecoded, initCtx, opts, lv)
								lv.decTrackReady = true
							}
							normView := sc.normBuf[:normOut]
							decLim := normOut - decLookaheadLag
							if sc.positions.spec.short == nil && sc.scopes == nil && sc.envelopes == nil && sc.variants == nil && sc.references == nil && sc.decodedLanguages == nil && sc.rawTrack.trailing.plan == nil && decLim-lv.decTrackCur >= c99MinChunk &&
								sc.decTrack.curMachine == MachineMain && len(sc.decTrack.runners) <= c99RunnerCapacity &&
								(sc.decTrack.activeDFAMask&^p.cPureDFAMask) == 0 && sc.decTrack.activeSubMask == 0 &&
								sc.decTrack.layout.limit == 0 {
								lv.decTrackCur, _ = p.runC99TrackFast(normView, lv.decTrackCur, decLim, sc, sc.decTrack.trackRuntime)
							}
							if lv.decTrackCur < decLim {
								lv.decTrackCur = p.stepTrackSlice(sc, sc.decTrack.trackRuntime, TrackDecoded, data, normView, lv.decTrackCur, decLim)
							}
							i = newI - 1
							continue
						}
					}
					// Queue pressure is checked before preflight. Only after
					// progress may we retry that position natively. A trie,
					// runner, starter or AC action needs the Go byte below.
					if lv.syntaxYield && sc.rawTrack.grammar.reduce == nil {
						i = newI - 1
						continue
					}
					i = newI
					if i >= n {
						break
					}
				}
			}

			// A prefix contains no possible callback. Process its last
			// boundary byte below, with the same observers as any event.
			if plain && !live && sc.rawTrack.activeProdMask <= 3 && i >= 3 &&
				(!opts.EnableInlineDecode || !sc.sd.forked || sc.sd.q1.tail-sc.sd.q1.head < decodeLookahead-6) &&
				sc.rawTrack.activeDFAMask|sc.rawTrack.activeSubMask == 0 &&
				len(sc.rawTrack.runners) == 0 && !sc.rawTrack.hasPendingTrim && lv.utf8State == 0 {
				advanced := p.plainPrefix(data, i, sketchBytes[buffered:], sc, lv, roleLUT, opts.EnableSyntaxWindow, opts.EnableInlineDecode)
				if collectSketch {
					buffered += advanced - i
				}
				i = advanced
				if buffered == len(sketchBytes) {
					sc.pushRawSketchBatch(sketchBytes[:])
					buffered = 0
				}
			}
			b := data[i]
			if sc.rawTrack.trailing.plan != nil {
				sc.rawTrack.trailing.put(b, i)
			}
			if sc.positions.active {
				sc.positions.emit(b, i)
			}
			if sc.variants != nil {
				sc.variants.raw.before(b)
			}
			if fork && (b == '\\' || sc.escaped.active) {
				if !sc.escaped.active {
					sc.escaped.begin(sc, data, i, lv.utf8State)
					if u := sc.scopes; u != nil {
						u.escaped.fork(&u.raw, ViewJSON)
						sc.escaped.scope = &u.escaped
					}
					if x := sc.printable; x != nil && i < MaxPrintableToken && p.viewTerms.printable&(1<<JSONView) != 0 {
						x.escaped.fork(&x.raw)
						sc.escaped.printable = &x.escaped
					}
					if e := sc.envelopes; e != nil && e.raw.def.escaped {
						e.escaped.fork(&e.raw)
						sc.escaped.envelope = &e.escaped
					}
					if z := sc.followers; z != nil && z.plan != nil {
						z.escaped = z.copyPrimary(&sc.percentTerms)
						z.escaped.tap = nil
						sc.attachEscapedList(z)
						sc.escaped.policy, sc.escaped.follow = z.plan, &z.escaped
					}
					if sc.references != nil {
						sc.references.escaped.fork(&sc.references.raw)
						sc.escaped.reference = &sc.references.escaped
						if !sc.references.escaped.closed {
							sc.percentTerms.seedEscape(sc.references.escaped.detail)
						}
					}
					plain = false
				}
				sc.escaped.advance(&cm.ac, b)
			}
			if pctFork && (b == '%' || b == '+' && pct.options.PlusAsSpace || sc.percentTerms.active) {
				if !sc.percentTerms.active {
					sc.percentTerms.begin(sc, data, i, lv.utf8State)
					if u := sc.scopes; u != nil {
						u.percent.fork(&u.raw, ViewPercent)
						sc.percentTerms.scope = &u.percent
					}
					if x := sc.printable; x != nil && i < MaxPrintableToken && p.viewTerms.printable&(1<<FormView) != 0 {
						x.form.fork(&x.raw)
						sc.percentTerms.printable = &x.form
					}
					if x := sc.mapped; x != nil && i < p.viewTerms.mapped.limit {
						x.percent = x.raw
						sc.percentTerms.mapped = &x.percent
					}
					if z := sc.followers; z != nil && z.plan != nil {
						sc.percentTerms.policy, sc.percentTerms.follow = z.plan, &z.strict
						if sc.scopes != nil {
							sc.scopes.raw.list.attachPrimary(&sc.percentTerms, z)
						}
					}
					if sc.references != nil {
						sc.references.percent.fork(&sc.references.raw)
						sc.percentTerms.reference = &sc.references.percent
						sc.percentTerms.literalTarget = sc.references.literal
					}
					plain = false
				}
				if z := sc.followers; z != nil && z.plan != nil {
					z.advance(&cm.ac, &sc.percentTerms, b)
				}
				sc.percentTerms.advance(&cm.ac, pct, b)
			}
			if ref != nil && i >= ref.pos {
				ref.push(b)
				if ref.closed {
					ref = nil
				}
			}
			lv.rawTrimAcc.step(i, b)
			if observers {
				if lv.bound != nil {
					lv.bound.observeBound(b)
				}
				if z != nil && z.active && !z.raw(b, i, n, opts) {
					sc.cancelZeroSignal()
				}
				if i < int(sc.rawTrack.lexer.limit) {
					if sc.rawTrack.fieldLex.profile == alternativeProfile {
						g := sc.rawTrack.grammar
						if g.opts.SuffixStart != 0 {
							g.pushWithSuffix(b, &sc.rawTrack.lexer, &sc.rawTrack.fieldLex)
						} else {
							g.pushAlternatives(b, &sc.rawTrack.lexer, &sc.rawTrack.fieldLex)
						}
					} else {
						if sc.rawTrack.fieldLex.mode != FieldIdentity {
							sc.rawTrack.fieldLex.push(b, uint32(i), &sc.rawTrack.lexer, sc.rawTrack.grammar)
						}
						if sc.rawTrack.fieldLex.profile != 0 && sc.rawTrack.fieldLex.state == fieldPrefix {
							sc.rawTrack.grammar.profile.push(b)
						}
						if sc.rawTrack.fieldLex.only == 0 || sc.rawTrack.fieldLex.state == fieldPrefix {
							sc.rawTrack.lexer.push(b, uint32(i), sc.rawTrack.grammar)
						}
					}
				}
				if sc.rawTrack.layout.limit != 0 {
					sc.rawTrack.layout.push(i, b)
				}
				if sc.content.enabled != 0 {
					sc.content.push(b)
				}
				if opts.EnableSyntaxWindow {
					lv.syntax.push(i, b)
				}
			}

			// 1. Optional online morphology, UTF-8 DFA, roles, and bracket/quote state
			if collectMorph {
				freq[b]++
				sc.Stats.RawByteMask[b>>6] |= uint64(1) << (b & 63)
				if roleLUT != nil {
					if z != nil && z.active {
						z.role(lv, i, int(roleLUT[b]))
					} else {
						lv.observeRole(&sc.Stats, i, int(roleLUT[b]))
					}
				}
				lv.observeAdjacent(data, i, b)
				if b >= 0x80 || lv.utf8State != 0 {
					if b >= 0x80 {
						lv.longestASCII = max(lv.longestASCII, i-lv.asciiStart)
						lv.asciiStart = i + 1
					}
					lv.utf8State = stepUTF8State(lv.utf8State, b)
				}
				if x := sc.printable; x != nil && !x.raw.invalid {
					x.raw.Push(b)
				}
				if x := sc.mapped; x != nil && i < p.viewTerms.mapped.limit {
					x.raw.push(b, lv.utf8State)
				}
				mb := morphByteLUT[b]
				if mb <= 2 {
					lv.observeCase(mb)
				} else {
					lv.prevCase = 0
					switch mb {
					case 3: // '('
						lv.roundDepth++
						if lv.roundDepth > lv.rawMaxNest {
							lv.rawMaxNest = lv.roundDepth
						}
						sc.curBracketDepth++
					case 4: // ')'
						if lv.roundDepth > 0 {
							lv.roundDepth--
						} else {
							lv.bracketImb++
						}
						if sc.curBracketDepth > 0 {
							sc.curBracketDepth--
						}
					case 5: // '['
						lv.sqDepth++
						if lv.sqDepth > lv.rawMaxNest {
							lv.rawMaxNest = lv.sqDepth
						}
						sc.curBracketDepth++
					case 6: // ']'
						if lv.sqDepth > 0 {
							lv.sqDepth--
						} else {
							lv.bracketImb++
						}
						if sc.curBracketDepth > 0 {
							sc.curBracketDepth--
						}
					case 7: // '{'
						lv.curlyDepth++
						if lv.curlyDepth > lv.rawMaxNest {
							lv.rawMaxNest = lv.curlyDepth
						}
						sc.curBracketDepth++
					case 8: // '}'
						if lv.curlyDepth > 0 {
							lv.curlyDepth--
						} else {
							lv.bracketImb++
						}
						if sc.curBracketDepth > 0 {
							sc.curBracketDepth--
						}
					case 9: // '\'', '"', '`'
						if sc.curQuoteByte == 0 {
							sc.curQuoteByte = b
						} else if sc.curQuoteByte == b {
							sc.curQuoteByte = 0
						}
					}
				}
			} else if needQuoteBracket {
				sc.updateQuoteBracket(b)
			}

			// 2. Online 24-B sliding window entropy
			if i == lv.nextWinEnd {
				if z != nil && z.active && z.nwindows == len(z.windows) {
					sc.cancelZeroSignal()
				}
				if z != nil && z.active {
					z.window((*[24]byte)(data[i-23:i+1]), &sc.win24Freq)
				} else {
					h := computeWin24EntropyBuf(data[i-23:i+1], &sc.win24Freq)
					if sc.content.enabled != 0 {
						sc.content.window(h)
					}
					sc.Stats.observeWindowEntropy(h)
				}
				lv.nextWinEnd += winStep
			}

			// 3. Online 12-d raw N-gram sketch
			if collectSketch {
				if batchSketch {
					sketchBytes[buffered] = b
					buffered++
					if buffered == len(sketchBytes) {
						sc.pushRawSketchBatch(sketchBytes[:])
						buffered = 0
					}
				} else if sc.rawSketchKeys != nil {
					sc.rawSketch.saveKey(sc.rawSketchKeys, b, sc.packedRawKeys)
				} else {
					sc.rawSketch.push(b)
				}
			}

			// 4. Causal TrackRaw tries + AC + Glushkov + Product/Parallel DFAs + TrackStates
			preDFAMask := sc.rawTrack.activeDFAMask
			sc.rawTrack.dfaStartedMask = 0
			preSubMask := sc.rawTrack.activeSubMask
			if sc.rawTrack.hasPendingTrim && !trimWSLUT[b] {
				sc.rawTrack.clearPendingTrim()
			}

			if sc.rawTrack.curMachine != curMach {
				curMach = sc.rawTrack.curMachine
				cm = &p.machines[curMach]
				live = sc.rawTrack.livePrefix()
			}
			trieHandled := false
			if live || ((b == '\n' || b == '\r') && ((cm.solStrictTrie.trackMask|cm.solIndentTrie.trackMask)&uint8(TrackMaskRaw)) != 0) {
				if jOp, jTgt, hold := p.stepTrackTries(sc, &sc.rawTrack, TrackRaw, data, data, cm, i, b); jOp != jmpNone {
					applyMachineJump(&sc.rawTrack, jOp, jTgt, len(p.machines))
					if hold {
						p.stepTrackByteSlow(sc, &sc.rawTrack, TrackRaw, data, data, i, 1)
					}
					trieHandled = true
				}
				live = sc.rawTrack.livePrefix()
			}

			if !trieHandled {
				if cm.onAnyByte == nil && len(sc.rawTrack.runners) == 0 {
					if !cm.mayStart(b, data, i) {
						var hasOut bool
						if !cm.ac.use32 {
							nxt := cm.ac.trans16[sc.rawTrack.acState*cm.ac.stride+int(cm.ac.alphaMap[b])]
							sc.rawTrack.acState = int(nxt & 0x7fff)
							hasOut = nxt >= 0x8000
						} else {
							nxt := cm.ac.trans32[sc.rawTrack.acState*cm.ac.stride+int(cm.ac.alphaMap[b])]
							sc.rawTrack.acState = int(nxt & 0x7fffffff)
							hasOut = nxt >= 0x80000000
						}
						if hasOut {
							var postZW uint8
							var hasPostZW bool
							if p.fireACOutputs(sc, &sc.rawTrack, TrackRaw, data, data, cm, i, &postZW, &hasPostZW) {
								p.stepTrackByteSlow(sc, &sc.rawTrack, TrackRaw, data, data, i, 1)
							}
						}
					} else {
						p.stepTrackByteSlow(sc, &sc.rawTrack, TrackRaw, data, data, i, 0)
					}
				} else {
					p.stepTrackByteSlow(sc, &sc.rawTrack, TrackRaw, data, data, i, 0)
				}
			}

			if sc.variants != nil {
				sc.variants.raw.after(b, sc.rawTrack.acState)
			}
			if z := sc.scopes; z != nil {
				if z.raw.activation != nil {
					z.raw.activation.step(b, i, sc)
				}
				if z.raw.fold.live {
					z.raw.step(b, UnitLiteral)
				}
				if z.raw.needs(b, sc.rawTrack.acState, i) {
					z.raw.push(b, sc.rawTrack.acState, i)
				}
			}
			if sc.reduction.active {
				sc.reduction.consume(b, i, sc.scopes)
			}
			if sc.envelopes != nil && sc.envelopes.raw.active {
				sc.envelopes.raw.push(b, sc.rawTrack.acState)
			}
			// After anchored products die, a single pure transition is
			// common. Effectful transitions still commit through stepTrackExtras.
			pm := sc.rawTrack.activeProdMask
			if pm != 0 && pm&(pm-1) == 0 && preDFAMask|preSubMask == 0 {
				pi := bits.TrailingZeros64(pm)
				prod := &p.prodDFAs[pi]
				ps := sc.rawTrack.prodStates[pi]
				v := prod.trans[int(ps)<<prod.alphaShift|int(prod.alphaMap[b])]
				if v>>31 == 0 {
					sc.rawTrack.prodStates[pi] = uint16(v)
					if uint16(v) == prod.deadState {
						sc.rawTrack.activeProdMask = 0
					}
					pm = 0
				}
			}
			if pm|preDFAMask|preSubMask != 0 {
				p.stepTrackExtras(sc, &sc.rawTrack, TrackRaw, data, data, i, b, preDFAMask, preSubMask)
			}

			// 4b. Track Base64/priority-prefix after stepTrackByte so code-fence provenance reflects any opening fence at i
			if opts.EnableBase64Peek && !lv.noB64 && i < decLimit {
				bt := &sc.b64State
				if bt.pfxActive || bt.pfxPos != 0 || bt.curPad != 0 || b64BodyLUT[b] != (bt.curStart >= 0) ||
					(bt.pfxLen == 3 && b == bt.pfx[0] && decLimit-i > 2 && data[i+1] == bt.pfx[1] && data[i+2] == bt.pfx[2]) {
					sc.b64State.step(b, i, (sc.rawTrack.ctx&CtxCodeFenceMask) != 0)
				}
			}

			// 5. Inline multi-layer streaming decoding + TrackDecoded with 384B lookahead lag
			if opts.EnableInlineDecode && !lv.noDecode && i < decLimit {
				var normOut int
				if useC99 {
					normOut = p.stepC99DecoderByte(sc, data, i, collectSketch, &lv.decSketchCur)
				} else {
					if !sc.sd.forked {
						if escapeCandLUT[b] {
							sc.sd.stepRawByte(data, i, sc.normBuf, sc.normRawFrom, sc.normRawTo, &sc.Stats)
						} else if b == ' ' {
							sc.sd.seenSpace = true
						} else if b == '+' {
							sc.sd.seenPlus = true
						}
					} else {
						sc.sd.stepRawByte(data, i, sc.normBuf, sc.normRawFrom, sc.normRawTo, &sc.Stats)
					}
					normOut = sc.sd.normOut
					if normOut-lv.decSketchCur >= 128 {
						if collectSketch {
							if !lv.decSketchReady {
								sc.decSketch.reset()
								lv.decSketchReady = true
							}
							sc.decSketch.pushSlice(sc.normBuf[lv.decSketchCur:normOut])
						}
						lv.decSketchCur = normOut
					}
				}
				if lv.decTrackCur < normOut-decLookaheadLag {
					sc.Stats.HasDecoded = true
					sc.statsDirtyNorm = true
					if !lv.decTrackReady {
						sc.decTrackClean = false
						sc.decTrack.start(p, TrackDecoded, initCtx, opts, lv)
						lv.decTrackReady = true
					}
					normView := sc.normBuf[:normOut]
					lv.decTrackCur = p.stepTrackSlice(sc, sc.decTrack.trackRuntime, TrackDecoded, data, normView, lv.decTrackCur, normOut-decLookaheadLag)
				}
			}
		}
		if buffered != 0 {
			sc.pushRawSketchBatch(sketchBytes[:buffered])
		}
	}

}

func (p *Program) sealRawViews(sc *Scratch, n int) {
	if sc.references != nil {
		sc.references.raw.finish()
	}
	if sc.envelopes != nil {
		sc.envelopes.raw.finish()
	}
	if sc.escaped.active {
		sc.escaped.seal(&p.machines[0].ac)
	}
	if z := sc.followers; z != nil && z.plan != nil {
		z.finish(&p.machines[0].ac, &sc.percentTerms)
	}
	if sc.variants != nil {
		sc.variants.raw.finish()
	}
	sc.percentTerms.sealed = sc.percentTerms.active
	if u := sc.scopes; u != nil {
		u.raw.finish(n)
		if sc.escaped.scope != nil {
			u.escaped.finish(sc.escaped.prefix + sc.escaped.emitted)
		}
		if sc.percentTerms.scope != nil {
			u.percent.finish(sc.percentTerms.prefix + sc.percentTerms.emitted)
		}
	}
	if col := sc.percentTerms.literal; col != nil {
		col.finish()
	}
	if col := sc.percentTerms.reference; col != nil {
		col.finish()
	}
	if sc.references != nil && sc.references.raw.fixed == nil {
		sc.percentTerms.joinPercent(sc.references.raw.detail)
	}
}

// sealRaw is called once per committed lane, after its last transition.
func (p *Program) sealRaw(data []byte, initCtx ContextFlag, opts *StreamOptions, sc *Scratch, lv *scanLoopVars) {
	n := lv.n
	collectSketch := opts.EnableSketch12
	if !lv.closedNative {
		p.sealRawViews(sc, n)
	}
	sc.Stats.RawTrim = lv.rawTrimAcc.finish(n)
	if n >= 256 {
		sc.Stats.RawTrim.LeadIdent64 = hasLeadIdent64(data)
	}
	sc.Stats.RawMaxWSRun = lv.rawTrimAcc.maxWSRun
	sc.Stats.RawIndentedLines = lv.rawTrimAcc.indentedLines
	if sc.content.enabled != 0 {
		sc.content.finishWord()
	}
	if opts.EnableSyntaxWindow {
		sc.Stats.SyntaxWindow = lv.syntax.finish(n)
	}

	if WorkEnabled {
		sc.work.record(WorkCursor, ViewRaw, 0, n, opts.MaxDecodeBytes)
	}
	// EOF finalization: sparse morphology reduction over non-zero RawByteMask buckets + RawTrack
	if lv.collectMorph {
		if z := sc.activeZero(); z != nil {
			z.histogram = true
			z.rawSummary(sc)
		} else {
			sc.finishHistogram(n)
		}
		sc.Stats.RepeatAdj = lv.repeatAdj
		sc.Stats.PeriodicAdj = lv.periodicAdj
		sc.Stats.TokenSwitches = lv.tokenSwitches
		sc.Stats.CaseFlips = lv.caseFlips
		sc.Stats.AlphaAdj = lv.alphaAdj
		sc.Stats.RawMaxBracketNest = lv.rawMaxNest
		sc.Stats.ValidUTF8 = lv.utf8State == 0
		sc.longestASCII = max(lv.longestASCII, n-lv.asciiStart)
		if sc.content.enabled != 0 && !sc.Stats.ValidUTF8 {
			c := &sc.content
			c.NonASCII, c.LatinExtended, c.Han, c.MaxHan = 0, 0, 0, 0
			c.WidePunctuation = 0
			c.SentenceMarks = sc.rawFreq['.'] + sc.rawFreq['!'] + sc.rawFreq['?']
		}
		sc.Stats.RawBracketImb = lv.bracketImb + lv.roundDepth + lv.sqDepth + lv.curlyDepth
		sc.Stats.LexUnclosedQuote = (sc.Stats.QuotesSingle&1) == 1 || (sc.Stats.QuotesDouble&1) == 1 || (sc.Stats.QuotesTick&1) == 1
		sc.Stats.LexBracketImb = sc.Stats.RawBracketImb
	}
	sc.parkWindow()
	if collectSketch && sc.rawSketchKeys == nil && sc.actionSketchByteRef == 0 && !sc.preferNormSketch && sc.spectrumPending&specWantSketch == 0 {
		if z := sc.activeZero(); z != nil {
			z.rawSketch = true
		} else {
			sc.rawSketch.finish(&sc.Stats.RawSketch12)
		}
	}
	if opts.EnableInlineDecode && !lv.noDecode && lv.useC99 {
		p.syncC99DecodeCounters(sc)
	}
	p.finalizeTrackEOF(sc, &sc.rawTrack, TrackRaw, data, data)
	if p.numChains > DirtyChainWords*64 || sc.rawTrack.dirtyChainMask != [DirtyChainWords]uint64{} {
		var rawMaskPtr *[4]uint64
		if lv.collectMorph {
			rawMaskPtr = &sc.Stats.RawByteMask
		}
		p.finishTrackEnclosures(&sc.rawTrack, data, rawMaskPtr)
	}
	sc.Stats.HasFences = sc.rawTrack.totalFenceToggles > 0 ||
		(initCtx&CtxCodeFenceMask) != 0 ||
		(sc.rawTrack.ctx&CtxCodeFenceMask) != 0

	if !sc.cgoNarrowDone && n >= 4 && n <= 65536 &&
		((!lv.collectMorph && (opts.NarrowingText != nil || opts.NarrowingMask != nil)) ||
			(lv.collectMorph && mayHaveNarrowingCandidate(sc.Stats.RawByteMask))) {
		collectNarrowingFacts(data, opts, &sc.Stats.Narrowing, &sc.narrowWinBuf, &sc.narrowHiBuf)
		sc.rawTrack.narrowDirty = true
	}

	// Drain remaining inline decoder stages & execute TrackDecoded through NormLen
	if opts.EnableInlineDecode && !lv.noDecode {
		if lv.useC99 {
			p.finishC99Decoder(sc, collectSketch, &lv.decSketchCur, &lv.decSketchReady)
		} else {
			sc.sd.finish(sc.normBuf, sc.normRawFrom, sc.normRawTo, &sc.Stats)
		}
		if lv.decLimit < n {
			zCur := sc.activeZero()
			rawHasPctOrBS := (sc.Stats.RawByteMask[0]&(uint64(1)<<'%')) != 0 ||
				(sc.Stats.RawByteMask[1]&(uint64(1)<<('\\'-64))) != 0 ||
				(zCur != nil && zCur.hasPctOrBS) ||
				(!lv.collectMorph && true)
			if rawHasPctOrBS {
				sc.Stats.RawDecodeFlags |= scanDecodeFlagsRange(data, max(0, lv.decLimit-5))
			}
		}
	}
	if opts.EnableInlineDecode && !lv.noDecode {
		// A late edit can produce empty output. Commit the complete raw
		// fallback only after the decoder has drained its pending bytes.
		if sc.preferNormSketch && collectSketch && (!sc.Stats.HasDecoded || sc.Stats.NormLen == 0) {
			sc.rawSketch.finish(&sc.Stats.RawSketch12)
		}
		if sc.Stats.HasDecoded {
			sc.statsDirtyNorm = true
			if collectSketch && (lv.decSketchCur != 0 || !sc.saveNormalizedKeys(sc.Stats.NormLen)) {
				if lv.decSketchCur == 0 && !lv.decSketchReady && sc.spectrumPending&specWantSketch == 0 && sc.activeZero() == nil && sc.Stats.NormLen >= 32 {
					if sketchBytesBinsNative(sc.normBuf[:sc.Stats.NormLen], &sc.Stats.NormSketch12) {
						normalizeSketch(&sc.Stats.NormSketch12, sc.Stats.NormSketch12)
						sc.statsDirtyNormSketch = true
						goto decSketchDone
					}
				}
				if !lv.decSketchReady {
					sc.decSketch.reset()
					lv.decSketchReady = true
				}
				sc.decSketch.pushSlice(sc.normBuf[lv.decSketchCur:sc.Stats.NormLen])
				if sc.spectrumPending&specWantSketch == 0 {
					if z := sc.activeZero(); z != nil {
						z.normSketch = true
					} else {
						sc.decSketch.finish(&sc.Stats.NormSketch12)
					}
					sc.statsDirtyNormSketch = true
				}
			}
		decSketchDone:
			if !lv.decTrackReady {
				sc.decTrackClean = false
				sc.decTrackPristine = false
				sc.decTrack.start(p, TrackDecoded, initCtx, opts, lv)
				lv.decTrackReady = true
			}
		}
	}
	if lv.enableMorpheme && !sc.morphemeDirty {
		scanMorphemeDualProgGo(p.morphProg, &sc.Morpheme, data, sc.NormBytes(), &sc.Stats)
		sc.morphemeDirty = true
	}
	if WorkEnabled && sc.Stats.HasDecoded {
		sc.work.record(WorkDerived, ViewDecoded, 0, sc.Stats.NormLen, opts.MaxDecodeBytes)
	}
}

func (p *Program) prepareB64Stage(data []byte, opts *StreamOptions, sc *Scratch, lv *scanLoopVars) {
	bt := &sc.b64State
	lim := min(len(data), lv.decLimit)
	pfx := bt.pfxMatched || (bt.pfxActive && bt.pfxEnd-bt.pfxStart >= 12)
	b64Run := bt.bestTo-bt.bestFrom >= 16 || (bt.curStart >= 0 && lim-bt.curStart >= 16)
	if pfx || b64Run {
		allB64Fenced := bt.finish(data, lv.decLimit, &sc.b64Buf, &sc.Stats, lv.collectMorph)
		if sc.Stats.B64Len > 0 {
			sc.b64Track.start(p, TrackBase64, 0, opts, lv)
			if allB64Fenced {
				sc.b64Track.ctx = CtxMarkdownFence
			} else {
				sc.b64Track.ctx = 0
			}
			b64Slice := sc.b64Buf[:sc.Stats.B64Len]
			if opts.EnableSketch12 {
				if sc.spectrumPending&specWantB64Sketch == 0 && len(b64Slice) >= 32 {
					if sketchBytesBinsNative(b64Slice, &sc.Stats.B64Sketch12) {
						normalizeSketch(&sc.Stats.B64Sketch12, sc.Stats.B64Sketch12)
						sc.statsDirtyB64Sketch = true
						return
					}
				}
				sc.b64Sketch.reset()
				sc.b64Sketch.pushSlice(b64Slice)
				if sc.spectrumPending&specWantB64Sketch == 0 {
					sc.b64Sketch.finish(&sc.Stats.B64Sketch12)
					sc.statsDirtyB64Sketch = true
				}
			}
		}
	}
}

func (p *Program) finishDecodedAndB64Stage(data []byte, initCtx ContextFlag, opts *StreamOptions, sc *Scratch, lv *scanLoopVars) {
	if opts.EnableInlineDecode && !lv.noDecode && sc.Stats.HasDecoded {
		normView := sc.normBuf[:sc.Stats.NormLen]
		if lv.decTrackCur < len(normView) {
			lv.decTrackCur = p.stepTrackSlice(sc, sc.decTrack.trackRuntime, TrackDecoded, data, normView, lv.decTrackCur, sc.Stats.NormLen)
		}
		if sc.decTrack.lexer.limit != 0 {
			sc.decTrack.grammar.finish(&sc.decTrack.lexer, uint64(len(normView)), lv.decLimit < lv.n)
		}
		if sc.references != nil {
			sc.references.decoded.finish()
		}
		if sc.variants != nil && len(normView) > 0 {
			sc.variants.decoded.finish()
		}
		if sc.envelopes != nil {
			sc.envelopes.decoded.finish()
		}
		if u := sc.scopes; u != nil {
			u.norm.finish(lv.decTrackCur)
			if u.norm.activation != nil {
				u.norm.activation.join(sc)
			}
		}
		p.finalizeTrackEOF(sc, sc.decTrack.trackRuntime, TrackDecoded, data, normView)
		if p.numChains > DirtyChainWords*64 || sc.decTrack.dirtyChainMask != [DirtyChainWords]uint64{} {
			var normMaskPtr, rawMaskPtr *[4]uint64
			if lv.collectMorph {
				normMaskPtr = &sc.Stats.NormByteMask
				rawMaskPtr = &sc.Stats.RawByteMask
			}
			p.finishTrackEnclosures(sc.decTrack.trackRuntime, normView, normMaskPtr)
			p.finishDecodedRawEnclosures(sc, data, rawMaskPtr)
		}
		if sc.decTrack.totalFenceToggles > 0 || (sc.decTrack.ctx&CtxCodeFenceMask) != 0 {
			sc.Stats.HasFences = true
		}
	}
	if p.subPostDecodeEOFMask != 0 {
		p.finalizePostDecodeEOF(sc, data)
	}

	// Finalize Base64/priority-prefix extraction & execute TrackBase64 + B64Sketch12
	if opts.EnableBase64Peek && !lv.noB64 {
		// The arena resolves the candidate before scheduling derived tracks.
		// An empty selection is final too. Only a standalone scan owns it here.
		if !lv.batchStarted {
			p.prepareB64Stage(data, opts, sc, lv)
		}
		if sc.Stats.B64Len > 0 {
			b64Slice := sc.b64Buf[:sc.Stats.B64Len]
			if lv.b64TrackCur < len(b64Slice) {
				lv.b64TrackCur = p.stepTrackSlice(sc, sc.b64Track.trackRuntime, TrackBase64, data, b64Slice, lv.b64TrackCur, len(b64Slice))
			}
			if sc.b64Track.lexer.limit != 0 {
				partial := lv.decLimit < lv.n || sc.b64State.bestCut || len(b64Slice) == len(sc.b64Buf)
				sc.b64Track.grammar.finish(&sc.b64Track.lexer, uint64(len(b64Slice)), partial)
			}
			p.finalizeTrackEOF(sc, sc.b64Track.trackRuntime, TrackBase64, data, b64Slice)
		}
	}

	if !opts.SkipLegacyMaterialize {
		p.materializeLegacyOutputs(sc)
	}
	if sc.positions.spec.short != nil {
		// No consumer needs comparison bytes after both columns close.
		sc.positions.equal = [8]byte{}
	}
}

func (p *Program) finishAndTailScanStream(data []byte, startI int, initCtx ContextFlag, opts *StreamOptions, sc *Scratch, lv *scanLoopVars) {
	p.finishRawAndDecodeStage(data, startI, initCtx, opts, sc, lv)
	p.finishDecodedAndB64Stage(data, initCtx, opts, sc, lv)
}

// finalizePostDecodeEOF runs EOFOnly TrackRaw sub-machines marked PostDecodeEOF
// after inline decoding and TrackDecoded finalization have completed.
// Returns true when no sub-machine OnEOF executed (track remains clean).
func (p *Program) finalizePostDecodeEOF(sc *Scratch, raw []byte) bool {
	if p.subPostDecodeEOFMask == 0 {
		return true
	}
	tr := &sc.rawTrack
	sm := (tr.subEnteredMask & p.subPostDecodeEOFMask) &^ p.subNoEOFMask &^ (sc.roleSkipSubs & p.subEOFOnlyMask)
	if sc.regionLane && sc.lazyEOFSubs != 0 {
		lazy := sm & sc.lazyEOFSubs
		tr.lazyEOFPending |= lazy
		sm &^= lazy
	}
	if sm == 0 {
		return true
	}
	n := len(raw)
	if sm&p.subEOFGuardMask != 0 {
		sm = p.filterGuardedSubs(sc, tr, TrackRaw, raw, n, sm)
	}
	if sm == 0 {
		return true
	}
	sc.actx = ActionCtx{
		sc:        sc,
		tr:        tr,
		trackKind: TrackRaw,
		raw:       raw,
		trackBuf:  raw,
		curByte:   0,
		mFrom:     n,
		mTo:       n,
		rawFrom:   n,
		rawTo:     n,
	}
	if (sc.regionLane || sc.filterEOF) && p.regionEOF != nil {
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

func (sc *Scratch) updateQuoteBracket(b byte) {
	if mb := morphByteLUT[b]; mb >= 3 {
		switch mb {
		case 9:
			if sc.curQuoteByte == 0 {
				sc.curQuoteByte = b
			} else if sc.curQuoteByte == b {
				sc.curQuoteByte = 0
			}
		case 3, 5, 7:
			sc.curBracketDepth++
		case 4, 6, 8:
			if sc.curBracketDepth > 0 {
				sc.curBracketDepth--
			}
		}
	}
}

// A single AC-triggered machine can run its DFA directly over raw input.
// This also handles guards, chains and callbacks by using the same
// output dispatcher as the general loop. Do not bypass a pending
// suffix, an anchored trie or an independent runner starter.
func (p *Program) rawACMachine(opts StreamOptions) bool {
	if opts.Trailing != nil || p.viewTerms.scopes != nil || len(p.viewTerms.bindings) != 0 || p.reference != nil || p.viewTerms.envelope != nil {
		return false
	}
	if len(p.machines) != 1 || p.numSubMachines != 0 || p.numParallelDFAs != 0 ||
		opts.EnableInlineDecode || opts.EnableBase64Peek || opts.CollectMorphology || opts.EnableMorpheme ||
		opts.EnableSketch12 || opts.EnableWindowEntropy || opts.EnableSyntaxWindow || opts.ContentMinBytes > 0 || opts.CollectRawLayout {
		return false
	}
	m := &p.machines[0]
	return !m.ac.use32 && m.onAnyByte == nil && m.starterMask == [4]uint64{} && !m.hasTrimSuffixes &&
		!m.rawSOITrie.enabled && !m.trimSOITrie.enabled && !m.solIndentTrie.enabled && !m.solStrictTrie.enabled
}

func (p *Program) scanRawAC(data []byte, sc *Scratch, lv *scanLoopVars) {
	m, tr := &p.machines[0], &sc.rawTrack
	ac := &m.ac
	trans, stride := ac.trans16, ac.stride
	startI := 0
	if lv.useC99 && len(data) >= 256 {
		startI = p.rawPrefix(data, sc, lv)
	}
	state := tr.acState
	pairs := p.rawPairs
	for i := startI; i < len(data); i++ {
		b := data[i]
		if len(tr.runners) == 0 {
			// Past the first transition, the preceding byte alone identifies
			// the state as long as each successive pair passes the filter.
			next := trans[state*stride+int(ac.alphaMap[b])]
			if next < 0x8000 && pairs.bit[b] != 1 {
				state = int(next)
				lv.rawTrimAcc.step(i, b)
				if next == pairs.root[b] {
					start := i
					for i+1 < len(data) && pairs.mask[b]&pairs.bit[data[i+1]] == 0 {
						i++
						b = data[i]
					}
					if i > start {
						state = int(pairs.root[b])
						lv.rawTrimAcc.lastNonWS = i
						lv.rawTrimAcc.lastByte = b
						lv.rawTrimAcc.curWSRun = 0
						if lv.rawTrimAcc.lineState == 1 {
							lv.rawTrimAcc.indentedLines++
						}
						lv.rawTrimAcc.lineState = 2
					}
				}
				continue
			}
		}
		lv.rawTrimAcc.step(i, b)
		if lv.needQB {
			sc.updateQuoteBracket(b)
		}
		if len(tr.runners) != 0 {
			tr.acState = state
			p.stepTrackByteSlow(sc, tr, TrackRaw, data, data, i, 0)
			state = tr.acState
			continue
		}
		next := trans[state*stride+int(ac.alphaMap[b])]
		state = int(next & 0x7fff)
		if next >= 0x8000 {
			tr.acState = state
			var zw uint8
			var hasZW bool
			if p.fireACOutputs(sc, tr, TrackRaw, data, data, m, i, &zw, &hasZW) {
				p.stepTrackByteSlow(sc, tr, TrackRaw, data, data, i, 1)
			}
			state = tr.acState
		}
	}
	tr.acState = state
}

var errInvalidRoleLUT = errors.New("ragel: RoleLUT values must be in [0,5]")

// Role IDs index six histogram columns in both Go and native code.
// Check once before any lane starts, even for a table changed between calls.
func (opts *StreamOptions) validRoles() bool {
	lut := opts.RoleLUT
	if lut == nil || (!opts.CollectMorphology && opts.ContentMinBytes <= 0) {
		return true
	}
	// Values >=128 already have their high bit set. For the low seven
	// bits, adding 128-6 sets it exactly for values >=6, without carry
	// between bytes. Byte order does not affect this test.
	const high = 0x8080808080808080
	var bad uint64
	for i := 0; i < len(lut); i += 8 {
		v := binary.LittleEndian.Uint64(lut[i:])
		bad |= v | ((v &^ high) + 0x7a7a7a7a7a7a7a7a)
	}
	return bad&high == 0
}

// ScanStream executes the complete Ragel-style single-pass engine over data:
//   - Optional online byte morphology, UTF-8 validity, sliding window entropy, and 12-d N-gram sketches
//   - Causal TrackRaw pattern/chain/flag/slot/callback/sub-machine state transitions
//   - Optional lazy multi-layer inline decoding into TrackDecoded (with 384B lookahead lag)
//   - Optional Base64/priority-prefix extraction & EOF TrackBase64 execution
//
// Zero heap allocations when Scratch is reused and MaxDecodeBytes <= DefaultMaxDecodeBytes.
func (p *Program) ScanStream(data []byte, initCtx ContextFlag, opts StreamOptions, sc *Scratch) (ContextFlag, error) {
	if !opts.validRoles() {
		return initCtx, errInvalidRoleLUT
	}
	if sc != nil {
		sc.fieldRole = 0
		sc.roleSkipSubs = 0
		if opts.RoleSkipSubMachines != nil {
			sc.roleSkipSubs = opts.RoleSkipSubMachines[0]
		}
	}
	return p.scanStream(data, initCtx, opts, sc, regionAuto)
}

func isIdentEdgeByteFast(b byte) bool {
	lc := b | 32
	return (lc >= 'a' && lc <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func mayBeFastScalarO1(data []byte, policy FastScalarPolicy) bool {
	n := len(data)
	if policy == 0 {
		return false
	}
	if n == 0 {
		return policy&FastScalarEmpty != 0
	}
	if n > 64 {
		if policy&FastScalarHexDigest != 0 && n <= 4096 && isHexByteFast(data[0]) && isHexByteFast(data[n-1]) {
			return true
		}
		if policy&FastScalarQuotedHex != 0 && n <= 96 && data[n-1] == '"' && (data[0] == '"' || data[0] == 'W') {
			return true
		}
		return false
	}
	b0, bn := data[0], data[n-1]
	if n == 1 && b0 == '/' && policy&FastScalarSlash != 0 {
		return true
	}
	if policy&FastScalarBoolNull != 0 {
		if (n == 4 && ((b0 == 't' && bn == 'e') || (b0 == 'n' && bn == 'l'))) ||
			(n == 5 && b0 == 'f' && bn == 'e') {
			return true
		}
	}
	if policy&(FastScalarUnsignedInt|FastScalarSignedInt|FastScalarDecimal) != 0 && n <= 24 {
		if (b0 >= '0' && b0 <= '9' || (b0 == '-' && n >= 2)) && (bn >= '0' && bn <= '9') {
			return true
		}
	}
	if policy&FastScalarUUID != 0 && n == 36 && data[8] == '-' && data[23] == '-' {
		return true
	}
	if policy&FastScalarHexDigest != 0 && n >= 8 && isHexByteFast(b0) && isHexByteFast(bn) {
		return true
	}
	if policy&FastScalarDateTime != 0 && n >= 19 && n <= 35 &&
		((b0 >= '0' && b0 <= '9' && data[4] == '-') || (n == 29 && data[3] == ',' && data[26] == 'G')) {
		return true
	}
	if policy&FastScalarQuotedHex != 0 && n >= 4 && bn == '"' && (b0 == '"' || b0 == 'W') {
		return true
	}
	if policy&FastScalarIdent != 0 && n <= 64 && isIdentEdgeByteFast(b0) && isIdentEdgeByteFast(bn) {
		return true
	}
	return false
}

func isHexByteFast(c byte) bool {
	if c >= '0' && c <= '9' {
		return true
	}
	lc := c | 32
	return lc >= 'a' && lc <= 'f'
}

func isFastDateTimeGo(data []byte) bool {
	n := len(data)
	if n >= 19 && n <= 35 && data[4] == '-' && data[7] == '-' &&
		(data[10] == 'T' || data[10] == 't' || data[10] == ' ') &&
		data[13] == ':' && data[16] == ':' {
		for _, idx := range [...]int{0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18} {
			if data[idx] < '0' || data[idx] > '9' {
				return false
			}
		}
		i := 19
		if i < n && data[i] == '.' {
			i++
			d0 := i
			for i < n && data[i] >= '0' && data[i] <= '9' {
				i++
			}
			if i == d0 || i-d0 > 9 {
				return false
			}
		}
		if i == n {
			return true
		}
		if data[i] == 'Z' || data[i] == 'z' {
			return i+1 == n
		}
		if data[i] == '+' || data[i] == '-' {
			i++
			if i+2 <= n && data[i] >= '0' && data[i] <= '9' && data[i+1] >= '0' && data[i+1] <= '9' {
				i += 2
				if i < n && data[i] == ':' {
					i++
				}
				return i+2 == n && data[i] >= '0' && data[i] <= '9' && data[i+1] >= '0' && data[i+1] <= '9'
			}
		}
		return false
	}
	if n == 29 && data[3] == ',' && data[4] == ' ' && data[7] == ' ' && data[11] == ' ' &&
		data[16] == ' ' && data[19] == ':' && data[22] == ':' && data[25] == ' ' &&
		data[26] == 'G' && data[27] == 'M' && data[28] == 'T' {
		for _, idx := range [...]int{0, 1, 2, 8, 9, 10} {
			lc := data[idx] | 32
			if lc < 'a' || lc > 'z' {
				return false
			}
		}
		for _, idx := range [...]int{5, 6, 12, 13, 14, 15, 17, 18, 20, 21, 23, 24} {
			if data[idx] < '0' || data[idx] > '9' {
				return false
			}
		}
		return true
	}
	return false
}

func hasPrefix4VetoGo(data []byte, p4Veto *[4]uint32) bool {
	if p4Veto == nil || len(data) < 4 {
		return false
	}
	p4 := uint32(data[0]|32) | (uint32(data[1]|32) << 8) | (uint32(data[2]|32) << 16) | (uint32(data[3]|32) << 24)
	for _, v := range p4Veto {
		if v == 0 {
			break
		}
		if p4 == v {
			return true
		}
	}
	return false
}

func isFastQuotedHexGo(data []byte) bool {
	n := len(data)
	if n < 4 || n > 96 || data[n-1] != '"' {
		return false
	}
	start := 1
	if data[0] == 'W' {
		if n < 6 || data[1] != '/' || data[2] != '"' {
			return false
		}
		start = 3
	} else if data[0] != '"' {
		return false
	}
	end := n - 1
	if end-start < 2 {
		return false
	}
	for i := start; i < end; i++ {
		c := data[i]
		if (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		lc := c | 32
		if lc < 'a' || lc > 'f' {
			return false
		}
	}
	return true
}

func tryFastScalarGo(data []byte, policy FastScalarPolicy, veto *[8][2]uint64, p4Veto *[4]uint32) ScalarClass {
	if policy == 0 {
		return ScalarNone
	}
	n := len(data)
	if n == 0 {
		if policy&FastScalarEmpty != 0 {
			return ScalarEmpty
		}
		return ScalarNone
	}
	if n > 64 {
		if policy&FastScalarHexDigest != 0 && n <= 4096 && !hasPrefix4VetoGo(data, p4Veto) {
			hasDigit := false
			for i := 0; i < n; i++ {
				c := data[i]
				if c >= '0' && c <= '9' {
					hasDigit = true
					continue
				}
				lc := c | 32
				if lc < 'a' || lc > 'f' {
					hasDigit = false
					break
				}
			}
			if hasDigit {
				return ScalarHexDigest
			}
		}
		if policy&FastScalarQuotedHex != 0 && isFastQuotedHexGo(data) {
			return ScalarQuotedHex
		}
		return ScalarNone
	}
	b0 := data[0]
	if n == 1 && b0 == '/' && policy&FastScalarSlash != 0 {
		return ScalarCleanSlash
	}
	if policy&FastScalarBoolNull != 0 {
		if n == 4 && ((b0 == 't' && data[1] == 'r' && data[2] == 'u' && data[3] == 'e') ||
			(b0 == 'n' && data[1] == 'u' && data[2] == 'l' && data[3] == 'l')) {
			return ScalarBooleanNull
		}
		if n == 5 && b0 == 'f' && data[1] == 'a' && data[2] == 'l' && data[3] == 's' && data[4] == 'e' {
			return ScalarBooleanNull
		}
	}
	if policy&(FastScalarUnsignedInt|FastScalarSignedInt|FastScalarDecimal) != 0 && n <= 24 {
		i := 0
		isNeg := false
		if b0 == '-' {
			if n >= 2 && policy&(FastScalarSignedInt|FastScalarDecimal) != 0 {
				isNeg = true
				i = 1
			} else {
				i = n + 1
			}
		}
		if i < n {
			dStart := i
			for i < n && data[i] >= '0' && data[i] <= '9' {
				i++
			}
			if i-dStart >= 1 {
				if i == n {
					if !isNeg && policy&FastScalarUnsignedInt != 0 {
						return ScalarInteger
					}
					if isNeg && policy&FastScalarSignedInt != 0 {
						return ScalarInteger
					}
				} else if data[i] == '.' && policy&FastScalarDecimal != 0 && n <= 20 {
					fStart := i + 1
					j := fStart
					for j < n && data[j] >= '0' && data[j] <= '9' {
						j++
					}
					frac := j - fStart
					if j == n && frac >= 1 && frac <= 8 {
						return ScalarDecimal
					}
				}
			}
		}
	}
	if policy&FastScalarUUID != 0 && n == 36 {
		if data[8] == '-' && data[13] == '-' && data[18] == '-' && data[23] == '-' &&
			!hasPrefix4VetoGo(data, p4Veto) {
			ok := true
			for i := 0; i < 36; i++ {
				if i == 8 || i == 13 || i == 18 || i == 23 {
					continue
				}
				c := data[i]
				lc := c | 32
				if !((c >= '0' && c <= '9') || (lc >= 'a' && lc <= 'f')) {
					ok = false
					break
				}
			}
			if ok {
				return ScalarUUID
			}
		}
	}
	if policy&FastScalarHexDigest != 0 && n >= 8 && !hasPrefix4VetoGo(data, p4Veto) {
		hexOK := true
		hasAlpha := false
		hasDigit := false
		for i := 0; i < n; i++ {
			c := data[i]
			if c >= '0' && c <= '9' {
				hasDigit = true
				continue
			}
			lc := c | 32
			if lc >= 'a' && lc <= 'f' {
				hasAlpha = true
				continue
			}
			hexOK = false
			break
		}
		if hexOK && hasDigit && (hasAlpha || n > 24) {
			return ScalarHexDigest
		}
	}
	if policy&FastScalarDateTime != 0 && isFastDateTimeGo(data) {
		return ScalarDateTime
	}
	if policy&FastScalarQuotedHex != 0 && isFastQuotedHexGo(data) {
		return ScalarQuotedHex
	}
	if policy&FastScalarIdent != 0 && n <= 64 && b0 != '.' && !hasPrefix4VetoGo(data, p4Veto) {
		var fold0, fold1 uint64
		var hasUnder, hasDot, prevDot bool
		identOK := true
		for i := 0; i < n; i++ {
			c := data[i]
			lc := c | 32
			if lc >= 'a' && lc <= 'z' {
				fold1 |= uint64(1) << (lc - 64)
				prevDot = false
			} else if (c >= '0' && c <= '9') || c == '-' {
				fold0 |= uint64(1) << c
				prevDot = false
			} else if c == '_' {
				fold1 |= uint64(1) << ('_' - 64)
				hasUnder = true
				prevDot = false
			} else if c == '.' {
				if prevDot || i+1 == n {
					identOK = false
					break
				}
				fold0 |= uint64(1) << '.'
				hasDot = true
				prevDot = true
			} else {
				identOK = false
				break
			}
		}
		if identOK {
			vetoed := false
			if veto != nil {
				for v := 0; v < len(veto); v++ {
					vm0, vm1 := veto[v][0], veto[v][1]
					if (vm0 | vm1) == 0 {
						break
					}
					if (fold0&vm0) == vm0 && (fold1&vm1) == vm1 {
						vetoed = true
						break
					}
				}
			}
			if !vetoed {
				if hasDot {
					return ScalarDottedIdent
				}
				if hasUnder {
					return ScalarSimpleIdent
				}
				return ScalarPlainIdent
			}
		}
	}
	return ScalarNone
}

func computeFastSyntaxWindowGo(data []byte, cls ScalarClass) SyntaxWindow {
	n := len(data)
	if n == 0 {
		return SyntaxWindow{}
	}
	if cls == ScalarBooleanNull || cls == ScalarHexDigest ||
		(cls == ScalarInteger && data[0] != '-') {
		return SyntaxWindow{Start: 0, End: min(n, 64)}
	}
	if cls == ScalarCleanSlash && n == 1 && data[0] == '/' {
		return SyntaxWindow{Start: 0, End: 1, Separators: 1, Punctuation: 1}
	}
	if n <= 64 {
		var x uint64
		for _, b := range data {
			x += syntaxWindowTable[b]
		}
		return SyntaxWindow{
			Start: 0, End: n,
			Quotes: uint8(x), Brackets: uint8(x >> 8), Escapes: uint8(x >> 16), Operators: uint8(x >> 24),
			Separators: uint8(x >> 32), Spaces: uint8(x >> 40), Controls: uint8(x >> 48), Punctuation: uint8(x >> 56),
		}
	}
	var a syntaxWindowAccum
	for i, b := range data {
		a.push(i, b)
	}
	return a.finish(n)
}

func (p *Program) scanStream(data []byte, initCtx ContextFlag, opts StreamOptions, sc *Scratch, mode regionMode) (ContextFlag, error) {
	return p.scanColumn(data, initCtx, opts, sc, mode, nil)
}

func (p *Program) scanColumn(data []byte, initCtx ContextFlag, opts StreamOptions, sc *Scratch, mode regionMode, column *flowActionReader) (ContextFlag, error) {
	if sc != nil && sc.fastPolicy != 0 {
		if cls := tryFastScalarGo(data, sc.fastPolicy, opts.FastIdentVetoMasks, opts.FastPrefix4Veto); cls != ScalarNone {
			sc.Stats.BytesTotal = len(data)
			sc.omitTrailing()
			sc.Stats.FastScalarCertified = true
			sc.Stats.ScalarClass = cls
			sc.Stats.ZeroSignalCertified = false
			if opts.EnableSyntaxWindow {
				sc.Stats.SyntaxWindow = computeFastSyntaxWindowGo(data, cls)
			}
			return initCtx, nil
		}
	}
	if p == nil || len(p.machines) == 0 {
		// The legacy database has no per-track chain events. Do not
		// expose a prior scan as the result of an unsupported operation.
		if sc != nil {
			sc.clearLayouts()
			sc.rawTrack.lexer.limit = 0
			sc.rawTrack.positions.reset(false)
			if sc.decTrack.trackRuntime != nil {
				sc.decTrack.positions.reset(false)
			}
			if sc.b64Track.trackRuntime != nil {
				sc.b64Track.positions.reset(false)
			}
		}
		// Fallback gracefully if Program fell back to p.db
		if p != nil && p.db != nil {
			sc.Stats = StreamStats{BytesTotal: len(data), ValidUTF8: true}
			sc.content.enabled = 0
			return p.ScanWithContext(data, initCtx, sc)
		}
		return initCtx, nil
	}

	var lv scanLoopVars
	if column != nil {
		k := p.laneKernel(&opts)
		// Closed native batches do not export per-symbol events.
		k.native = false
		p.prepareLane(data, initCtx, &opts, sc, &lv, false, mode, &k)
		lv.bound = column
	} else {
		p.prepareScanStream(data, initCtx, &opts, sc, &lv, false, mode)
	}
	if lv.n == 0 {
		if lv.enableMorpheme && !sc.morphemeDirty {
			scanMorphemeDualProgGo(p.morphProg, &sc.Morpheme, nil, nil, &sc.Stats)
			sc.morphemeDirty = true
		}
		p.finalizeTrackEOF(sc, &sc.rawTrack, TrackRaw, data, data)
		if p.subPostDecodeEOFMask != 0 {
			p.finalizePostDecodeEOF(sc, data)
		}
		if !opts.SkipLegacyMaterialize {
			p.materializeLegacyOutputs(sc)
		}
		return sc.rawTrack.ctx, nil
	}

	start := 0
	// The closed AC kernel can skip a whole run without publishing
	// individual symbols. A per-field consumer needs the shared cursor.
	if column == nil && p.rawACMachine(opts) && !sc.needsStreamCursor() && sc.rawTrack.lexer.limit == 0 && sc.activeZero() == nil {
		p.scanRawAC(data, sc, &lv)
		start = len(data)
	}
	p.finishAndTailScanStream(data, start, initCtx, &opts, sc, &lv)
	if z := sc.activeZero(); z != nil {
		z.complete(sc, &opts)
	}
	return sc.rawTrack.ctx, nil
}

// HasC99Fast reports whether the compiled C99 batch/stream kernel is active on p.
func (p *Program) HasC99Fast() bool {
	return p != nil && p.hasC99Fast()
}

// EnsureMorpheme populates sc.Morpheme on demand for the completed scan in sc over raw
// if it was deferred via StreamOptions.LazyMorpheme or PushNoMorpheme.
func (p *Program) EnsureMorpheme(sc *Scratch, raw []byte) {
	if p == nil || sc == nil || sc.morphemeDirty {
		return
	}
	if len(raw) > sc.Stats.BytesTotal {
		raw = raw[:sc.Stats.BytesTotal]
	}
	if WorkEnabled {
		sc.work.record(WorkLazyMorpheme, ViewRaw, 0, len(raw), 0)
		if sc.Stats.NormLen > 0 {
			sc.work.record(WorkLazyMorpheme, ViewDecoded, 0, sc.Stats.NormLen, 0)
		}
	}
	if p.hasC99Fast() && len(raw) <= 0x7fffffff && len(raw)+sc.Stats.NormLen >= max(512, c99MinBytes) {
		p.ensureMorphemeC99(sc, raw)
		return
	}
	scanMorphemeDualProgGo(p.morphProg, &sc.Morpheme, raw, sc.NormBytes(), &sc.Stats)
	sc.morphemeDirty = true
}

func (p *Program) ensureSubEOF(sc *Scratch, tr *trackRuntime, trackKind TrackKind, id SubMachineID, raw []byte) {
	if p == nil || sc == nil || tr == nil || int(id) >= len(tr.subs) || tr.subs[id] == nil {
		return
	}
	var trackBuf []byte
	switch trackKind {
	case TrackRaw:
		trackBuf = raw
	case TrackDecoded:
		if !sc.Stats.HasDecoded || sc.Stats.NormLen <= 0 || sc.Stats.NormLen > len(sc.normBuf) {
			return
		}
		trackBuf = sc.normBuf[:sc.Stats.NormLen]
	case TrackBase64:
		if sc.Stats.B64Len <= 0 || sc.Stats.B64Len > len(sc.b64Buf) {
			return
		}
		trackBuf = sc.b64Buf[:sc.Stats.B64Len]
	default:
		return
	}
	n := len(trackBuf)
	sc.actx = ActionCtx{
		sc:        sc,
		tr:        tr,
		trackKind: trackKind,
		raw:       raw,
		trackBuf:  trackBuf,
		curByte:   0,
		mFrom:     n,
		mTo:       n,
		rawFrom:   len(raw),
		rawTo:     len(raw),
	}
	bit := uint64(1) << id
	if sc.regionLane && p.regionEOF != nil {
		if p.regionEOF(&sc.actx, bit, tr.subAccessMask)&bit == 0 {
			return
		}
		tr.freshSubs &^= bit
	}
	if trackKind == TrackRaw {
		sc.rawTrackClean = false
	} else if trackKind == TrackDecoded {
		sc.decTrackClean = false
	}
	tr.subs[id].OnEOF(&sc.actx)
}

// EnsureSpectrum publishes the statistics collected during scanning.
// The second parameter is retained for compatibility. No input is borrowed.
func (p *Program) EnsureSpectrum(sc *Scratch, _ []byte) {
	if p != nil && sc != nil && sc.spectrumPending != 0 {
		sc.publishSpectrum(sc.spectrumPending)
	}
}

// Delay visibility to the caller, not extraction of window features. Keep
// only the extrema of the bounded lookbehind, never the source bytes.
func (sc *Scratch) parkWindow() {
	if sc.spectrumPending&specWantWin == 0 {
		return
	}
	st := &sc.Stats
	sc.windowMin, sc.windowMax = st.MinWinEntropy, st.MaxWinEntropy
	st.HasWinEntropy = false
	st.MinWinEntropy, st.MaxWinEntropy = 0, 0
}

func (sc *Scratch) publishSpectrum(mask uint8) {
	pending := sc.spectrumPending & mask
	sc.spectrumPending &^= pending
	st := &sc.Stats
	if pending&specWantWin != 0 {
		st.HasWinEntropy = true
		st.MinWinEntropy, st.MaxWinEntropy = sc.windowMin, sc.windowMax
	}
	if pending&specWantSketch != 0 && st.BytesTotal > 0 {
		sc.rawSketch.finish(&st.RawSketch12)
		sc.statsDirtySketch = true
		if st.HasDecoded && st.NormLen > 0 {
			sc.decSketch.finish(&st.NormSketch12)
			sc.statsDirtyNormSketch = true
		}
	}
	if pending&specWantB64Sketch != 0 && st.B64Len > 0 {
		sc.b64Sketch.finish(&st.B64Sketch12)
		sc.statsDirtyB64Sketch = true
	}
}

// ScanStreamBatch executes ScanStream across len(inputs) slices into scratches[0:len(inputs)],
// coalescing up to 8 C99-eligible segments per single CGO call (for both TrackRaw and TrackDecoded)
// to amortize runtime.cgocall overhead.
// Produces bit-exact identical Scratch state and StreamStats to calling ScanStream individually,
// with zero heap allocations when scratches are reused.
func (p *Program) ScanStreamBatch(inputs [][]byte, initCtx ContextFlag, opts StreamOptions, scratches []*Scratch) error {
	return p.scanStreamBatch(inputs, initCtx, opts, scratches, 0)
}

type c99TrackJob struct {
	idx   uint8
	isB64 bool
}

type arenaExecWorkspace struct {
	plan      *RegionPlan
	bData     [maxArenaRegions][]byte
	bSc       [maxArenaRegions]*Scratch
	bLV       [maxArenaRegions]scanLoopVars
	bProdM    [maxArenaRegions]c99AutoMasks
	bFastOnly [maxArenaRegions]bool
	bMode     [maxArenaRegions]regionMode
	trackJobs [2 * maxArenaRegions]c99TrackJob
}

// Only RegionScanner (up to eight inputs at a time) specifies a mask.
// Select by input index before compacting or reordering scratch buffers.
func (p *Program) scanStreamBatch(inputs [][]byte, initCtx ContextFlag, opts StreamOptions, scratches []*Scratch, modes regionModes) error {
	return p.scanStreamBatchWS(inputs, initCtx, opts, scratches, modes, nil)
}

func (p *Program) scanStreamBatchWS(inputs [][]byte, initCtx ContextFlag, opts StreamOptions, scratches []*Scratch, modes regionModes, ws *arenaExecWorkspace) error {
	var stackModes [8]regionMode
	var modeSlice []regionMode
	if modes != 0 {
		if len(inputs) <= len(stackModes) {
			modeSlice = stackModes[:len(inputs)]
		} else {
			modeSlice = make([]regionMode, len(inputs))
		}
		for i := range inputs {
			modeSlice[i] = modes.at(i)
		}
	}
	return p.scanStreamArenaWS(inputs, initCtx, opts, scratches, modeSlice, ws)
}

func (p *Program) scanStreamArenaWS(inputs [][]byte, initCtx ContextFlag, opts StreamOptions, scratches []*Scratch, modes []regionMode, ws *arenaExecWorkspace) error {
	if len(scratches) < len(inputs) {
		return errors.New("ragel.ScanStreamBatch: len(scratches) < len(inputs)")
	}
	if len(inputs) == 0 {
		return nil
	}
	var k regionKernel
	if ws != nil && ws.plan != nil {
		k = ws.plan.kernel
	} else {
		if !opts.validRoles() {
			return errInvalidRoleLUT
		}
		k = p.regionKernel(&opts)
	}
	modeAt := func(k int) regionMode {
		if k < len(modes) {
			return modes[k]
		}
		return regionAuto
	}
	// A short batch can stay in Go. Stop adding sizes at the plan's
	// activation threshold, even with unbounded public batch lengths.
	remaining := k.arenaMin
	if k.native {
		for _, d := range inputs {
			if len(d) <= 0x7fffffff {
				remaining -= len(d)
			}
			if remaining <= 0 {
				break
			}
		}
	}
	if !k.native || remaining > 0 {
		for k, data := range inputs {
			m := modeAt(k)
			if _, err := p.scanStream(data, initCtx, opts, scratches[k], m); err != nil {
				return err
			}
		}
		return nil
	}

	if ws == nil {
		ws = new(arenaExecWorkspace)
	}
	var bCount, bBytes int
	autoMorph := opts.EnableMorpheme && opts.LazyMorpheme
	flushArenaChunk := func() {
		if bCount == 0 {
			return
		}
		p.runC99ArenaFast(ws.bData[:bCount], ws.bSc[:bCount], ws.bLV[:bCount], ws.bFastOnly[:bCount], &opts)
		var cleanDoneMask uint64
		tCount := 0
		minTrack := min(16, c99MinChunk)
		for k := 0; k < bCount; k++ {
			sc := ws.bSc[k]
			if cls, ok := p.checkC99FastCertified(sc, opts.EnableSyntaxWindow); ok {
				sc.Stats.BytesTotal = len(ws.bData[k])
				sc.omitTrailing()
				sc.Stats.FastScalarCertified = true
				sc.Stats.ScalarClass = cls
				sc.Stats.ZeroSignalCertified = false
				continue
			}
			if ws.bFastOnly[k] {
				savedPol := sc.fastPolicy
				sc.fastPolicy = 0
				_, _ = p.scanStream(ws.bData[k], initCtx, opts, sc, ws.bMode[k])
				sc.fastPolicy = savedPol
				continue
			}
			lv := &ws.bLV[k]
			if p.finishArenaCleanC99(ws.bData[k], &opts, sc, lv) {
				if sc.Stats.B64Len == 0 {
					cleanDoneMask |= uint64(1) << k
				} else if opts.EnableBase64Peek && sc.Stats.B64Len-lv.b64TrackCur >= minTrack &&
					sc.b64Track.curMachine == MachineMain && len(sc.b64Track.runners) <= c99RunnerCapacity &&
					(sc.b64Track.activeDFAMask&^p.cPureDFAMask) == 0 && sc.b64Track.activeSubMask == 0 {
					ws.trackJobs[tCount] = c99TrackJob{idx: uint8(k), isB64: true}
					tCount++
				}
				continue
			}
			newI := p.unmarshalC99RawOut(ws.bData[k], sc, 0, &opts, lv, ws.bProdM[k])
			if newI == 0 {
				lv.resetRaw()
			}
			lv.batchStarted = true
			p.finishRawAndDecodeStage(ws.bData[k], newI, initCtx, &opts, sc, lv)
			if sc.positions.spec.short == nil && sc.scopes == nil && sc.envelopes == nil && sc.variants == nil && sc.references == nil && opts.EnableInlineDecode && sc.Stats.HasDecoded && sc.Stats.NormLen-lv.decTrackCur >= minTrack &&
				sc.decTrack.curMachine == MachineMain && len(sc.decTrack.runners) <= c99RunnerCapacity &&
				(sc.decTrack.activeDFAMask&^p.cPureDFAMask) == 0 && sc.decTrack.activeSubMask == 0 {
				ws.trackJobs[tCount] = c99TrackJob{idx: uint8(k), isB64: false}
				tCount++
			}
			if opts.EnableBase64Peek {
				p.prepareB64Stage(ws.bData[k], &opts, sc, lv)
				if sc.Stats.B64Len-lv.b64TrackCur >= minTrack &&
					sc.b64Track.curMachine == MachineMain && len(sc.b64Track.runners) <= c99RunnerCapacity &&
					(sc.b64Track.activeDFAMask&^p.cPureDFAMask) == 0 && sc.b64Track.activeSubMask == 0 {
					ws.trackJobs[tCount] = c99TrackJob{idx: uint8(k), isB64: true}
					tCount++
				}
			}
		}
		if tCount > 0 {
			p.runC99TracksBatchFast(ws.bSc[:bCount], ws.bLV[:bCount], ws.trackJobs[:tCount])
		}
		for k := 0; k < bCount; k++ {
			if cleanDoneMask&(uint64(1)<<k) != 0 {
				continue
			}
			sc := ws.bSc[k]
			if sc.Stats.FastScalarCertified || ws.bFastOnly[k] {
				continue
			}
			if (opts.EnableInlineDecode && sc.Stats.HasDecoded) || (opts.EnableBase64Peek && sc.Stats.B64Len > 0) || !opts.SkipLegacyMaterialize {
				p.finishDecodedAndB64Stage(ws.bData[k], initCtx, &opts, sc, &ws.bLV[k])
			} else if p.subPostDecodeEOFMask != 0 {
				p.finalizePostDecodeEOF(sc, ws.bData[k])
			}
		}
		clear(ws.bData[:bCount])
		clear(ws.bSc[:bCount])
		clear(ws.bFastOnly[:bCount])
		bCount = 0
		bBytes = 0
	}

	const maxChunkBytes = 65536
	for idx, data := range inputs {
		sc := scratches[idx]
		m := modeAt(idx)
		if len(data) == 0 && sc.fastPolicy&FastScalarEmpty != 0 {
			sc.Stats.BytesTotal = 0
			sc.omitTrailing()
			sc.Stats.FastScalarCertified = true
			sc.Stats.ScalarClass = ScalarEmpty
			sc.Stats.ZeroSignalCertified = false
			if opts.EnableSyntaxWindow {
				sc.Stats.SyntaxWindow = SyntaxWindow{}
			}
			continue
		}
		certify := opts.EnableZeroSignalFast && m&regionCertifyZero != 0
		if certify || len(data) == 0 || len(data) > 0x7fffffff {
			if certify {
				// Complete earlier lanes before an action on this region.
				flushArenaChunk()
			}
			if _, err := p.scanStream(data, initCtx, opts, sc, m); err != nil {
				return err
			}
			continue
		}
		if sc.fastPolicy != 0 && mayBeFastScalarO1(data, sc.fastPolicy) {
			if cls := tryFastScalarGo(data, sc.fastPolicy, opts.FastIdentVetoMasks, opts.FastPrefix4Veto); cls != ScalarNone {
				sc.Stats.BytesTotal = len(data)
				sc.omitTrailing()
				sc.Stats.FastScalarCertified = true
				sc.Stats.ScalarClass = cls
				sc.Stats.ZeroSignalCertified = false
				if opts.EnableSyntaxWindow {
					sc.Stats.SyntaxWindow = computeFastSyntaxWindowGo(data, cls)
				}
				continue
			}
		}
		if bCount > 0 && (bBytes+len(data) > maxChunkBytes || bCount == maxArenaRegions) {
			flushArenaChunk()
		}
		ws.bFastOnly[bCount] = false
		ws.bMode[bCount] = m
		p.prepareLane(data, initCtx, &opts, sc, &ws.bLV[bCount], true, m, &k)
		if sc.needsStreamCursor() {
			ws.bLV[bCount].resetRaw()
			p.finishAndTailScanStream(data, 0, initCtx, &opts, sc, &ws.bLV[bCount])
			continue
		}
		if k.start == nil && (sc.rawTrack.curMachine != MachineMain || (sc.rawTrack.activeDFAMask&^p.cPureDFAMask) != 0 || sc.rawTrack.activeSubMask != 0) {
			p.finishAndTailScanStream(data, 0, initCtx, &opts, sc, &ws.bLV[bCount])
			continue
		}
		ws.bData[bCount] = data
		ws.bSc[bCount] = sc
		if k.start != nil {
			ws.bProdM[bCount] = k.start.launch(sc, &ws.bLV[bCount])
		} else {
			ws.bProdM[bCount] = p.marshalC99RawIn(sc, 0, &opts, &ws.bLV[bCount], true)
		}
		// Go tryFastScalarGo already rejected sc.fastPolicy above; avoid repeating it in C99.
		p.setC99JobFlags(sc, 0, autoMorph && m&regionNoMorpheme == 0, opts.EnableSyntaxWindow)
		p.prepareFusedDecC99(sc, initCtx, &opts, k.fuseDecoded && sc.scopes == nil && sc.envelopes == nil && sc.variants == nil && sc.references == nil)
		bBytes += len(data)
		bCount++
		if bCount == maxArenaRegions || bBytes >= maxChunkBytes {
			flushArenaChunk()
		}
	}
	flushArenaChunk()
	return nil
}

func (sc *Scratch) resetStats(bytesTotal int, opts *StreamOptions) {
	st := &sc.Stats
	if sc.zero != nil {
		sc.zero.active = false
		if st.ZeroSignalCertified {
			// Restore original dirty masks before discarding a deferred lane.
			*st = sc.zero.pending
		}
	}
	st.BytesTotal = bytesTotal
	sc.hasRawEntropy = false
	sc.lazyRawEntropy = sc.regionLane && opts != nil && opts.LazySpectrum
	sc.cgoNarrowDone = false
	sc.cachedRawEntropy = 0
	sc.longestASCII = 0
	sc.actionSketchKeyOff = 0
	sc.actionSketchPacked = 0
	sc.actionSketchArena = false
	sc.actionSketchByteRef = 0
	sc.rawSketchKeys = nil
	sc.rawSketchBytes = nil
	sc.packedRawKeys = false
	if sc.rawTrack.narrowDirty {
		st.Narrowing = NarrowingFacts{}
		sc.rawTrack.narrowDirty = false
	}
	st.QueryPlusDecoded = false
	st.SingleLayerURL = false
	st.URLDecodedUpper = false
	if sc.morphemeDirty {
		sc.Morpheme = MorphemeSummary{}
		sc.morphemeDirty = false
	}
	sc.spectrumPending = 0
	st.SyntaxWindow = SyntaxWindow{}
	if sc.statsDirtyMorph {
		// Keep full-width counts through the callback. On reuse clear
		// occupied 64-bucket histogram ranges without touching cold ranges.
		for w, m := range st.RawByteMask {
			if m != 0 {
				clear(st.Freq[w*64 : w*64+64])
				clear(sc.rawFreq[w*64 : w*64+64])
			}
		}
		if !opts.CollectMorphology || bytesTotal == 0 {
			sc.statsDirtyMorph = false
		}
		st.Digits = 0
		st.Alphas = 0
		st.Uppers = 0
		st.Lowers = 0
		st.HexChars = 0
		st.B64Chars = 0
		st.Spaces = 0
		st.WeirdSpaces = 0
		st.Ctrls = 0
		st.HighBytes = 0
		st.Symbols = 0
		st.DistinctSyms = 0
		st.Slashes = 0
		st.Backslashes = 0
		st.QuotesSingle = 0
		st.QuotesDouble = 0
		st.QuotesTick = 0
		st.Vowels = 0
		st.CaseFlips = 0
		st.AlphaAdj = 0
		st.RepeatAdj = 0
		st.PeriodicAdj = 0
		st.TokenSwitches = 0
		st.RawMaxBracketNest = 0
		st.RawBracketImb = 0
		st.LexUnclosedQuote = false
		st.LexBracketImb = 0
		st.RawByteMask = [4]uint64{}
	}
	if sc.statsDirtyRoles {
		st.HeadRoles = [6]int{}
		st.TailRoles = [6]int{}
		st.Trans = [36]int{}
		sc.statsDirtyRoles = false
	}
	if sc.statsDirtyNorm || st.URLEncBytes != 0 || st.HTMLEntCount != 0 || st.HexUniEsc != 0 || st.EvasionUnicodeHits != 0 || st.CommentHits != 0 || st.NullBytes != 0 || st.NestedLayers != 0 {
		st.HasDecoded = false
		st.NormLen = 0
		st.URLEncBytes = 0
		st.HTMLEntCount = 0
		st.HexUniEsc = 0
		st.JSONASCIIEscapes, st.HTMLNumericASCII = 0, 0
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
		st.NormPrefix = [4]uint16{}
		st.NormSpaces = 0
		st.NormNewlines = 0
		st.NormSlashes = 0
		st.NormHighBytes = 0
		st.NormLetterBytes = 0
		st.NormOverlongLeads = 0
		st.NormSymbols = 0
		st.NormByteMask = [4]uint64{}
		st.NormTrim = TrackTrimStats{FirstNonWS: -1, LastNonWS: -1}
		st.NormMaxWSRun = 0
		st.NormIndentedLines = 0
		st.Q1Changed = false
		st.Q1Len = 0
		st.Q1NulCount = 0
		st.Q1ByteMask = [4]uint64{}
		sc.statsDirtyNorm = false
	} else if st.NormTrim.FirstNonWS != -1 {
		st.NormTrim = TrackTrimStats{FirstNonWS: -1, LastNonWS: -1}
	}
	if sc.statsDirtySketch {
		st.RawSketch12 = [12]float32{}
		sc.statsDirtySketch = false
	}
	if sc.statsDirtyNormSketch {
		st.NormSketch12 = [12]float32{}
		sc.statsDirtyNormSketch = false
	}
	if sc.statsDirtyB64Sketch {
		st.B64Sketch12 = [12]float32{}
		sc.statsDirtyB64Sketch = false
	}
	st.ZeroSignalCertified = false
	st.FastScalarCertified = false
	st.ScalarClass = ScalarNone
	st.RawDecodeFlags = 0
	st.NormDecodeFlags = 0
	st.BehaviorWitness = 0
	sc.witnessReady = false
	st.HasFences = false
	st.ValidUTF8 = true
	st.NormValidUTF8 = true
	st.HasWinEntropy = false
	st.MinWinEntropy = 0
	st.MaxWinEntropy = 0
	st.B64Len = 0
	st.RawTrim = TrackTrimStats{FirstNonWS: -1, LastNonWS: -1}
	st.RawMaxWSRun = 0
	st.RawIndentedLines = 0
}

// Only chains and category counters merge across tracks. A decoded
// value that contributed neither still has its own flags, offsets and
// statistics, but needs no merge of the legacy arrays.
func (tr *trackRuntime) hasLegacyResults(nc int) bool {
	return nc > DirtyChainWords*64 || tr.dirtyChainMask != [DirtyChainWords]uint64{} ||
		tr.dirtyCatMask != 0 || tr.dirtyBigramRow != 0
}

func (p *Program) materializeLegacyOutputs(sc *Scratch) {
	nc := p.numChains
	hasDec := sc.Stats.HasDecoded && sc.decTrack.hasLegacyResults(nc)
	hasB64 := sc.Stats.B64Len > 0 && sc.b64Track.hasLegacyResults(nc)

	rawChainsDirty := sc.rawTrack.dirtyChainMask != [DirtyChainWords]uint64{} || nc > DirtyChainWords*64
	rawCatsDirty := sc.rawTrack.dirtyCatMask != 0 || sc.rawTrack.dirtyBigramRow != 0
	if !hasDec && !hasB64 {
		if !sc.legacyInitDone || rawChainsDirty || sc.legacyChainsDirty {
			copy(sc.ChainDepth[:nc], sc.rawTrack.chainDepth[:nc])
			copy(sc.ChainHits[:nc], sc.rawTrack.chainHits[:nc])
			copy(sc.UnfencedDepth[:nc], sc.rawTrack.unfencedDepth[:nc])
			copy(sc.UnfencedHits[:nc], sc.rawTrack.unfencedHits[:nc])
			copy(sc.FencedHits[:nc], sc.rawTrack.fencedHits[:nc])
			copy(sc.UnfencedSpanFrom[:nc], sc.rawTrack.unfencedSpanFrom[:nc])
			copy(sc.UnfencedSpanTo[:nc], sc.rawTrack.unfencedSpanTo[:nc])
			sc.legacyChainsDirty = rawChainsDirty
		}
		if !sc.legacyInitDone || rawCatsDirty || sc.legacyCatsDirty {
			sc.CatHits = sc.rawTrack.catHits
			sc.Bigram = sc.rawTrack.bigram
			sc.legacyCatsDirty = rawCatsDirty
		}
		sc.legacyInitDone = true
		sc.TotalFenceToggles = sc.rawTrack.totalFenceToggles
		return
	}
	sc.legacyInitDone = true
	sc.legacyChainsDirty = true
	sc.legacyCatsDirty = true

	sc.TotalFenceToggles = sc.rawTrack.totalFenceToggles
	for cid := 0; cid < nc; cid++ {
		cd := sc.rawTrack.chainDepth[cid]
		ud := sc.rawTrack.unfencedDepth[cid]
		ch := int(sc.rawTrack.chainHits[cid])
		uh := int(sc.rawTrack.unfencedHits[cid])
		fh := int(sc.rawTrack.fencedHits[cid])
		sf := sc.rawTrack.unfencedSpanFrom[cid]
		st := sc.rawTrack.unfencedSpanTo[cid]

		if hasDec {
			if sc.decTrack.chainDepth[cid] > cd {
				cd = sc.decTrack.chainDepth[cid]
			}
			if sc.decTrack.unfencedDepth[cid] > ud {
				ud = sc.decTrack.unfencedDepth[cid]
				if sc.decTrack.unfencedSpanFrom[cid] >= 0 && sc.decTrack.unfencedSpanTo[cid] > sc.decTrack.unfencedSpanFrom[cid] {
					rf, rt := sc.NormRawRange(int(sc.decTrack.unfencedSpanFrom[cid]), int(sc.decTrack.unfencedSpanTo[cid]))
					sf, st = int32(rf), int32(rt)
				}
			} else if sf < 0 && sc.decTrack.unfencedSpanFrom[cid] >= 0 && sc.decTrack.unfencedSpanTo[cid] > sc.decTrack.unfencedSpanFrom[cid] {
				rf, rt := sc.NormRawRange(int(sc.decTrack.unfencedSpanFrom[cid]), int(sc.decTrack.unfencedSpanTo[cid]))
				sf, st = int32(rf), int32(rt)
			}
			ch += int(sc.decTrack.chainHits[cid])
			uh += int(sc.decTrack.unfencedHits[cid])
			fh += int(sc.decTrack.fencedHits[cid])
		}
		if hasB64 {
			if sc.b64Track.chainDepth[cid] > cd {
				cd = sc.b64Track.chainDepth[cid]
			}
			if sc.b64Track.unfencedDepth[cid] > ud {
				ud = sc.b64Track.unfencedDepth[cid]
			}
			ch += int(sc.b64Track.chainHits[cid])
			uh += int(sc.b64Track.unfencedHits[cid])
			fh += int(sc.b64Track.fencedHits[cid])
		}

		if ch > 0xffff {
			ch = 0xffff
		}
		if uh > 0xffff {
			uh = 0xffff
		}
		if fh > 0xffff {
			fh = 0xffff
		}
		sc.ChainDepth[cid] = cd
		sc.UnfencedDepth[cid] = ud
		sc.ChainHits[cid] = uint16(ch)
		sc.UnfencedHits[cid] = uint16(uh)
		sc.FencedHits[cid] = uint16(fh)
		sc.UnfencedSpanFrom[cid] = sf
		sc.UnfencedSpanTo[cid] = st
	}

	sc.CatHits = sc.rawTrack.catHits
	sc.Bigram = sc.rawTrack.bigram
	if hasDec {
		for r := 0; r < MaxCategories; r++ {
			if v := int(sc.CatHits[r]) + int(sc.decTrack.catHits[r]); v > 0xffff {
				sc.CatHits[r] = 0xffff
			} else {
				sc.CatHits[r] = uint16(v)
			}
			for col := 0; col < MaxCategories; col++ {
				if sc.decTrack.bigram[r][col] > sc.Bigram[r][col] {
					sc.Bigram[r][col] = sc.decTrack.bigram[r][col]
				}
			}
		}
	}
	if hasB64 {
		for r := 0; r < MaxCategories; r++ {
			if v := int(sc.CatHits[r]) + int(sc.b64Track.catHits[r]); v > 0xffff {
				sc.CatHits[r] = 0xffff
			} else {
				sc.CatHits[r] = uint16(v)
			}
			for col := 0; col < MaxCategories; col++ {
				if sc.b64Track.bigram[r][col] > sc.Bigram[r][col] {
					sc.Bigram[r][col] = sc.b64Track.bigram[r][col]
				}
			}
		}
	}
}
