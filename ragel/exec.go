package ragel

import (
	"errors"

	"github.com/yaklang/minirehs"
)

type scratchFixed struct {
	rawFreq   [256]uint32
	win24Freq [256]uint8
	content   contentAccum
}

// Scratch holds reusable, zero-allocation per-goroutine buffers and scan results
// for executing a compiled *Program.
type Scratch struct {
	reduction                 regionReduction
	positionRequest           positionSpec
	positions                 positionStream
	printableStore, printable *printableViews
	references                *trackReferences
	variantStorage, variants  *variantViews
	mappedStorage, mapped     *mappedPair
	scopes                    *scopeViews
	envelopes                 *envelopeViews
	escaped                   jsonMaskState
	percentTerms              percentMaskState
	followers                 *percentFollowers
	decodedLanguages          *languageCursor
	work                      workLane
	rehsScratch               minirehs.Scratch
	onMatch                   minirehs.MatchHandler
	hitBuf                    []minirehs.Match

	// Per-(chain, step) frontier tracking the latest match.To byte offset (-1 = unreached):
	stepLastTo      []int32
	stepUnfencedTo  []int32
	stepUnfStart    []int32
	maxStepReached  []uint8
	maxUnfencedStep []uint8
	lastHitEnd      []int32
	lastUnfencedEnd []int32

	// Exported per-scan feature outputs (length == Program.NumChains()):
	ChainDepth        []float32 // Normalized max progression depth: maxStep / totalSteps in [0, 1]
	ChainHits         []uint16  // Number of full end-to-end completions of each chain
	UnfencedDepth     []float32 // Max progression depth reached strictly outside code fences
	UnfencedHits      []uint16  // Full completions reached strictly outside code fences
	FencedHits        []uint16  // Full completions occurring inside ``` / <code> / <pre> fences
	UnfencedSpanFrom  []int32   // Byte start of highest-depth unfenced match per chain (-1 if none)
	UnfencedSpanTo    []int32   // Byte end of highest-depth unfenced match per chain (-1 if none)
	CatHits           [MaxCategories]uint16
	Bigram            [MaxCategories][MaxCategories]uint16 // 2nd-order category transition counts
	TotalFenceToggles uint16

	// Streaming state-machine tracks, inline multi-layer decoder, and online statistical accumulators:
	Stats               StreamStats
	Morpheme            MorphemeSummary
	rawTrack            trackRuntime
	decTrack            derivedTrack
	b64Track            derivedTrack
	normBuf             []byte
	normSpan            []int32
	normRawFrom         []int32
	normRawTo           []int32
	b64Buf              [512]byte
	curQuoteByte        byte
	curBracketDepth     int
	sd                  streamDecoder
	rawSketch           sketchAccum
	rawSketchKeys       []uint32
	rawSketchBytes      []byte
	actionSketchBuf     []uint32
	actionSketchKeyOff  uint32
	actionSketchPacked  uint16
	actionSketchArena   bool
	actionSketchByteRef uint8
	narrowWinBuf        [1024]byte
	narrowHiBuf         [1024]byte
	sketchOwnerMask     uint64
	sketchOwner         regionSketchReceiver
	normKeyOwner        regionNormSketchReceiver
	compactOwner        regionCompactReceiver
	decSketch           sketchAccum
	b64Sketch           sketchAccum
	b64State            b64Tracker
	actx                ActionCtx
	scratchFixed
	cgo                  cgoScratch
	regionLane           bool
	filterEOF            bool
	regionOutputsOnly    bool
	hasRawEntropy        bool
	actionEntropy        bool
	lazyRawEntropy       bool
	decTrackPristine     bool
	decTrackPosOn        bool
	cgoNarrowDone        bool
	packedRawKeys        bool
	preferNormSketch     bool
	statsDirtyMorph      bool
	statsDirtyRoles      bool
	statsDirtyNorm       bool
	statsDirtySketch     bool
	statsDirtyNormSketch bool
	statsDirtyB64Sketch  bool
	morphemeDirty        bool
	spectrumPending      uint8
	windowMin, windowMax float64
	spectrumRoleLUT      *[256]uint8
	regionLaneIndex      uint8 // Physical index within the owning RegionScanner.
	witnessReady         bool
	zero                 *zeroSignalState // allocated only for explicit region certification
	bitmapNorm           bool
	legacyInitDone       bool
	legacyChainsDirty    bool
	legacyCatsDirty      bool
	rawTrackClean        bool
	decTrackClean        bool
	fieldRole            FieldRole
	fastPolicy           FastScalarPolicy
	roleSkipSubs         uint64
	lazyEOFSubs          uint64
	decTrackProg         *Program
	longestASCII         int
	cachedRawEntropy     float64
}

// NewScratch allocates a reusable per-goroutine Scratch bound to this Program.
func (p *Program) NewScratch() (*Scratch, error) {
	return p.newScratch(false)
}

// Standalone Scratch reserves the documented default decoder capacity
// up front. Region scanners own their lanes and grow each one on demand.
func (p *Program) newScratch(regionLane bool) (*Scratch, error) {
	return p.newScratchOpts(regionLane, regionLane)
}

func (p *Program) newScratchOpts(regionLane, filterEOF bool) (*Scratch, error) {
	if p == nil || (p.db == nil && len(p.machines) == 0) {
		return nil, errors.New("ragel.NewScratch: nil Program")
	}
	var rs minirehs.Scratch
	if p.db != nil {
		var err error
		rs, err = p.db.NewScratch()
		if err != nil {
			return nil, err
		}
	}
	nc := p.numChains
	ns := p.totalStepSlots
	sc := &Scratch{
		regionLane:       regionLane,
		filterEOF:        filterEOF,
		rehsScratch:      rs,
		ChainDepth:       make([]float32, nc),
		ChainHits:        make([]uint16, nc),
		UnfencedDepth:    make([]float32, nc),
		UnfencedHits:     make([]uint16, nc),
		FencedHits:       make([]uint16, nc),
		UnfencedSpanFrom: make([]int32, nc),
		UnfencedSpanTo:   make([]int32, nc),
	}
	if !regionLane || p.db != nil {
		sc.hitBuf = make([]minirehs.Match, 0, 128)
		sc.initMatchHistory(nc, ns)
	}
	sc.rawTrack.init(nc, ns, p, p.newSubStates(filterEOF))
	if regionLane && p.reference != nil {
		sc.references = new(trackReferences)
		if p.viewTerms.literalReference != nil {
			sc.references.literal = new(referenceLane)
			if layout := p.viewTerms.layout; layout != nil {
				v := sc.references
				mem := new([5]referenceLayoutState)
				for i, t := range []*referenceLane{&v.raw, &v.decoded, &v.percent, &v.escaped, v.literal} {
					mem[i].plan = layout
					mem[i].primary = i == 0
					t.detail = &mem[i]
				}
			}
		}
	}
	if regionLane && p.viewTerms.printable != 0 {
		sc.printableStore = new(printableViews)
	}
	if regionLane && p.viewTerms.mapped != nil {
		sc.mappedStorage = new(mappedPair)
	}
	if regionLane && p.viewTerms.variants != nil {
		sc.variantStorage = new(variantViews)
	}
	if plan := p.viewTerms.scopes; regionLane && plan != nil {
		sc.scopes = newScopeViews(plan, &p.machines[0].ac)
	}
	if def := p.viewTerms.envelope; regionLane && def != nil {
		sc.envelopes = newEnvelopeViews(def, &p.machines[0].ac)
	}
	if regionLane && (len(p.viewTerms.bindings) != 0 || p.viewTerms.envelope != nil && p.viewTerms.envelope.escaped) {
		d := make([]byte, p.viewTerms.jsonLimit+p.viewTerms.pctLimit)
		if p.viewTerms.continuePlan != nil {
			sc.followers = new(percentFollowers)
		}
		sc.escaped.data = d[:0:p.viewTerms.jsonLimit]
		sc.percentTerms.data = d[p.viewTerms.jsonLimit:p.viewTerms.jsonLimit]
	}
	// Keep user factories in the same lane and call order, even if the
	// corresponding transform is never taken.
	sc.decTrack.dormant = p.newSubStates(filterEOF)
	sc.b64Track.dormant = p.newSubStates(filterEOF)
	if !regionLane {
		sc.decTrack.ensure(p)
		sc.b64Track.ensure(p)
		// Standalone reuse is allocation-free even on the first dense
		// runner set. AC-only machines can never start such a runner.
		for i := range p.machines {
			if len(p.machines[i].glushkovs) > 0 {
				sc.rawTrack.reserveRunners(maxRunners)
				sc.decTrack.reserveRunners(maxRunners)
				sc.b64Track.reserveRunners(maxRunners)
				break
			}
		}
		ensureStreamDecodeBufs(sc, DefaultMaxDecodeBytes, false)
	}
	// Pre-bind method value once so p.db.Scan never escapes a per-call closure!
	sc.onMatch = sc.collectMatch
	return sc, nil
}

func (sc *Scratch) collectMatch(m minirehs.Match) bool {
	sc.hitBuf = append(sc.hitBuf, m)
	return true
}

// Close releases the underlying native minirehs.Scratch resources.
func (sc *Scratch) Close() error {
	if sc != nil && sc.rehsScratch != nil {
		err := sc.rehsScratch.Close()
		sc.rehsScratch = nil
		return err
	}
	return nil
}

// Streaming regions keep their frontiers in trackRuntime. Only the
// separate sorted-match evaluator needs this second set of histories.
// The public result slices are still initialized for every lane.
func (sc *Scratch) initMatchHistory(nc, ns int) {
	n := ns * stepHistSlots
	buf := make([]int32, 3*n+2*nc)
	sc.stepLastTo = buf[:n:n]
	sc.stepUnfencedTo = buf[n : 2*n : 2*n]
	sc.stepUnfStart = buf[2*n : 3*n : 3*n]
	sc.lastHitEnd = buf[3*n : 3*n+nc : 3*n+nc]
	sc.lastUnfencedEnd = buf[3*n+nc:]
	steps := make([]uint8, 2*nc)
	sc.maxStepReached = steps[:nc:nc]
	sc.maxUnfencedStep = steps[nc:]
}

func (sc *Scratch) resetStateOnly(nc, ns int) {
	// The sorted-match evaluator writes the public results independently
	// of the stream dirty masks. Refresh both groups on the next stream scan.
	sc.legacyInitDone = false
	sc.clearLayouts()
	sc.rawTrack.lexer.limit = 0
	nSlots := ns * stepHistSlots
	if len(sc.stepLastTo) < nSlots || len(sc.maxStepReached) < nc {
		sc.initMatchHistory(nc, ns)
	}
	for i := 0; i < nSlots; i++ {
		sc.stepLastTo[i] = -1
		sc.stepUnfencedTo[i] = -1
		sc.stepUnfStart[i] = -1
	}
	for i := 0; i < nc; i++ {
		sc.maxStepReached[i] = 0
		sc.maxUnfencedStep[i] = 0
		sc.lastHitEnd[i] = -1
		sc.lastUnfencedEnd[i] = -1
		sc.ChainDepth[i] = 0
		sc.ChainHits[i] = 0
		sc.UnfencedDepth[i] = 0
		sc.UnfencedHits[i] = 0
		sc.FencedHits[i] = 0
		sc.UnfencedSpanFrom[i] = -1
		sc.UnfencedSpanTo[i] = -1
	}
	sc.CatHits = [MaxCategories]uint16{}
	sc.Bigram = [MaxCategories][MaxCategories]uint16{}
	sc.TotalFenceToggles = 0
}

func (sc *Scratch) reset(nc, ns int) {
	sc.hitBuf = sc.hitBuf[:0]
	sc.resetStateOnly(nc, ns)
}

// Scan scans data starting with an empty ContextFlag (0) and populates sc.
func (p *Program) Scan(data []byte, sc *Scratch) error {
	_, err := p.ScanWithContext(data, 0, sc)
	return err
}

// ScanAllMatches runs the underlying SIMD/MVS database ONCE across an entire multi-segment
// document buffer, returning all raw matches sorted in canonical progression order (zero allocs).
// Callers can then slice matches per segment and evaluate each non-empty segment via EvalSegmentMatches.
// Raw matches bypass streaming guards and actions. Use ScanStream when
// checkpoint conditions or action vetoes are part of the decision.
func (p *Program) ScanAllMatches(data []byte, sc *Scratch) ([]minirehs.Match, error) {
	if p == nil || (p.db == nil && len(p.machines) == 0) {
		return nil, errors.New("ragel.ScanAllMatches: nil Program")
	}
	if sc == nil {
		return nil, errors.New("ragel.ScanAllMatches: nil Scratch")
	}
	sc.clearLayouts()
	sc.rawTrack.lexer.limit = 0
	sc.hitBuf = sc.hitBuf[:0]
	if len(data) == 0 {
		return nil, nil
	}
	if p.db == nil {
		p.collectAllMatchesStream(data, sc)
	} else if err := p.db.Scan(data, sc.rehsScratch, sc.onMatch); err != nil {
		return nil, err
	}
	hits := sc.hitBuf
	if len(hits) <= 1 {
		return hits, nil
	}
	needSort := false
	for i := 1; i < len(hits); i++ {
		if matchLess(hits[i], hits[i-1], p.patMeta) {
			needSort = true
			break
		}
	}
	if needSort {
		sortMatchesInPlace(hits, p.patMeta)
	}
	return hits, nil
}

// EvalSegmentMatches evaluates pre-collected document matches belonging to segment [segStart, segEnd)
// with segment-relative span coordinates, resetting sc state and returning the updated ContextFlag.
func (p *Program) EvalSegmentMatches(segHits []minirehs.Match, segStart, segEnd int, initCtx ContextFlag, sc *Scratch) ContextFlag {
	sc.resetStateOnly(p.numChains, p.totalStepSlots)
	if len(segHits) == 0 {
		return initCtx
	}
	return p.evalSortedHits(segHits, int32(segStart), int32(segEnd-segStart), initCtx, sc)
}

// ScanWithContext scans data in a single pass, carrying initCtx into the state machine
// and returning the resulting endCtx (enabling seamless ``` fence tracking across segments).
func (p *Program) ScanWithContext(data []byte, initCtx ContextFlag, sc *Scratch) (ContextFlag, error) {
	if p == nil || (p.db == nil && len(p.machines) == 0) {
		return initCtx, errors.New("ragel.ScanWithContext: nil Program")
	}
	if sc == nil {
		return initCtx, errors.New("ragel.ScanWithContext: nil Scratch")
	}
	if p.db == nil {
		return p.ScanStream(data, initCtx, StreamOptions{}, sc)
	}
	sc.reset(p.numChains, p.totalStepSlots)
	if len(data) == 0 {
		return initCtx, nil
	}
	hits, err := p.ScanAllMatches(data, sc)
	if err != nil || len(hits) == 0 {
		return initCtx, err
	}
	return p.evalSortedHits(hits, 0, int32(len(data)), initCtx, sc), nil
}

func (p *Program) evalSortedHits(hits []minirehs.Match, baseOffset, dataLen int32, initCtx ContextFlag, sc *Scratch) ContextFlag {
	ctx := initCtx
	hasPrevCat := false
	var prevCat CategoryID
	prevCatFrom := -1

	for i := 0; i < len(hits); i++ {
		m := hits[i]
		pid := int(m.ID)
		if pid < 0 || pid >= len(p.patMeta) {
			continue
		}
		meta := p.patMeta[pid]

		// Handle unlocated PCRE2-only existence fallback matches (From < 0) and convert to segment-relative coordinates
		mFrom := int32(m.From) - baseOffset
		mTo := int32(m.To) - baseOffset
		unlocated := m.From < 0
		if unlocated {
			mFrom = 0
			mTo = dataLen
		} else {
			if mFrom < 0 {
				mFrom = 0
			}
			if mTo > dataLen {
				mTo = dataLen
			}
		}

		// 1. Inline Ragel ContextFlag Gate transitions
		if meta.gOp != gateNone {
			switch meta.gOp {
			case gateToggle:
				ctx ^= meta.gFlag
				if meta.gFlag&CtxCodeFenceMask != 0 {
					sc.TotalFenceToggles++
				}
			case gateEnter:
				if ctx&meta.gFlag == 0 {
					ctx |= meta.gFlag
					if meta.gFlag&CtxCodeFenceMask != 0 {
						sc.TotalFenceToggles++
					}
				}
			case gateExit:
				if ctx&meta.gFlag != 0 {
					ctx &^= meta.gFlag
					if meta.gFlag&CtxCodeFenceMask != 0 {
						sc.TotalFenceToggles++
					}
				}
			}
		}

		isFenced := (ctx & CtxCodeFenceMask) != 0

		// 2. 1st-order Category hits & 2nd-order Bigram[prevCat][cat] matrix
		if meta.primaryCat > 0 {
			cat := CategoryID(meta.primaryCat - 1)
			if int(mFrom) != prevCatFrom || !hasPrevCat || cat != prevCat {
				if sc.CatHits[cat] < 0xffff {
					sc.CatHits[cat]++
				}
				if hasPrevCat {
					if sc.Bigram[prevCat][cat] < 0xffff {
						sc.Bigram[prevCat][cat]++
					}
				}
				prevCat = cat
				prevCatFrom = int(mFrom)
				hasPrevCat = true
			}
		}

		// 3. Advance active multi-step chains first (ordered descending by stepIdx)
		for aIdx := meta.advanceStart; aIdx < meta.advanceEnd; aIdx++ {
			adv := p.advanceTable[aIdx]
			cid := int(adv.chainID)
			base := int(p.chainStepBase[cid])
			k := int(adv.stepIdx)
			L := int(p.totalSteps[cid])
			optMask := p.chainOptMask[cid]

			// 3a. Overall progression (fenced or unfenced)
			if matchPrevStepTo(sc.stepLastTo, base+k-1, mFrom, mTo, adv.maxGap, unlocated) {
				reachK := propagateOptionalSteps(sc.stepLastTo, base, k, L, optMask, mTo)
				if uint8(reachK+1) > sc.maxStepReached[cid] {
					sc.maxStepReached[cid] = uint8(reachK + 1)
				}
				if reachK+1 == L && mTo > sc.lastHitEnd[cid] {
					sc.lastHitEnd[cid] = mTo
					if sc.ChainHits[cid] < 0xffff {
						sc.ChainHits[cid]++
					}
					if isFenced && sc.FencedHits[cid] < 0xffff {
						sc.FencedHits[cid]++
					}
				}
			}

			// 3b. Strictly unfenced progression
			if !isFenced {
				if origStart, ok := matchPrevStepToWithStart(sc.stepUnfencedTo, sc.stepUnfStart, base+k-1, mFrom, mTo, adv.maxGap, unlocated); ok {
					if origStart < 0 {
						origStart = mFrom
					}
					reachUK := propagateOptionalStepsWithStart(sc.stepUnfencedTo, sc.stepUnfStart, base, k, L, optMask, mTo, origStart)
					if uint8(reachUK+1) >= sc.maxUnfencedStep[cid] {
						if uint8(reachUK+1) > sc.maxUnfencedStep[cid] || sc.UnfencedSpanFrom[cid] < 0 {
							sc.UnfencedSpanFrom[cid] = origStart
							sc.UnfencedSpanTo[cid] = mTo
						}
						sc.maxUnfencedStep[cid] = uint8(reachUK + 1)
					}
					if reachUK+1 == L && mTo > sc.lastUnfencedEnd[cid] {
						sc.lastUnfencedEnd[cid] = mTo
						sc.UnfencedSpanFrom[cid] = origStart
						sc.UnfencedSpanTo[cid] = mTo
						if sc.UnfencedHits[cid] < 0xffff {
							sc.UnfencedHits[cid]++
						}
					}
				}
			}
		}

		// 4. Shared first-entry triggers (step 0)
		for eIdx := meta.entryStart; eIdx < meta.entryEnd; eIdx++ {
			cid := int(p.entryTable[eIdx].chainID)
			base := int(p.chainStepBase[cid])
			L := int(p.totalSteps[cid])
			optMask := p.chainOptMask[cid]

			reach0 := propagateOptionalSteps(sc.stepLastTo, base, 0, L, optMask, mTo)
			if uint8(reach0+1) > sc.maxStepReached[cid] {
				sc.maxStepReached[cid] = uint8(reach0 + 1)
			}
			if reach0+1 == L && mTo > sc.lastHitEnd[cid] {
				sc.lastHitEnd[cid] = mTo
				if sc.ChainHits[cid] < 0xffff {
					sc.ChainHits[cid]++
				}
				if isFenced && sc.FencedHits[cid] < 0xffff {
					sc.FencedHits[cid]++
				}
			}

			if !isFenced {
				reachU0 := propagateOptionalStepsWithStart(sc.stepUnfencedTo, sc.stepUnfStart, base, 0, L, optMask, mTo, mFrom)
				if uint8(reachU0+1) > sc.maxUnfencedStep[cid] {
					sc.maxUnfencedStep[cid] = uint8(reachU0 + 1)
					sc.UnfencedSpanFrom[cid] = mFrom
					sc.UnfencedSpanTo[cid] = mTo
				} else if uint8(reachU0+1) == sc.maxUnfencedStep[cid] && sc.maxUnfencedStep[cid] < uint8(L) &&
					mTo == sc.UnfencedSpanTo[cid] && (sc.UnfencedSpanFrom[cid] < 0 || mFrom < sc.UnfencedSpanFrom[cid]) {
					sc.UnfencedSpanFrom[cid] = mFrom
				}
				if reachU0+1 == L && mTo > sc.lastUnfencedEnd[cid] {
					sc.lastUnfencedEnd[cid] = mTo
					sc.UnfencedSpanFrom[cid] = mFrom
					sc.UnfencedSpanTo[cid] = mTo
					if sc.UnfencedHits[cid] < 0xffff {
						sc.UnfencedHits[cid]++
					}
				} else if reachU0+1 == L && mTo == sc.lastUnfencedEnd[cid] && mTo == sc.UnfencedSpanTo[cid] && mFrom < sc.UnfencedSpanFrom[cid] {
					sc.UnfencedSpanFrom[cid] = mFrom
				}
			}
		}
	}

	// Materialize normalized [0, 1] ChainDepth and UnfencedDepth
	for cid := 0; cid < p.numChains; cid++ {
		inv := p.invTotalSteps[cid]
		if ms := sc.maxStepReached[cid]; ms > 0 {
			sc.ChainDepth[cid] = float32(ms) * inv
		}
		if mu := sc.maxUnfencedStep[cid]; mu > 0 {
			sc.UnfencedDepth[cid] = float32(mu) * inv
		}
	}

	return ctx
}

// stepHistSlots stores up to 4 descending end-offset candidates per chain step:
//   - slot 0: most recent end offset (hit in O(1) on the first check in >99.9% of cases)
//   - slot 1: 2nd most recent distinct end offset
//   - slot 2: stride-thinned (>= 2B older) end offset (survives contiguous 1-byte token runs)
//   - slot 3: earliest pinned end offset (guarantees unbounded maxGap <= 0 never clobbers)
const stepHistSlots = 4

func matchPrevStepTo(buf []int32, idx int, mFrom, mTo, maxGap int32, unlocated bool) bool {
	off := idx << 2
	if unlocated {
		return buf[off] >= 0
	}
	for s := 0; s < stepHistSlots; s++ {
		t := buf[off+s]
		if t < 0 {
			return false
		}
		gap := mFrom - t
		if gap >= -1 && mTo > t {
			return maxGap <= 0 || gap <= maxGap
		}
	}
	return false
}

func matchPrevStepToWithStart(buf, starts []int32, idx int, mFrom, mTo, maxGap int32, unlocated bool) (int32, bool) {
	off := idx << 2
	if unlocated {
		if buf[off] >= 0 {
			return starts[off], true
		}
		return -1, false
	}
	for s := 0; s < stepHistSlots; s++ {
		t := buf[off+s]
		if t < 0 {
			return -1, false
		}
		gap := mFrom - t
		if gap >= -1 && mTo > t {
			if maxGap <= 0 || gap <= maxGap {
				return starts[off+s], true
			}
			return -1, false
		}
	}
	return -1, false
}

func recordStepTo(buf []int32, idx int, mTo int32) {
	off := idx << 2
	t0 := buf[off]
	if mTo <= t0 {
		return
	}
	if t0 < 0 {
		buf[off] = mTo
		return
	}
	t1, t2, t3 := buf[off+1], buf[off+2], buf[off+3]
	if t3 < 0 {
		if t2 >= 0 {
			buf[off+3] = t2
		} else if t1 >= 0 {
			buf[off+3] = t1
		} else {
			buf[off+3] = t0
		}
	}
	if t2 < 0 || mTo-t0 >= 2 {
		buf[off+2] = t0
	} else if t1 >= 0 && t0-t1 >= 2 {
		buf[off+2] = t1
	}
	buf[off+1] = t0
	buf[off] = mTo
}

func recordStepToWithStart(buf, starts []int32, idx int, mTo, startFrom int32) {
	off := idx << 2
	t0 := buf[off]
	if mTo < t0 {
		return
	}
	if mTo == t0 {
		if startFrom >= 0 && (starts[off] < 0 || startFrom < starts[off]) {
			starts[off] = startFrom
		}
		return
	}
	if t0 < 0 {
		buf[off] = mTo
		starts[off] = startFrom
		return
	}
	s0, s1, s2 := starts[off], starts[off+1], starts[off+2]
	t1, t2, t3 := buf[off+1], buf[off+2], buf[off+3]
	if t3 < 0 {
		if t2 >= 0 {
			buf[off+3] = t2
			starts[off+3] = s2
		} else if t1 >= 0 {
			buf[off+3] = t1
			starts[off+3] = s1
		} else {
			buf[off+3] = t0
			starts[off+3] = s0
		}
	}
	if t2 < 0 || mTo-t0 >= 2 {
		buf[off+2] = t0
		starts[off+2] = s0
	} else if t1 >= 0 && t0-t1 >= 2 {
		buf[off+2] = t1
		starts[off+2] = s1
	}
	buf[off+1] = t0
	starts[off+1] = s0
	buf[off] = mTo
	starts[off] = startFrom
}

// propagateOptionalSteps records mTo at step k and epsilon-propagates across any immediately
// following optional steps k+1, k+2, ..., returning the highest step index reached.
func propagateOptionalSteps(buf []int32, base, k, L int, optMask uint32, mTo int32) int {
	recordStepTo(buf, base+k, mTo)
	cur := k
	for cur+1 < L && (optMask&(1<<uint(cur+1))) != 0 {
		cur++
		recordStepTo(buf, base+cur, mTo)
	}
	return cur
}

func propagateOptionalStepsWithStart(buf, starts []int32, base, k, L int, optMask uint32, mTo, startFrom int32) int {
	recordStepToWithStart(buf, starts, base+k, mTo, startFrom)
	cur := k
	for cur+1 < L && (optMask&(1<<uint(cur+1))) != 0 {
		cur++
		recordStepToWithStart(buf, starts, base+cur, mTo, startFrom)
	}
	return cur
}

func matchLess(a, b minirehs.Match, metas []patternMeta) bool {
	// Place located matches in ascending From order; unlocated (-1) matches go last
	if (a.From < 0) != (b.From < 0) {
		return a.From >= 0
	}
	if a.From != b.From {
		return a.From < b.From
	}
	// At identical start offset, process context gate triggers first so opening fences
	// activate before tokens starting at the same position.
	ag := int(a.ID) < len(metas) && metas[a.ID].gOp != gateNone
	bg := int(b.ID) < len(metas) && metas[b.ID].gOp != gateNone
	if ag != bg {
		return ag
	}
	if a.To != b.To {
		return a.To < b.To
	}
	return a.ID < b.ID
}

// sortMatchesInPlace performs zero-allocation in-place sorting (insertion sort for <=32 hits,
// heapsort for larger slices so even 10,000+ hits in a big chunk stay O(N log N) and 0-alloc).
func sortMatchesInPlace(hits []minirehs.Match, metas []patternMeta) {
	n := len(hits)
	if n <= 32 {
		for i := 1; i < n; i++ {
			cur := hits[i]
			j := i - 1
			for j >= 0 && matchLess(cur, hits[j], metas) {
				hits[j+1] = hits[j]
				j--
			}
			hits[j+1] = cur
		}
		return
	}
	// In-place 0-alloc heapsort for large hit buffers
	siftDown := func(lo, hi int) {
		root := lo
		for {
			child := 2*root + 1
			if child >= hi {
				return
			}
			if child+1 < hi && matchLess(hits[child], hits[child+1], metas) {
				child++
			}
			if !matchLess(hits[root], hits[child], metas) {
				return
			}
			hits[root], hits[child] = hits[child], hits[root]
			root = child
		}
	}
	for start := (n - 2) / 2; start >= 0; start-- {
		siftDown(start, n)
	}
	for end := n - 1; end > 0; end-- {
		hits[0], hits[end] = hits[end], hits[0]
		siftDown(0, end)
	}
}
