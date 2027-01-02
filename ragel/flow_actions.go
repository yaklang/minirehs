package ragel

import (
	"errors"
	"math/bits"
)

// FlowActionSpec subscribes a compiled action set to one column of a
// FlowPlan. Lookahead bounds the future bytes visible at a transition.
// MaxBytes bounds all per-field state including action history. Programs
// whose actions depend on whole-input length must use an EOF action.
type FlowActionSpec struct {
	// Views declares the finite set of products delivered before the
	// parent result. A nil subscriber leaves local products inactive.
	Views ActionViews
	// Through configures a short-column subscription. The matcher waits
	// until the size is decided, without starting either branch speculatively.
	Through ActionLimit
	// Selection narrows only the action spelling. The source stream and
	// independent sketches retain their entire physical extent.
	Selection  *ActionSelectionSpec
	Languages  *LanguagePlan
	Intervals  *PartitionActionsSpec
	Partitions *PartitionPlan
	// Runs subscribes a threshold only. Adjacent equal bytes are counted
	// with the field, once, without requesting a normalized copy.
	Window *FlowWindowSpec
	Runs   *RunPlan
	// HistogramEntropy also commits Shannon entropy when the column's
	// histogram fits the bounded log table. It does not request a scan.
	HistogramEntropy bool
	// FilterEOF enables the Program's registered EOF observer filter and
	// idempotent observer reset reuse for this closed action column.
	FilterEOF bool
	// DeferRawSketch defers raw 12-dim gram sketch reduction into compact
	// packed keys exposed via FlowActions.DeferredSketch().
	DeferRawSketch      bool
	Options             StreamOptions
	MaxBytes, Lookahead int
}

// ActionLimit binds a group of submachines to a maximum local spelling
// width. The zero value leaves every configured subscription unchanged.
type ActionLimit struct {
	Width int
	Mask  uint64
}

// FlowActionPlan is immutable. Only transitions, counters and evidence
// are exposed to the subscriber. The field is never delivered as a slice.
type FlowActionPlan struct {
	views            ActionViews
	selection        *actionSelectionPlan
	limit            int
	long             *FlowActionPlan
	languages        *LanguagePlan
	intervals        *partitionActionsPlan
	parts            *PartitionPlan
	window           *windowPlan
	runs             *RunPlan
	prog             *Program
	options          StreamOptions
	loop             regionKernel
	max, lag         int
	windows          []bool
	histogramEntropy bool
	filterEOF        bool
	deferRawSketch   bool
	closedNative     bool
	b64Pfx           [3]byte
	b64PfxLen        uint8
}

func CompileFlowActions(p *Program, s FlowActionSpec) (*FlowActionPlan, error) {
	o := s.Options
	if p == nil || p.db != nil || len(p.machines) == 0 || s.MaxBytes <= 0 || s.MaxBytes > 65536 || s.Lookahead < 0 || s.Lookahead > 384 || !o.validRoles() {
		return nil, errors.New("ragel: invalid stream action specification")
	}
	if o.EnableMorpheme || o.LazySpectrum || o.EnableZeroSignalFast || o.ContentMinBytes != 0 || o.RoleSkipSubMachines != nil || o.LazyEOFSubMachines != 0 || o.CollectRawLayout || o.CollectDecodedLayout {
		return nil, errors.New("ragel: action requires an independent observation")
	}
	if o.RoleLUT != nil {
		lut := *o.RoleLUT
		o.RoleLUT = &lut
	}
	views := s.Views
	if views&^actionViews != 0 ||
		views != 0 && (s.Partitions == nil || s.Intervals == nil) ||
		views&(LocalAnchor|LocalPrefix) != 0 && s.Window == nil ||
		views&LocalPrefix != 0 && s.Window.Prefix == nil {
		return nil, errors.New("ragel: missing action view dependency")
	}
	s.Views = 0
	a := &FlowActionPlan{histogramEntropy: s.HistogramEntropy, filterEOF: s.FilterEOF, deferRawSketch: s.DeferRawSketch, views: views, languages: s.Languages, parts: s.Partitions, runs: s.Runs, prog: p, max: s.MaxBytes, lag: s.Lookahead}
	a.b64Pfx, a.b64PfxLen = p.b64PriorityPrefix()
	if s.Selection != nil {
		sel, err := compileActionSelection(s)
		if err != nil {
			return nil, err
		}
		a.selection = sel
		if sel.sample != nil {
			a.max += sel.sample.extra
		}
		// A derived interval is already inside the chosen spelling.
		s.Selection = nil
	}
	// The length-dependent entropy stride is selected at commit. Retain
	// only the candidate window values, never enumerate the input at EOF.
	if o.EnableWindowEntropy {
		a.windows = make([]bool, a.max)
		for end := 23; end < min(s.MaxBytes, 512); end += 12 {
			a.windows[end] = true
		}
		for stride := 16; stride <= a.max/32; stride++ {
			for end := 23; end < min(a.max, (stride+1)*32); end += stride {
				a.windows[end] = true
			}
		}
		o.EnableWindowEntropy = false
	}
	o.SkipLegacyMaterialize = true
	a.options = o
	if o.EnableInlineDecode {
		a.lag = max(a.lag, min(inlineBlockCommentBytes, s.MaxBytes)-1)
	}
	a.loop = p.laneKernel(&o)
	// A root whose extent is fixed before dispatch can start at the
	// native frontier. End-only subscribers still receive all tracks.
	// The long variant only removes observers, so this proof is valid
	// on both sides of Through. WithContent has an extra observer and
	// uses the general lane even when it inherits this declaration.
	a.closedNative = a.loop.native && a.loop.liveSubs == 0 &&
		(p.standaloneAutoMask|p.trackStarts[TrackRaw])&^p.cPureDFAMask == 0 &&
		o.EnableInlineDecode && o.CollectMorphology && o.Trailing == nil &&
		a.loop.decodeCap <= DefaultMaxDecodeBytes
	// Only the portable lane accepts an open, growing input. Closed native
	// batches retain their own start/continuation protocol.
	a.loop.native = false
	if s.Window != nil {
		w, err := compileFlowWindow(p, s)
		if err != nil {
			return nil, err
		}
		a.window = w
	}
	if s.Intervals != nil {
		var err error
		a.intervals, err = compilePartitionActions(p, s)
		if err != nil {
			return nil, err
		}
	}
	if d := s.Through; d.Mask != 0 {
		if d.Width < 1 || d.Width > 4096 || d.Mask>>uint(p.numSubMachines) != 0 {
			return nil, errors.New("ragel: invalid action size condition")
		}
		if d.Width < a.max && d.Mask&^a.options.SkipSubMachines != 0 {
			other := *a
			other.options.SkipSubMachines |= d.Mask
			other.loop = p.laneKernel(&other.options)
			other.loop.native = false
			a.limit, a.long = d.Width, &other
		}
	}
	return a, nil
}

type flowActionReader struct {
	stride            *GramStrideReader
	directory         *rangeDirectory
	borrowed          bool
	origin            int
	previous          byte
	lang              [2]*languageCursor
	intervals, local  *intervalReader
	partitioned       bool
	sized             bool // closed column with known length at the first transition
	init              ContextFlag
	parts             *partitionCursor
	plainPart         [1]Partition
	plainFacts        PartitionFacts
	plainPartReady    bool
	parentMask        [4]uint64
	parentMaskValid   bool
	index             *flowWindowIndex
	short             shortDecisions
	decode            flowDecodePolicy
	run               int
	runHit            bool
	plan              *FlowActionPlan
	skipSubs          uint64
	owner             *Program
	lane              *Scratch
	state             scanLoopVars
	raw, roles        []byte
	ownedRaw          []byte
	windows           []float64
	cursor, dropped   int
	status            GrammarStatus
	deferred          bool
	srcBorrowed       bool
	trackOnly         bool
	compactStats      bool
	trackRejected     bool
	partsReady        bool
	indexDeferred     bool
	dirDeferred       bool
	intervalsDeferred bool
	langRawState      uint8 // 0=full/eager, 1=deferred, 2=rootOnly
	langDecState      uint8 // 0=full/eager, 1=deferred, 2=rootOnly
	langAllow         [2]uint16
}

func (a *flowActionReader) reset(plan *FlowActionPlan) {
	a.resetContext(plan, 0)
}
func (a *flowActionReader) resetContext(plan *FlowActionPlan, ctx ContextFlag) {
	a.start(plan, ctx, nil, 0, 0)
}

func (a *flowActionReader) start(plan *FlowActionPlan, ctx ContextFlag, parent *flowActionReader, lo, hi int) {
	// A dormant subscription owns no results. Invalidate both old
	// commitments even if this column never starts a language cursor.
	if z := a.lang[TrackRaw]; z != nil {
		z.closed = false
	}
	if z := a.lang[TrackDecoded]; z != nil {
		z.closed = false
	}
	a.init, a.local, a.partitioned, a.sized = ctx, nil, false, false
	if a.srcBorrowed {
		a.raw = a.ownedRaw[:0]
		a.srcBorrowed = false
	}
	if a.borrowed {
		a.raw = nil
		a.directory = nil
	}
	a.borrowed = parent != nil
	a.origin = 0
	a.previous = 0
	a.decode = flowDecodePolicy{}
	if a.deferred {
		a.raw = a.raw[:0]
		a.cursor, a.dropped, a.status = 0, 0, 0
		a.deferred = false
	} else if a.plan != nil {
		clear(a.raw)
		a.raw = a.raw[:0]
		a.roles = a.roles[:0]
		a.cursor, a.dropped, a.status = 0, 0, 0
	} else {
		if len(a.raw) != 0 {
			a.raw = a.raw[:0]
		}
		a.cursor, a.dropped, a.status = 0, 0, 0
	}
	a.indexDeferred, a.dirDeferred, a.intervalsDeferred, a.partsReady, a.plainPartReady, a.parentMaskValid, a.langRawState, a.langDecState = false, false, false, false, false, false, 0, 0
	a.langAllow = [2]uint16{}
	if parent == nil && plan != nil && plan.intervals != nil {
		if !a.srcBorrowed && cap(a.raw) < plan.max {
			a.raw = make([]byte, 0, plan.max)
		}
		a.plan = plan
		a.short = shortDecisions{}
		a.run, a.runHit = 0, false
		a.deferred = true
		return
	}
	a.initEager(plan, parent, lo, hi, 0, nil, false, 0)
}

func (a *flowActionReader) bindOwnedRaw(plan *FlowActionPlan, buf []byte) {
	if z := a.lang[TrackRaw]; z != nil {
		z.closed = false
	}
	if z := a.lang[TrackDecoded]; z != nil {
		z.closed = false
	}
	a.init, a.local, a.partitioned, a.sized = 0, nil, false, false
	a.borrowed = false
	a.srcBorrowed = false
	a.origin, a.previous = 0, 0
	a.decode = flowDecodePolicy{}
	a.cursor, a.dropped, a.status = 0, 0, 0
	a.indexDeferred, a.dirDeferred, a.intervalsDeferred, a.partsReady, a.plainPartReady, a.parentMaskValid, a.langRawState, a.langDecState = false, false, false, false, false, false, 0, 0
	a.langAllow = [2]uint16{}
	a.plan = plan
	a.short = shortDecisions{}
	a.run, a.runHit = 0, false
	a.raw = buf
	a.deferred = true
}

func (a *flowActionReader) bindBorrowedRaw(plan *FlowActionPlan, src []byte) {
	if !a.srcBorrowed && !a.borrowed && cap(a.raw) > cap(a.ownedRaw) {
		a.ownedRaw = a.raw[:0]
	}
	if z := a.lang[TrackRaw]; z != nil {
		z.closed = false
	}
	if z := a.lang[TrackDecoded]; z != nil {
		z.closed = false
	}
	a.init, a.local, a.partitioned, a.sized = 0, nil, false, false
	a.borrowed = false
	a.srcBorrowed = true
	a.origin, a.previous = 0, 0
	a.decode = flowDecodePolicy{}
	a.cursor, a.dropped, a.status = 0, 0, 0
	a.indexDeferred, a.dirDeferred, a.intervalsDeferred, a.partsReady, a.plainPartReady, a.parentMaskValid, a.langRawState, a.langDecState = false, false, false, false, false, false, 0, 0
	a.langAllow = [2]uint16{}
	a.plan = plan
	a.short = shortDecisions{}
	a.run, a.runHit = 0, false
	a.raw = src
	a.deferred = true
}

func (a *flowActionReader) initEager(plan *FlowActionPlan, parent *flowActionReader, lo, hi int, closedLen int, source *ViewFacts, deferAux bool, decCap int) {
	if !deferAux {
		if plan != nil && plan.intervals != nil && !a.boundEnvelope() {
			if a.intervals == nil {
				a.intervals = new(intervalReader)
			}
			a.intervals.reset(plan.intervals)
		}
		if plan != nil && plan.window != nil {
			if a.index == nil {
				a.index = new(flowWindowIndex)
			}
			a.index.reset(plan.window.windowEdges)
		} else if a.index != nil {
			a.index.reset(nil)
		}
	}
	if plan != nil && plan.parts != nil && !a.partsReady && !a.plainPartReady {
		if a.parts == nil {
			a.parts = new(partitionCursor)
		}
		a.parts.reset(plan.parts)
	}
	a.plan = plan
	a.short = shortDecisions{}
	a.run, a.runHit = 0, false
	if plan == nil {
		return
	}
	if a.owner != plan.prog || (a.lane != nil && a.lane.filterEOF != plan.filterEOF) {
		a.owner = plan.prog
		// A flow program never owns a fallback database.
		a.lane, _ = plan.prog.newScratchOpts(false, plan.filterEOF)
	}
	if a.lane == nil {
		a.status = Invalid
		return
	}
	a.lane.actionEntropy = plan.histogramEntropy
	a.lane.roleSkipSubs = a.skipSubs
	if parent != nil {
		a.directory, a.origin = parent.directory, parent.origin+lo
		if a.directory == nil || lo < 0 || hi <= lo || hi > len(parent.raw) || hi-lo > plan.max {
			a.status = Invalid
			return
		}
		a.raw = parent.raw[lo:hi:hi]
		a.state = scanLoopVars{}
		width := hi - lo
		if a.stride == nil {
			parentNoDec := parent.parentMaskValid && sourceMaskNoDecode(parent.parentMask, width)
			useClosed := closedLen > 0 && plan.closedNative && plan.options.ContentMinBytes == 0 &&
				width >= 5 && width >= plan.options.MinC99Bytes && plan.prog.hasC99Fast()
			if useClosed {
				a.sized = true
				var pm [4]uint64
				for _, b := range a.raw {
					pm[b>>6] |= uint64(1) << (b & 63)
				}
				a.beginClosedNativeMask(width, pm, true, true, decCap)
				a.state.initialColumn = true
				if (plan.windows != nil || plan.options.EnableWindowEntropy) && width >= 48 {
					a.state.nextWinEnd = 23
					a.lane.Stats.MinWinEntropy, a.lane.Stats.MaxWinEntropy = 8, 0
				}
			} else {
				childLoop := plan.loop
				childLoop.native = plan.prog.hasC99Fast()
				plan.prog.prepareLane(a.raw, a.init, &plan.options, a.lane, &a.state, false, regionAuto, &childLoop)
				if parent.parentMaskValid {
					if parentNoDec && plan.options.EnableInlineDecode {
						a.state.noDecode = true
						a.lane.cgoNarrowDone = true
					}
					if plan.options.EnableBase64Peek && sourceMaskNoB64(parent.parentMask, width, plan.b64Pfx, int(plan.b64PfxLen)) {
						a.state.noB64 = true
					}
				}
				a.runHit = scanRunHit(a.raw, plan.runs)
			}
			a.setupDeferredSketch(width)
			a.indexDeferred = plan.window != nil
		} else {
			childLoop := plan.loop
			childLoop.native = false
			plan.prog.prepareLane(a.raw, a.init, &plan.options, a.lane, &a.state, false, regionAuto, &childLoop)
			a.state.bound = a
		}
	} else {
		if plan.window != nil || plan.intervals != nil {
			if a.directory == nil {
				a.directory = new(rangeDirectory)
			}
			a.directory.reset()
		}
		if !a.srcBorrowed && cap(a.raw) < plan.max {
			a.raw = make([]byte, 0, plan.max)
		}
		if closedLen == 0 && plan.options.RoleLUT != nil && cap(a.roles) < plan.max {
			a.roles = make([]byte, 0, plan.max)
		}
		if closedLen == 0 && plan.windows != nil && len(a.windows) < plan.max {
			a.windows = make([]float64, plan.max)
		}
		// Native import on 32-bit targets also reads the initial aggregates.
		a.state = scanLoopVars{}
		if closedLen > 0 {
			// The final spelling length is known. Use the same transition to
			// collect role halves and the selected entropy windows, including
			// when a native span yields midway through the field.
			a.sized = true
			// The column owns a fresh lane and may submit the entire
			// spelling in one dispatch. Suspended states pay the ordinary
			// import cost and retain the larger minimum chunk.
			fresh := closedLen >= 5 && closedLen >= plan.options.MinC99Bytes
			if fresh && plan.closedNative && plan.options.ContentMinBytes == 0 && plan.prog.hasC99Fast() {
				a.beginClosedNative(closedLen, source)
			} else {
				closedLoop := plan.loop
				closedLoop.native = plan.prog.hasC99Fast()
				plan.prog.prepareLane(a.raw[:closedLen], a.init, &plan.options, a.lane, &a.state, fresh, regionAuto, &closedLoop)
				if source != nil && source.Surface.Committed && source.Bytes == closedLen {
					a.applySourceMaskPrune(source.Mask, closedLen, true)
				}
			}
			a.setupDeferredSketch(closedLen)
			// The closed root owns a newly prepared lane. Intervals and
			// resumed columns may carry live automata even at offset zero.
			a.state.initialColumn = true
			if plan.windows != nil && closedLen >= 48 {
				a.state.nextWinEnd = 23
				a.lane.Stats.MinWinEntropy, a.lane.Stats.MaxWinEntropy = 8, 0
			}
		} else {
			plan.prog.prepareLane(a.raw[:plan.max], a.init, &plan.options, a.lane, &a.state, false, regionAuto, &plan.loop)
			// While the column is open its middle can move. Promote one
			// prior role on every second byte until the length is known.
			a.state.half = 0
		}
	}
	a.openLanguagesDeferred()
}

// sourceMaskNoDecode proves from the committed source byte mask that the
// inline multi-layer streaming decoder and narrowing scanner cannot trigger.
func sourceMaskNoDecode(m [4]uint64, n int) bool {
	if m[2]|m[3] != 0 {
		return false
	}
	const core0 = (uint64(1) << 0) | (uint64(1) << '%')
	const core1 = uint64(1) << ('\\' - 64)
	if m[0]&core0 != 0 || m[1]&core1 != 0 {
		return false
	}
	if m[0]&(uint64(1)<<'&') != 0 && m[0]&((uint64(1)<<';')|(uint64(1)<<'#')) != 0 {
		return false
	}
	if n < 512 && m[0]&((uint64(1)<<'\'')|(uint64(1)<<'"')) != 0 {
		return false
	}
	if m[0]&(uint64(1)<<'/') != 0 && m[0]&(uint64(1)<<'*') != 0 {
		return false
	}
	if n >= 5 && m[0]&(uint64(1)<<'$') != 0 && m[1]&(uint64(1)<<('{'-64)) != 0 && m[1]&(uint64(1)<<('}'-64)) != 0 {
		return false
	}
	if n >= 4 && m[0]&(uint64(1)<<'<') != 0 && m[0]&(uint64(1)<<'>') != 0 &&
		m[1]&((uint64(1)<<('x'-64))|(uint64(1)<<('y'-64))|(uint64(1)<<('z'-64))|(uint64(1)<<('X'-64))) != 0 {
		return false
	}
	if n >= 8 && m[0]&(uint64(1)<<'0') != 0 && m[0]&(uint64(1)<<'2') != 0 &&
		m[1]&((uint64(1)<<('x'-64))|(uint64(1)<<('X'-64))) != 0 &&
		m[1]&((uint64(1)<<('e'-64))|(uint64(1)<<('E'-64))) != 0 {
		return false
	}
	return true
}

// sourceMaskNoB64 proves from the committed source byte mask and length that
// Base64 peek extraction cannot emit a decoded span.
func sourceMaskNoB64(m [4]uint64, n int, pfx [3]byte, pfxLen int) bool {
	if n < 12 {
		return true
	}
	if pfxLen == 3 &&
		m[pfx[0]>>6]&(uint64(1)<<(pfx[0]&63)) != 0 &&
		m[pfx[1]>>6]&(uint64(1)<<(pfx[1]&63)) != 0 &&
		m[pfx[2]>>6]&(uint64(1)<<(pfx[2]&63)) != 0 {
		return false
	}
	if n < 16 || m[1]&(uint64(0x3ffffff)<<('A'-64)) == 0 {
		return true
	}
	const b64Punct0 = (uint64(1) << '+') | (uint64(1) << '/') | (uint64(1) << '-') | (uint64(1) << '=')
	const b64Other0 = (uint64(0x3ff) << '0') | b64Punct0
	const b64Other1 = (uint64(0x3ffffff) << ('a' - 64)) | (uint64(1) << ('_' - 64))
	if m[0]&b64Other0 == 0 && m[1]&b64Other1 == 0 {
		return true
	}
	return n < 24 && m[0]&b64Punct0 == 0 && m[1]&(uint64(1)<<('_'-64)) == 0
}

func (a *flowActionReader) applySourceMaskPrune(m [4]uint64, n int, exactMask bool) {
	plan := a.plan
	p := plan.prog
	tr := &a.lane.rawTrack
	for _, pi := range p.killableProds {
		pr := &p.prodDFAs[pi]
		if exactMask && pr.killable && (m[0]&pr.killAllMask[0])|(m[1]&pr.killAllMask[1])|(m[2]&pr.killAllMask[2])|(m[3]&pr.killAllMask[3]) != 0 {
			tr.activeProdMask &^= uint64(1) << pi
			tr.prodStates[pi] = pr.deadState
			continue
		}
		if pr.noEffectPrunable &&
			((m[0]&pr.entryMask[0])|(m[1]&pr.entryMask[1])|(m[2]&pr.entryMask[2])|(m[3]&pr.entryMask[3]) == 0 ||
				(m[0]&pr.effectMask[0])|(m[1]&pr.effectMask[1])|(m[2]&pr.effectMask[2])|(m[3]&pr.effectMask[3]) == 0) {
			tr.activeProdMask &^= uint64(1) << pi
			tr.prodStates[pi] = pr.deadState
		}
	}
	if plan.options.EnableInlineDecode && sourceMaskNoDecode(m, n) {
		a.state.noDecode = true
		a.lane.cgoNarrowDone = true
	}
	if plan.options.EnableBase64Peek && sourceMaskNoB64(m, n, plan.b64Pfx, int(plan.b64PfxLen)) {
		a.state.noB64 = true
	}
}

// beginClosedNative initializes only the frontier read by the first
// raw dispatch. A flow lane is private (newScratch(false)): it has no
// region views, lexer, layout, external positions or lazy subscriptions.
// The native call writes the complete raw accumulators on progress.
// On zero progress advance initializes the empty portable accumulators.
func (a *flowActionReader) beginClosedNative(n int, source *ViewFacts) {
	var m [4]uint64
	valid := source != nil && source.Surface.Committed && source.Bytes == n
	if valid {
		m = source.Mask
	}
	a.beginClosedNativeMask(n, m, valid, valid, 0)
}

func (a *flowActionReader) beginClosedNativeMask(n int, mask [4]uint64, maskValid, exactMask bool, decCap int) {
	plan, sc, lv := a.plan, a.lane, &a.state
	p, o, k := plan.prog, &plan.options, &plan.loop
	if decCap <= 0 || decCap > k.decodeCap {
		decCap = k.decodeCap
	}
	sc.resetStats(n, o)
	sc.roleSkipSubs = a.skipSubs
	sc.content.enabled = 0
	sc.curQuoteByte, sc.curBracketDepth = 0, 0
	tr := &sc.rawTrack
	skip := o.SkipSubMachines | a.skipSubs
	tr.trackKind, tr.skipSubMask = TrackRaw, skip
	tr.resetCore(p.numChains, p.totalStepSlots, a.init, p)
	tr.activateSubs(k.autoSubs&^a.skipSubs, k.liveSubs&^a.skipSubs)
	tr.positions.reset(o.CollectChainPositions)
	lv.bound, lv.n, lv.half = nil, n, n/2
	lv.decLimit = min(n, decCap)
	lv.winStep, lv.nextWinEnd = 12, -1
	if n > 512 {
		lv.winStep = n / 32
	}
	lv.collectMorph, lv.needQB, lv.useC99, lv.closedNative = true, true, true, true
	lv.enableMorpheme, lv.batchStarted, lv.syntaxYield = false, false, false
	lv.initCtx = a.init
	lv.decSketchCur, lv.decTrackCur, lv.b64TrackCur = 0, 0, 0
	lv.decSketchReady, lv.decTrackReady = false, false
	lv.prevRole, lv.rawTrimAcc.firstNonWS, lv.rawTrimAcc.lastNonWS = -1, -1, -1
	if maskValid {
		a.applySourceMaskPrune(mask, n, exactMask)
	}
	if !lv.noDecode {
		ensureStreamDecodeBufs(sc, k.decodeCap, o.CompactLargeOffsets)
		p.initC99Decoder(sc, n, lv.decLimit, k.decodeCap, regionAuto)
	}
	if o.EnableBase64Peek && !lv.noB64 {
		sc.b64State.resetWithPrefix(p.b64PriorityPrefix())
	}
	if o.EnableSketch12 {
		sc.rawSketch.reset()
		sc.statsDirtySketch = true
	}
	sc.statsDirtyMorph, sc.statsDirtyRoles = true, o.RoleLUT != nil
}

const (
	langStateFull        uint8 = 0
	langStateDeferred    uint8 = 1
	langStateRootOnly    uint8 = 2
	langStateRecordsOnly uint8 = 3
)

// SelectLanguages declares the closed subset of LanguagePlan views that this
// consumer may query on track t before materialization. Unselected views are
// not forked during the single language pass. Querying a view outside the
// declared mask falls back safely to full view evaluation.
func (a FlowActions) SelectLanguages(t TrackKind, views uint16) {
	if a.Status() != 0 || a.state.partitioned || a.state.plan.languages == nil || t > TrackDecoded {
		return
	}
	p := a.state.plan.languages
	state := a.state.langRawState
	if t == TrackDecoded {
		state = a.state.langDecState
	}
	if state != langStateDeferred {
		return
	}
	closed := uint16(1)
	for m := views; m != 0; m &= m - 1 {
		v := bits.TrailingZeros16(m)
		if v < len(p.nodes) {
			closed |= p.nodes[v].ancestors
		}
	}
	a.state.langAllow[t] |= closed
}

// Radix evaluates only the compiled RadixSeries on track t without
// materializing the full multi-view languageCursor when not already run.
func (a FlowActions) Radix(t TrackKind) (RadixSeriesFacts, bool) {
	if a.Status() != 0 || t > TrackDecoded || a.state.plan == nil || a.state.plan.languages == nil || a.state.plan.languages.radix == nil {
		return RadixSeriesFacts{}, false
	}
	x := a.state
	var data []byte
	if t == TrackRaw {
		if x.langRawState != langStateDeferred && x.lang[TrackRaw] != nil && x.lang[TrackRaw].closed {
			return x.lang[TrackRaw].cells[0].facts.Radix, true
		}
		data = x.raw[:min(x.cursor, len(x.raw))]
	} else {
		if x.lane == nil || !x.lane.Stats.HasDecoded {
			return RadixSeriesFacts{}, false
		}
		if x.langDecState != langStateDeferred && x.lang[TrackDecoded] != nil && x.lang[TrackDecoded].closed {
			return x.lang[TrackDecoded].cells[0].facts.Radix, true
		}
		data = x.lane.normBuf[:min(x.lane.Stats.NormLen, len(x.lane.normBuf))]
	}
	if mask, ok := x.trackByteMask(t, len(data)); ok && !x.plan.languages.radixCanHit(mask, len(data)) {
		return RadixSeriesFacts{}, true
	}
	return x.plan.languages.radix.eval(data), true
}

// PrefixRecords evaluates only Prefix + RadixRecords on view 0 of track t,
// returning whether the track satisfied the encoded prefix span (Bytes>=12 && Prefix!=0).
// Subsequent RecordEvidence/AlternateRecord calls on view 0 reuse this result
// without running the full multi-view languageCursor.
func (a FlowActions) PrefixRecords(t TrackKind) (bool, bool) {
	if a.Status() != 0 || a.state.partitioned || t > TrackDecoded || a.state.plan == nil || a.state.plan.languages == nil {
		return false, false
	}
	p := a.state.plan.languages
	if p.prefix == nil || p.prefix.Capture != nil || p.records == nil || p.records.Views&1 == 0 {
		return false, false
	}
	x := a.state
	state := &x.langRawState
	if t == TrackDecoded {
		state = &x.langDecState
	}
	if *state == langStateDeferred {
		var data []byte
		if t == TrackRaw {
			data = x.raw[:min(x.cursor, len(x.raw))]
		} else {
			if x.lane == nil || !x.lane.Stats.HasDecoded {
				return false, false
			}
			data = x.lane.normBuf[:min(x.lane.Stats.NormLen, len(x.lane.normBuf))]
		}
		r := x.lang[t]
		if r == nil {
			r = new(languageCursor)
			x.lang[t] = r
		}
		r.reset(p)
		r.allowMask = 1
		r.forkAllow = 1
		if mask, ok := x.trackByteMask(t, len(data)); ok && !p.prefixCanHit(mask) && !p.directCanHit(p.evalHead(data), len(data)) {
			r.cells[0].facts.Bytes = len(data)
			r.closed = true
		} else {
			r.runRecordsOnly(data)
		}
		r.available, r.active = 1, 1
		*state = langStateRecordsOnly
	}
	r := x.lang[t]
	if r == nil || !r.closed {
		return false, false
	}
	f := &r.cells[0].facts
	return f.Bytes >= 12 && f.Prefix != 0, true
}

func (a *flowActionReader) trackByteMask(t TrackKind, n int) ([4]uint64, bool) {
	if n == 0 {
		return [4]uint64{}, true
	}
	if a.lane == nil {
		return [4]uint64{}, false
	}
	var m [4]uint64
	if t == TrackRaw {
		if a.lane.Stats.BytesTotal != n {
			return [4]uint64{}, false
		}
		m = a.lane.Stats.RawByteMask
	} else {
		if !a.lane.Stats.HasDecoded || a.lane.Stats.NormLen != n {
			return [4]uint64{}, false
		}
		m = a.lane.Stats.NormByteMask
	}
	if m[0]|m[1]|m[2]|m[3] == 0 {
		return [4]uint64{}, false
	}
	return m, true
}

func (a *flowActionReader) ensureLanguage(t TrackKind, view int) {
	if a.plan == nil || a.plan.languages == nil || t > TrackDecoded {
		return
	}
	p := a.plan.languages
	if view < 0 || view >= len(p.nodes) {
		return
	}
	state := &a.langRawState
	if t == TrackDecoded {
		state = &a.langDecState
	}
	if *state == langStateFull {
		return
	}
	r := a.lang[t]
	needWiden := *state == langStateRecordsOnly || (*state != langStateDeferred && r != nil && r.allowMask&(uint16(1)<<view) == 0)
	if *state == langStateDeferred || needWiden {
		var data []byte
		if t == TrackRaw {
			data = a.raw[:min(a.cursor, len(a.raw))]
		} else {
			if a.lane == nil {
				return
			}
			if !a.lane.Stats.HasDecoded {
				if r != nil {
					r.closed = false
				}
				*state = langStateFull
				return
			}
			data = a.lane.normBuf[:min(a.lane.Stats.NormLen, len(a.lane.normBuf))]
		}
		if r == nil {
			r = new(languageCursor)
			a.lang[t] = r
		}
		allow := ^uint16(0)
		if !needWiden && a.langAllow[t] != 0 {
			allow = a.langAllow[t] | p.nodes[view].ancestors
		}
		// The first subscriber commits this track, including the paths
		// that diverge. Later requests only select committed results.
		r.reset(p)
		r.allowMask = allow
		if mask, ok := a.trackByteMask(t, len(data)); ok {
			liveAllow := p.liveAllowMask(allow, mask, len(data))
			r.forkAllow = liveAllow
			head := p.evalHead(data)
			if liveAllow == 1 && p.canSkipRoot(mask, data, head) {
				z := &r.cells[0]
				z.facts.Bytes = len(data)
				z.facts.Mask = mask
				z.facts.Head = head
				r.closed = true
				r.available, r.active = 1, 1
				*state = langStateRootOnly
				if r.allowMask == ^uint16(0) {
					*state = langStateFull
				}
				return
			}
		} else {
			r.forkAllow = allow
		}
		r.pushSpan(data)
		r.finish()
		r.available, r.active = r.active, 1
		*state = langStateRootOnly
	}
	// RecordStats counts only requested lanes and their ancestors, even
	// when other branches have already committed their private facts.
	r.active |= r.available & p.nodes[view].ancestors
	if r.active == r.available && r.allowMask == ^uint16(0) {
		*state = langStateFull
	}
}

func (a *flowActionReader) boundEnvelope() bool {
	return a.partsReady && a.parts.anchors != nil
}

func (a *flowActionReader) finishParts(surface SurfaceFacts) {
	a.finishPartsWithMask(surface, nil)
}

func (a *flowActionReader) finishPartsWithMask(surface SurfaceFacts, mask *[4]uint64) {
	if a.deferred && !a.partsReady && a.plan != nil && a.plan.parts != nil {
		p := a.plan.parts
		n := len(a.raw)
		if n <= p.Short && surface.Committed && !surface.Marked {
			a.plainPart[0] = Partition{Start: 0, End: n, Kind: PartPlain}
			a.plainFacts = PartitionFacts{parts: a.plainPart[:], Unclosed: surface.Unclosed, Imbalance: surface.Imbalance}
			a.plainPartReady = true
			return
		}
		if mask != nil && n > 0 {
			effTarget := p.Target
			if n > p.WideAfter && p.Target != p.WideTarget {
				effTarget = p.WideTarget
			}
			if n < effTarget &&
				(mask[0]&^p.plainSafeMask[0])|(mask[1]&^p.plainSafeMask[1])|
					(mask[2]&^p.plainSafeMask[2])|(mask[3]&^p.plainSafeMask[3]) == 0 ||
				n < 2*effTarget &&
					(mask[0]&^p.plainNoCutMask[0])|(mask[1]&^p.plainNoCutMask[1])|
						(mask[2]&^p.plainNoCutMask[2])|(mask[3]&^p.plainNoCutMask[3]) == 0 {
				a.plainPart[0] = Partition{Start: 0, End: n, Kind: PartPlain}
				a.plainFacts = PartitionFacts{parts: a.plainPart[:]}
				a.plainPartReady = true
				return
			}
		}
	}
	a.ensureParts()
	if a.deferred && a.plan.intervals != nil && a.parts.at == 0 && !a.parts.plain(len(a.raw), surface) {
		if a.intervals == nil {
			a.intervals = new(intervalReader)
		}
		a.intervals.reset(a.plan.intervals)
		a.parts.anchors = a.intervals
	}
	a.parts.finish(a.raw, surface)
}
func (a *flowActionReader) ensureParts() {
	if a.plan == nil || a.plan.parts == nil || a.partsReady {
		return
	}
	if a.parts == nil {
		a.parts = new(partitionCursor)
	}
	a.parts.reset(a.plan.parts)
	a.partsReady = true
}

func (a *flowActionReader) materializePartitioned(source *ViewFacts) {
	if !a.deferred || a.plan == nil {
		return
	}
	a.deferred = false
	if source != nil && source.Surface.Committed && source.Bytes == len(a.raw) {
		a.parentMask = source.Mask
		a.parentMaskValid = true
	}
	p := a.plan
	if p.window != nil || p.intervals != nil {
		if a.directory == nil {
			a.directory = new(rangeDirectory)
		}
		a.directory.reset()
		a.dirDeferred = true
	}
	if p.intervals != nil && !a.boundEnvelope() {
		if a.intervals == nil {
			a.intervals = new(intervalReader)
		}
		a.intervals.reset(p.intervals)
		a.intervalsDeferred = true
	}
}

func (a *flowActionReader) materialize(source *ViewFacts) {
	a.materializeMode(false, source)
}

func (a *flowActionReader) materializeFull() {
	a.materializeMode(true, nil)
}

func (a *flowActionReader) materializeMode(full bool, source *ViewFacts) {
	if !a.deferred || a.plan == nil {
		return
	}
	a.deferred = false
	p := a.plan
	n := len(a.raw)
	status, dropped := a.status, a.dropped
	a.roles = a.roles[:0]
	closedLen := 0
	if !full && n > 0 && status == 0 {
		closedLen = n
	}
	a.initEager(p, nil, 0, 0, closedLen, source, closedLen > 0, 0)
	a.status |= status
	a.dropped = dropped
	if a.status != 0 || n == 0 {
		return
	}
	a.raw = a.raw[:n]
	if !full {
		a.indexDeferred = p.window != nil
		a.dirDeferred = p.window != nil || p.intervals != nil
		a.intervalsDeferred = p.intervals != nil && !a.boundEnvelope()
		// The native decoder owns its context and derives these decisions
		// on its first trigger, including while a Go action has the cursor.
		// Only a portable root consumes the independent Go policy summary.
		if p.options.EnableInlineDecode && !a.state.useC99 && !a.state.noDecode {
			a.closedDecisions(source, min(n, p.loop.decodeCap))
		}
		return
	}
	needIntervals := p.intervals != nil
	needWindow := p.window != nil
	needDir := needWindow || needIntervals
	a.indexDeferred = false
	a.dirDeferred = false
	a.intervalsDeferred = false
	needParts := p.parts != nil
	needLang := p.languages != nil && a.langRawState == langStateFull
	needDecode := p.options.EnableInlineDecode
	decodeCap := p.loop.decodeCap
	needRoles := p.options.RoleLUT != nil && p.options.CollectMorphology
	roleLUT := p.options.RoleLUT
	runs := p.runs
	needRunsLoop := runs != nil && needWindow
	for idx := 0; idx < n; idx++ {
		b := a.raw[idx]
		k := idx + 1
		if needLang {
			a.lang[TrackRaw].push(b)
		}
		if needDir {
			a.directory.put(p.intervals, b, idx)
		}
		if needIntervals {
			a.intervals.put(b, k)
		}
		if needParts && k > p.parts.Short && k&15 == 0 {
			a.parts.advance(a.raw[:k], false)
		}
		if needRunsLoop {
			if idx == 0 || a.raw[idx-1] != b {
				a.run = 0
			}
			a.run++
			long := a.run >= runs.threshold && !runs.skip[b]
			a.runHit = a.runHit || long
			a.index.put(b, a.run, long)
		}
		if needDecode && k <= decodeCap {
			a.short.push(b, k)
			a.decode.put(a.local, b, k)
		}
		if needRoles {
			a.roles = append(a.roles, roleLUT[b])
			if k&1 == 0 {
				a.lane.Stats.HeadRoles[a.roles[k/2-1]]++
			}
		}
	}
	if runs != nil && !needWindow {
		a.runHit = scanRunHit(a.raw[:n], runs)
	}
	if p.windows != nil {
		for end := 23; end < n; end++ {
			if p.windows[end] {
				a.windows[end] = computeWin24EntropyBuf(a.raw[end-23:end+1], &a.lane.win24Freq)
			}
		}
	}
}

func (a *flowActionReader) ensureIntervals() {
	if !a.intervalsDeferred || a.plan == nil || a.plan.intervals == nil {
		return
	}
	a.intervalsDeferred = false
	if a.intervals == nil {
		a.intervals = new(intervalReader)
	}
	a.intervals.reset(a.plan.intervals)
	for i, b := range a.raw {
		a.intervals.put(b, i+1)
	}
}

func scanRunHit(raw []byte, runs *RunPlan) bool {
	if runs == nil || runs.threshold <= 0 {
		return false
	}
	t := runs.threshold
	n := len(raw)
	if n < t {
		return false
	}
	if t == 1 {
		for _, b := range raw {
			if !runs.skip[b] {
				return true
			}
		}
		return false
	}
	for pos := t - 1; pos < n; {
		b := raw[pos]
		r := pos + 1
		for r < n && raw[r] == b {
			r++
		}
		if !runs.skip[b] {
			l := pos - 1
			for l >= 0 && raw[l] == b {
				l--
			}
			if r-(l+1) >= t {
				return true
			}
		}
		pos = r + t - 1
	}
	return false
}

func (a *flowActionReader) ensureIndex() {
	if !a.indexDeferred || a.plan == nil || a.plan.window == nil {
		return
	}
	a.indexDeferred = false
	if a.index == nil {
		a.index = new(flowWindowIndex)
	}
	a.index.reset(a.plan.window.windowEdges)
	runs := a.plan.runs
	run := 0
	for i, b := range a.raw {
		long := false
		if runs != nil {
			if i == 0 || a.raw[i-1] != b {
				run = 0
			}
			run++
			long = run >= runs.threshold && !runs.skip[b]
		}
		a.index.put(b, run, long)
	}
}

func (a *flowActionReader) ensureDir() {
	if !a.dirDeferred || a.plan == nil || (a.plan.window == nil && a.plan.intervals == nil) {
		return
	}
	a.dirDeferred = false
	if a.directory == nil {
		a.directory = new(rangeDirectory)
	}
	a.directory.reset()
	for i, b := range a.raw {
		a.directory.put(a.plan.intervals, b, i)
	}
}

func (a *flowActionReader) put(b byte) {
	p := a.plan
	if a.status != 0 || len(a.raw) >= p.max {
		a.dropped++
		if a.status == 0 {
			a.status = Overflow
		}
		return
	}
	a.raw = append(a.raw, b)
	if a.deferred {
		return
	}
	n := len(a.raw)
	a.consumeByte(p, b, n)
	// A short escape is conditioned on the completed column being
	// shorter than 512 symbols. The finite production resolves on the
	// 512th byte or at field close. No earlier decoder guesses that fact.
	if p.intervals == nil && n > p.limit && n-a.cursor >= p.lag+16 && (!p.options.EnableInlineDecode || a.decode.ready(n, p.loop.decodeCap)) {
		a.advance(n - p.lag)
	}
}

func (a *flowActionReader) consumeByte(p *FlowActionPlan, b byte, n int) {
	if p.languages != nil && a.langRawState == langStateFull {
		a.lang[TrackRaw].push(b)
	}
	if p.window != nil || p.intervals != nil {
		a.directory.put(p.intervals, b, n-1)
	}
	if p.intervals != nil {
		a.intervals.put(b, n)
	}
	if p.parts != nil && n > p.parts.Short && n&15 == 0 {
		a.parts.advance(a.raw[:n], false)
	}
	if z := p.runs; z != nil && (!a.runHit || p.window != nil) {
		if n == 1 || a.raw[n-2] != b {
			a.run = 0
		}
		a.run++
		long := a.run >= z.threshold && !z.skip[b]
		a.runHit = a.runHit || long
		if p.window != nil {
			a.index.put(b, a.run, long)
		}
	}
	if p.options.EnableInlineDecode && n <= p.loop.decodeCap {
		a.short.push(b, n)
		a.decode.put(a.local, b, n)
	}
	if p.options.RoleLUT != nil && p.options.CollectMorphology {
		a.roles = append(a.roles, p.options.RoleLUT[b])
		if n&1 == 0 {
			a.lane.Stats.HeadRoles[a.roles[n/2-1]]++
		}
	}
	if p.windows != nil && p.windows[n-1] {
		a.windows[n-1] = computeWin24EntropyBuf(a.raw[n-24:n], &a.lane.win24Freq)
	}
}

func (a *flowActionReader) advance(end int) {
	if end <= a.cursor {
		return
	}
	p, sc, lv := a.plan, a.lane, &a.state
	if a.cursor == 0 && p.long != nil && len(a.raw) > p.limit {
		p = p.long
		a.plan = p
		tr := &sc.rawTrack
		tr.skipSubMask = p.options.SkipSubMachines | a.skipSubs
		sc.roleSkipSubs = a.skipSubs
		tr.activateSubs(p.loop.autoSubs&^a.skipSubs, p.loop.liveSubs&^a.skipSubs)
	}
	if lv.closedNative && lv.initialColumn && a.cursor == 0 && end == lv.n {
		// Native input and decoder share their frontier for this field.
		// A yield, including one at offset zero, continues at the ordinary
		// handoff below, without resubmitting any committed transition.
		newI := p.prog.runC99RawFast(a.raw, 0, &p.options, sc, lv)
		if newI < end {
			if newI == 0 {
				lv.resetRaw()
			}
			p.prog.advanceRaw(a.raw, 0, end, a.init, &p.options, sc, lv, false, newI)
		} else if WorkEnabled {
			sc.work.record(WorkNativeResume, ViewRaw, 0, newI, end)
		}
		a.cursor = end
		return
	}
	lv.n = len(a.raw)
	lv.decLimit = min(a.decode.limit(p.loop.decodeCap), lv.n)
	sc.Stats.BytesTotal = lv.n
	if p.options.EnableInlineDecode {
		sc.sd.decLimit = lv.decLimit
		sc.sd.s0.queryPlusChecked = true
		sc.sd.s0.convertQueryPlus = a.decode.hasHex && !a.decode.space
		if a.cursor == 0 {
			sc.sd.s0.shortFlagsChecked = true
			sc.sd.s0.stripDelimSplit, sc.sd.s0.stripDoubledBS, sc.sd.s0.stripEmptyQuotes, sc.sd.s0.stripEscBraces = a.short.flags(lv.decLimit)
		}
	}
	p.prog.advanceRaw(a.raw, a.cursor, end, a.init, &p.options, sc, lv, false, -1)
	a.cursor = end
}

func (a *flowActionReader) close(gap bool, n int) {
	if a.status != 0 {
		return
	}
	if gap || n != len(a.raw) {
		a.status = Invalid
		return
	}
	sc := a.lane
	if n == 0 {
		a.status = Partial
		return
	}
	a.advance(n)
	if a.sized {
		a.seal()
		return
	}
	p := a.plan
	for j, x := range sc.Stats.HeadRoles {
		sc.Stats.TailRoles[j] -= x
	}
	if p.windows != nil && n >= 48 {
		stride := 12
		if n > 512 {
			stride = n / 32
		}
		sc.Stats.MinWinEntropy = 8
		for end := 23; end < n; end += stride {
			sc.Stats.observeWindowEntropy(a.windows[end])
			if sc.content.enabled != 0 {
				sc.content.window(a.windows[end])
			}
		}
	}
	a.seal()
}
func (a *flowActionReader) seal() {
	p, sc, lv := a.plan, a.lane, &a.state
	p.prog.sealRaw(a.raw, a.init, &p.options, sc, lv)
	p.prog.finishDecodedAndB64Stage(a.raw, a.init, &p.options, sc, lv)
	if a.sized && p.runs != nil {
		// A run of length k requires k-1 equal adjacent pairs.
		if !lv.collectMorph || lv.repeatAdj >= p.runs.threshold-1 {
			a.runHit = scanRunHit(a.raw, p.runs)
		}
	}
	a.closeLanguages()
}

// FlowActions borrows the committed scalar state until CommitField returns.
// Only the Statistics copy and individual results may be retained.
type FlowActions struct{ state *flowActionReader }

func (o FlowOutput) Actions() (FlowActions, bool) {
	if o.field == nil || o.field.actions.plan == nil {
		return FlowActions{}, false
	}
	return FlowActions{&o.field.actions}, true
}
func (a FlowActions) Status() GrammarStatus {
	if a.state == nil || a.state.plan == nil {
		return Invalid
	}
	return a.state.status
}
func (a FlowActions) Results() ActionFacts {
	if a.Status() != 0 || a.state.partitioned {
		return ActionFacts{}
	}
	return a.state.lane.Actions()
}

func (a *flowActionReader) setupDeferredSketch(n int) {
	if a.plan == nil || !a.plan.deferRawSketch || !a.plan.options.EnableSketch12 || n < 5 || n > 65535 {
		return
	}
	sc := a.lane
	if len(a.raw) == n {
		sc.rawSketchKeys = nil
		sc.rawSketchBytes = a.raw
		sc.packedRawKeys = false
		sc.actionSketchKeyOff = 0
		sc.actionSketchPacked = uint16(n)
		sc.actionSketchArena = false
		sc.actionSketchByteRef = 1
		return
	}
	nwords := (n + 3) / 4
	if cap(sc.actionSketchBuf) < nwords {
		sc.actionSketchBuf = make([]uint32, nwords)
	}
	sc.rawSketchKeys = sc.actionSketchBuf[:nwords]
	sc.rawSketchBytes = nil
	sc.packedRawKeys = true
	sc.actionSketchKeyOff = 0
	sc.actionSketchPacked = uint16(n)
	sc.actionSketchArena = false
	sc.actionSketchByteRef = 0
}

// DeferredSketch returns the compact deferred raw gram sketch handle when
// DeferRawSketch is enabled on this action column.
func (a FlowActions) DeferredSketch() DeferredSketch12 {
	if a.Status() != 0 || a.state.partitioned || a.state.lane == nil {
		return DeferredSketch12{}
	}
	sc := a.state.lane
	if sc.actionSketchPacked != 0 {
		if sc.actionSketchByteRef != 0 && len(sc.rawSketchBytes) == int(sc.actionSketchPacked) {
			ak := skKindRawBytes
			if sc.actionSketchArena {
				if sc.actionSketchByteRef == 1 {
					ak = skKindSrcBytes
				} else {
					ak = skKindDecArena
				}
			}
			return makeByteDeferredSketch(sc.rawSketchBytes, sc.actionSketchKeyOff, ak)
		}
		if len(sc.rawSketchKeys) == (int(sc.actionSketchPacked)+3)/4 && sc.rawSketch.cnt == int(sc.actionSketchPacked) {
			return makeKeyDeferredSketch(sc.rawSketchKeys, sc.actionSketchKeyOff, sc.actionSketchPacked, sc.actionSketchArena)
		}
	}
	return DeferredSketch12{}
}

// CopyStatistics writes the committed column into caller-owned storage.
// Reusing a destination never aliases the live lane. An unavailable or
// partitioned column clears the previous value and returns false.
func (a FlowActions) CopyStatistics(dst *StreamStats) bool {
	if dst == nil {
		return false
	}
	if a.Status() != 0 || a.state.partitioned || a.state.lane == nil {
		*dst = StreamStats{}
		return false
	}
	*dst = a.state.lane.Stats
	if dsk := a.DeferredSketch(); dsk.Matches(false) {
		dsk.Write(&dst.RawSketch12, false)
	}
	return true
}

// StatisticsPtr borrows the committed StreamStats until CommitField returns.
// Callers must treat the returned pointer as read-only and never retain it.
func (a FlowActions) StatisticsPtr() (*StreamStats, bool) {
	if a.Status() != 0 || a.state.partitioned || a.state.lane == nil {
		return nil, false
	}
	return &a.state.lane.Stats, true
}

// IsTrackOnly reports whether this action column executed in lightweight
// track-only mode (without morphology/sketch/histogram accumulators).
func (a FlowActions) IsTrackOnly() bool {
	return a.state != nil && a.state.trackOnly
}

// IsCompactStats reports whether this action column populated only the compact
// zero-effects statistics subset rather than the full 256-entry byte histogram.
func (a FlowActions) IsCompactStats() bool {
	return a.state != nil && a.state.compactStats
}

// RejectTrackOnly requests full morphology re-execution for a track-only
// or compact-stats column whose downstream check requires full statistics.
func (a FlowActions) RejectTrackOnly() {
	if a.state != nil {
		a.state.trackRejected = true
	}
}

// IsZeroEffects reports in O(1) whether this single-track raw column produced
// no chains, no slots, no categories, no fences, no decoded/base64 tracks, and
// no flags outside passive (plus any ObserveLiterals/ObserveMasks fact words).
func (a FlowActions) IsZeroEffects(passive *[FlagWords]uint64) bool {
	if a.Status() != 0 || a.state.partitioned || a.state.lane == nil {
		return false
	}
	sc := a.state.lane
	st := &sc.Stats
	if st.HasDecoded || st.B64Len != 0 || st.HasFences {
		return false
	}
	tr := &sc.rawTrack
	if tr.ctx != 0 || tr.dirtyCatMask != 0 || tr.dirtySlotMask[0]|tr.dirtySlotMask[1] != 0 {
		return false
	}
	p := a.state.plan.prog
	if p.numChains > DirtyChainWords*64 {
		return false
	}
	for w := 0; w < DirtyChainWords; w++ {
		if tr.dirtyChainMask[w] != 0 {
			return false
		}
	}
	if fw := tr.dirtyFlagWords &^ p.factWord; fw != 0 {
		for fw != 0 {
			w := bits.TrailingZeros32(fw)
			fw &= fw - 1
			var allow uint64
			if passive != nil && w < FlagWords {
				allow = passive[w]
			}
			if tr.flags[w]&^allow != 0 {
				return false
			}
		}
	}
	return true
}

// HistogramEntropy returns a committed reduction. A false result means
// there was no subscription, no complete histogram, or the column exceeded
// the table bound. It never starts a reduction on demand.
func (a FlowActions) HistogramEntropy() (float64, bool) {
	if a.Status() != 0 || a.state.partitioned || a.state.lane == nil || !a.state.plan.histogramEntropy {
		return 0, false
	}
	sc := a.state.lane
	return sc.cachedRawEntropy, sc.hasRawEntropy
}

func (a FlowActions) Statistics() StreamStats {
	var dst StreamStats
	a.CopyStatistics(&dst)
	return dst
}
func (a FlowActions) Coordinates() DecodedCoordinates {
	if a.Status() != 0 || a.state.partitioned {
		return DecodedCoordinates{}
	}
	return a.state.lane.Coordinates()
}
func (a FlowActions) Literals(t TrackKind) LiteralProjection {
	if a.Status() != 0 || a.state.partitioned || t > TrackBase64 {
		return LiteralProjection{}
	}
	sc := a.state.lane
	n := sc.Stats.BytesTotal
	if t == TrackDecoded {
		n = sc.Stats.NormLen
	} else if t == TrackBase64 {
		n = sc.Stats.B64Len
	}
	return sc.ProjectLiterals(t, n)
}

// Repetition distinguishes a negative observation from no subscription.
func (a FlowActions) Repetition() (bool, bool) {
	if a.Status() != 0 || a.state.plan.runs == nil {
		return false, false
	}
	return a.state.runHit, true
}
