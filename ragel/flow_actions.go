package ragel

import "errors"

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
	HistogramEntropy    bool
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
	closedNative     bool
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
	a := &FlowActionPlan{histogramEntropy: s.HistogramEntropy, views: views, languages: s.Languages, parts: s.Partitions, runs: s.Runs, prog: p, max: s.MaxBytes, lag: s.Lookahead}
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
	syntax, applied   *SyntaxOptions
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
	index             *flowWindowIndex
	short             shortDecisions
	decode            flowDecodePolicy
	run               int
	runHit            bool
	plan              *FlowActionPlan
	owner             *Program
	lane              *Scratch
	state             scanLoopVars
	raw, roles        []byte
	windows           []float64
	cursor, dropped   int
	status            GrammarStatus
	deferred          bool
	partsReady        bool
	indexDeferred     bool
	dirDeferred       bool
	intervalsDeferred bool
	langRawState      uint8 // 0=full/eager, 1=deferred, 2=rootOnly
	langDecState      uint8 // 0=full/eager, 1=deferred, 2=rootOnly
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
	} else if len(a.raw) != 0 {
		a.raw = a.raw[:0]
		a.cursor, a.dropped, a.status = 0, 0, 0
	}
	a.indexDeferred, a.dirDeferred, a.intervalsDeferred, a.partsReady, a.langRawState, a.langDecState = false, false, false, false, 0, 0
	if parent == nil && plan != nil && plan.intervals != nil {
		if cap(a.raw) < plan.max {
			a.raw = make([]byte, 0, plan.max)
		}
		a.plan = plan
		a.short = shortDecisions{}
		a.run, a.runHit = 0, false
		a.deferred = true
		return
	}
	a.initEager(plan, parent, lo, hi, 0)
}

func (a *flowActionReader) initEager(plan *FlowActionPlan, parent *flowActionReader, lo, hi int, closedLen int) {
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
	if plan != nil && plan.parts != nil && !a.partsReady {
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
	if a.owner != plan.prog {
		a.owner = plan.prog
		// A flow program never owns a fallback database.
		a.lane, _ = plan.prog.newScratch(false)
		a.applied = nil
	}
	if a.lane == nil {
		a.status = Invalid
		return
	}
	if a.syntax != a.applied {
		var opts SyntaxOptions
		if a.syntax != nil {
			opts = *a.syntax
		}
		a.lane.configureSyntax(opts, nil)
		a.applied = a.syntax
	}
	a.lane.actionEntropy = plan.histogramEntropy
	if parent != nil {
		a.directory, a.origin = parent.directory, parent.origin+lo
		if a.directory == nil || lo < 0 || hi <= lo || hi > len(parent.raw) || hi-lo > plan.max {
			a.status = Invalid
			return
		}
		a.raw = parent.raw[lo:hi:hi]
		a.state = scanLoopVars{}
		childLoop := plan.loop
		if a.stride == nil {
			childLoop.native = plan.prog.hasC99Fast()
			plan.prog.prepareLane(a.raw, a.init, &plan.options, a.lane, &a.state, false, regionAuto, &childLoop)
			a.indexDeferred = plan.window != nil
			a.runHit = scanRunHit(a.raw, plan.runs)
		} else {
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
		if cap(a.raw) < plan.max {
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
				a.beginClosedNative(closedLen)
			} else {
				closedLoop := plan.loop
				closedLoop.native = plan.prog.hasC99Fast()
				plan.prog.prepareLane(a.raw[:closedLen], a.init, &plan.options, a.lane, &a.state, fresh, regionAuto, &closedLoop)
			}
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

// beginClosedNative initializes only the frontier read by the first
// raw dispatch. A flow lane is private (newScratch(false)): it has no
// region views, lexer, layout, external positions or lazy subscriptions.
// The native call writes the complete raw accumulators on progress.
// On zero progress advance initializes the empty portable accumulators.
func (a *flowActionReader) beginClosedNative(n int) {
	plan, sc, lv := a.plan, a.lane, &a.state
	p, o, k := plan.prog, &plan.options, &plan.loop
	sc.resetStats(n, o)
	sc.content.enabled = 0
	sc.curQuoteByte, sc.curBracketDepth = 0, 0
	tr := &sc.rawTrack
	tr.trackKind, tr.skipSubMask = TrackRaw, o.SkipSubMachines
	tr.resetCore(p.numChains, p.totalStepSlots, a.init, p)
	tr.activateSubs(k.autoSubs, k.liveSubs)
	tr.positions.reset(o.CollectChainPositions)
	lv.bound, lv.n, lv.half = nil, n, n/2
	lv.decLimit = min(n, k.decodeCap)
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
	ensureStreamDecodeBufs(sc, k.decodeCap, o.CompactLargeOffsets)
	p.initC99Decoder(sc, n, lv.decLimit, k.decodeCap, regionAuto)
	if o.EnableBase64Peek {
		sc.b64State.resetWithPrefix(p.b64PriorityPrefix())
	}
	if o.EnableSketch12 {
		sc.rawSketch.reset()
		sc.statsDirtySketch = true
	}
	sc.statsDirtyMorph, sc.statsDirtyRoles = true, o.RoleLUT != nil
}

const (
	langStateFull     uint8 = 0
	langStateDeferred uint8 = 1
	langStateRootOnly uint8 = 2
)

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
	if *state == langStateDeferred {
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
		// The first subscriber commits this track, including the paths
		// that diverge. Later requests only select committed results.
		r.reset(p)
		r.pushSpan(data)
		r.finish()
		r.available, r.active = r.active, 1
		*state = langStateRootOnly
	}
	// RecordStats counts only requested lanes and their ancestors, even
	// when other branches have already committed their private facts.
	r.active |= r.available & p.nodes[view].ancestors
	if r.active == r.available {
		*state = langStateFull
	}
}

func (a *flowActionReader) boundEnvelope() bool {
	return a.partsReady && a.parts.anchors != nil
}

func (a *flowActionReader) finishParts(surface SurfaceFacts) {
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

func (a *flowActionReader) materializePartitioned() {
	if !a.deferred || a.plan == nil {
		return
	}
	a.deferred = false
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
	a.initEager(p, nil, 0, 0, closedLen)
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
		if p.options.EnableInlineDecode && !a.state.useC99 {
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
	if !a.intervalsDeferred || a.plan == nil || a.plan.intervals == nil || a.intervals == nil {
		return
	}
	a.intervalsDeferred = false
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
	if !a.indexDeferred || a.plan == nil || a.plan.window == nil || a.index == nil {
		return
	}
	a.indexDeferred = false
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
	if !a.dirDeferred || a.plan == nil || a.directory == nil {
		return
	}
	a.dirDeferred = false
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
		tr.skipSubMask = p.options.SkipSubMachines
		tr.activateSubs(p.loop.autoSubs, p.loop.liveSubs)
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
