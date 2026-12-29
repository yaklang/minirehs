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
	Window              *FlowWindowSpec
	Runs                *RunPlan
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
	views     ActionViews
	selection *actionSelectionPlan
	limit     int
	long      *FlowActionPlan
	languages *LanguagePlan
	intervals *partitionActionsPlan
	parts     *PartitionPlan
	window    *windowPlan
	runs      *RunPlan
	prog      *Program
	options   StreamOptions
	loop      regionKernel
	max, lag  int
	windows   []bool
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
	a := &FlowActionPlan{views: views, languages: s.Languages, parts: s.Partitions, runs: s.Runs, prog: p, max: s.MaxBytes, lag: s.Lookahead}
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
	directory        *rangeDirectory
	borrowed         bool
	origin           int
	previous         byte
	lang             [2]*languageCursor
	intervals, local *intervalReader
	partitioned      bool
	init             ContextFlag
	parts            *partitionCursor
	index            *flowWindowIndex
	short            shortDecisions
	decode           flowDecodePolicy
	run              int
	runHit           bool
	plan             *FlowActionPlan
	owner            *Program
	lane             *Scratch
	state            scanLoopVars
	raw, roles       []byte
	windows          []float64
	cursor, dropped  int
	status           GrammarStatus
}

func (a *flowActionReader) reset(plan *FlowActionPlan) {
	a.resetContext(plan, 0)
}
func (a *flowActionReader) resetContext(plan *FlowActionPlan, ctx ContextFlag) {
	a.start(plan, ctx, nil, 0, 0)
}

func (a *flowActionReader) start(plan *FlowActionPlan, ctx ContextFlag, parent *flowActionReader, lo, hi int) {
	a.init, a.local, a.partitioned = ctx, nil, false
	if a.borrowed {
		a.raw = nil
		a.directory = nil
	}
	a.borrowed = parent != nil
	a.origin = 0
	a.previous = 0
	a.decode = flowDecodePolicy{}
	if plan != nil && plan.intervals != nil {
		if a.intervals == nil {
			a.intervals = new(intervalReader)
		}
		a.intervals.reset(plan.intervals)
	}
	if a.plan != nil {
		clear(a.raw)
		a.raw = a.raw[:0]
		a.roles = a.roles[:0]
		a.cursor, a.dropped, a.status = 0, 0, 0
	}
	if plan != nil && plan.window != nil {
		if a.index == nil {
			a.index = new(flowWindowIndex)
		}
		a.index.reset(plan.window.windowEdges)
	} else if a.index != nil {
		a.index.reset(nil)
	}
	if plan != nil && plan.parts != nil {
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
	}
	if a.lane == nil {
		a.status = Invalid
		return
	}
	if parent != nil {
		a.directory, a.origin = parent.directory, parent.origin+lo
		if a.directory == nil || lo < 0 || hi <= lo || hi > len(parent.raw) || hi-lo > plan.max {
			a.status = Invalid
			return
		}
		a.raw = parent.raw[lo:hi:hi]
		a.state = scanLoopVars{}
		plan.prog.prepareLane(a.raw, ctx, &plan.options, a.lane, &a.state, false, regionAuto, &plan.loop)
		if plan.languages != nil || plan.runs != nil || plan.window != nil {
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
		if plan.options.RoleLUT != nil && cap(a.roles) < plan.max {
			a.roles = make([]byte, 0, plan.max)
		}
		if plan.windows != nil && len(a.windows) < plan.max {
			a.windows = make([]float64, plan.max)
		}
		a.state = scanLoopVars{}
		plan.prog.prepareLane(a.raw[:plan.max], a.init, &plan.options, a.lane, &a.state, false, regionAuto, &plan.loop)
		// Role membership in the two halves moves only to the right. When
		// the second byte of each pair arrives, promote one prior role.
		a.state.half = 0
	}
	a.lane.decodedLanguages = nil
	if plan.languages != nil {
		for i := range a.lang {
			if a.lang[i] == nil {
				a.lang[i] = new(languageCursor)
			}
			a.lang[i].reset(plan.languages)
		}
		a.lane.decodedLanguages = a.lang[TrackDecoded]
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
	if p.languages != nil {
		a.lang[TrackRaw].push(b)
	}
	n := len(a.raw)
	if p.window != nil || p.intervals != nil {
		a.directory.put(p.intervals, b, n-1)
	}
	if p.intervals != nil {
		a.intervals.put(b, n)
	}
	if p.parts != nil && n > p.parts.Short && n&15 == 0 {
		a.parts.advance(a.raw, false)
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
	// A short escape is conditioned on the completed column being
	// shorter than 512 symbols. The finite production resolves on the
	// 512th byte or at field close. No earlier decoder guesses that fact.
	if p.intervals == nil && n > p.limit && n-a.cursor >= p.lag+16 && (!p.options.EnableInlineDecode || a.decode.ready(n, p.loop.decodeCap)) {
		a.advance(n - p.lag)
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
	p.prog.advanceRaw(a.raw, a.cursor, end, a.init, &p.options, sc, lv, false)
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
	if p.languages != nil {
		a.lang[0].finish()
		a.lang[1].finish()
		sc.decodedLanguages = nil
	}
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
func (a FlowActions) Statistics() StreamStats {
	if a.Status() != 0 || a.state.partitioned {
		return StreamStats{}
	}
	return a.state.lane.Stats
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
