package ragel

import "errors"

// ActionSelectionSpec controls a length-dependent spelling before
// partition and action execution. A late trigger can select earlier runs.
// MaxPending bounds the uncommitted suffix, never the source statistics.
type ActionSelectionSpec struct {
	Sample              *ActionSampleSpec
	Runs                *RunPlan
	Minimum, MaxPending int
	SplitAtMinimum      bool
}
type actionSelectionPlan struct {
	ActionSelectionSpec
	sample            *actionSamplePlan
	originalAtMinimum bool
	source            *FlowActionPlan
}

func compileActionSelection(s FlowActionSpec) (*actionSelectionPlan, error) {
	p := s.Selection
	if p.Runs == nil || p.Runs.keep < 1 || p.Minimum < 1 || p.Minimum > s.MaxBytes || p.MaxPending < p.Minimum || p.MaxPending > 16<<20 || s.Partitions == nil || s.Intervals == nil {
		return nil, errors.New("ragel: invalid action selection")
	}
	sample, err := compileActionSample(p.Sample, s)
	if err != nil {
		return nil, err
	}
	q := &actionSelectionPlan{ActionSelectionSpec: *p, sample: sample}
	q.Sample = nil
	return q, nil
}

// WithSplitAtMinimum specializes the choice at exactly Minimum before
// execution. The optional partition condition distinguishes a size policy
// applying to every document from one limited to multi-part input. All
// transition tables and subordinate plans remain shared and immutable.
func (p *FlowActionPlan) WithSplitAtMinimum(requireSplit bool) (*FlowActionPlan, error) {
	if p == nil || p.selection == nil {
		return nil, errors.New("ragel: no selection policy")
	}
	if !p.selection.originalAtMinimum && p.selection.SplitAtMinimum == requireSplit {
		return p, nil
	}
	variant, selection := *p, *p.selection
	selection.SplitAtMinimum = requireSplit
	selection.originalAtMinimum = false
	variant.selection = &selection
	return &variant, nil
}

// ActionSpelling is detached. The distribution of the entire field is
// reported separately when the selected syntax view is shorter.
type ActionSpelling struct {
	Width, SourceWidth int
	Reduced, Sampled   bool
	SourceMeasured     bool
	SourceEntropy      float64
}

func (o FlowOutput) ActionSpelling() ActionSpelling {
	f := o.field
	if f == nil || f.actions.plan == nil {
		return ActionSpelling{}
	}
	if f.selActive && f.actions.plan.selection != nil {
		return f.selection.report
	}
	n := f.actionSource().Bytes
	return ActionSpelling{Width: n, SourceWidth: n}
}

// Before the first deletion the source and the candidate have identical
// states. Freeze that action frontier, including its pending lookahead.
// If the trigger arrives, resume at the first retained suffix byte. If
// not, submit the pending source once. Neither path restarts a matcher.
type actionSelection struct {
	fixed            *fixedSample
	sampler          actionSample
	plan             *actionSelectionPlan
	runs             RunCursor
	pending          []byte
	reduced, holding bool
	shadow           *GrammarStream
	boundary         *partitionCursor
	minimum          *flowActionReader
	minimumAvailable bool
	minimumSource    bool
	source           *flowActionReader
	sourceActive     bool
	report           ActionSpelling
}

func (v *actionSelection) reset(p *actionSelectionPlan) {
	if len(v.pending) != 0 {
		clear(v.pending)
		v.pending = v.pending[:0]
	}
	if v.source != nil && v.source.plan != nil {
		v.source.reset(nil)
	}
	if v.minimum != nil && v.minimum.plan != nil {
		v.minimum.reset(nil)
	}
	if v.shadow != nil && v.shadow.plan != nil {
		v.shadow.Reset(nil, nil)
	}
	if v.fixed != nil && v.fixed.width != 0 {
		v.fixed.reset(nil, 0)
	}
	v.plan = p
	v.reduced = false
	v.holding = false
	v.minimumAvailable = false
	v.minimumSource = false
	v.sourceActive = false
	v.report = ActionSpelling{}
	if p != nil {
		v.runs = RunCursor{plan: p.Runs, gaps: v.runs.gaps[:0]}
		v.sampler.reset(p.sample)
	} else {
		v.runs = RunCursor{gaps: v.runs.gaps[:0]}
		v.sampler.reset(nil)
	}
}

func (v *actionSelection) fork(f *flowField, s *GrammarStream) {
	v.holding = true
	// Only short-view partition selection needs the prefix's lexical
	// state. The separate expression and token subscriptions remain on
	// the physical field. No event may escape this private fork.
	field, lane := &s.field.Raw, &s.raw
	if f.effective != nil && f.alias == RawView && s.field.Derived.View != RawView {
		field, lane = &s.field.Derived, &s.derived
	}
	if field.Bytes >= f.actions.plan.parts.Short {
		return
	}
	if v.shadow == nil {
		v.shadow = new(GrammarStream)
	}
	g := v.shadow
	g.Reset(s.plan, nil)
	g.raw = *lane
	g.field.Raw = *field
	g.field.Raw.Expr = ExpressionFacts{}
	g.listeners = f
}

func (v *actionSelection) emit(f *flowField, b byte) {
	a := &f.actions
	if g := v.shadow; g != nil && g.plan != nil && len(a.raw) < a.plan.parts.Short {
		n := g.field.Raw.Bytes
		g.raw.consume(g, &g.field.Raw, b, n, n+1)
	}
	v.send(a, b)
}

func (v *actionSelection) put(f *flowField, b byte) {
	v.submit(f, f.stream, b)
}

// plainSliceBudget returns the O(1) upper bound of bytes that can enter
// fused C99 plain-selection scanning without running a Go pre-scan.
func (v *actionSelection) plainSliceBudget(a *flowActionReader, srcLen int) int {
	p := v.plan
	if srcLen == 0 || v.holding || (v.fixed != nil && v.fixed.width != 0) || p == nil || p.sample == nil || a.status != 0 {
		return 0
	}
	if v.reduced && v.shadow != nil && v.shadow.plan != nil && len(a.raw) < a.plan.parts.Short {
		return 0
	}
	if p.source != nil && v.sourceActive {
		return 0
	}
	capN := p.sample.MaxSource - v.sampler.n
	if p.source != nil {
		if remSrc := p.sample.limit - v.runs.at; remSrc < capN {
			capN = remSrc
		}
	}
	if capN <= 0 {
		return 0
	}
	if capN > srcLen {
		capN = srcLen
	}
	return capN
}

// plainSliceLimit returns the longest prefix of src that can be ingested
// in bulk without triggering run omission, holding, overflow, or source fork.
func (v *actionSelection) plainSliceLimit(a *flowActionReader, src []byte) int {
	capN := v.plainSliceBudget(a, len(src))
	if capN == 0 {
		return 0
	}
	p := v.plan
	keep := p.Runs.keep
	skip := &p.Runs.skip
	c := &v.runs
	lead := 0
	if c.at > 0 {
		curRun := c.at - c.start
		last := c.last
		for lead < capN && src[lead] == last {
			lead++
		}
		if !skip[last] && curRun+lead > keep {
			rem := keep - curRun
			if rem < 0 {
				return 0
			}
			return rem
		}
	}
	t := keep + 1
	for pos := lead + t - 1; pos < capN; {
		b := src[pos]
		if b != src[pos-1] {
			if pos+1 >= capN || src[pos+1] != b {
				pos += t
				continue
			}
		}
		r := pos + 1
		for r < capN && src[r] == b {
			r++
		}
		if !skip[b] {
			l := pos - 1
			for l >= lead && src[l] == b {
				l--
			}
			if r-(l+1) >= t {
				return (l + 1) + keep
			}
		}
		pos = r + t - 1
	}
	return capN
}

// submitPlainSlice ingests a validated run-free chunk directly into RunCursor
// frequency counts and actionSample without per-byte submit overhead.
func (v *actionSelection) submitPlainSlice(f *flowField, src []byte) {
	n := len(src)
	if n == 0 {
		return
	}
	c := &v.runs
	if c.at > 0 {
		// Flush previous run counts up to c.at; re-open tail run below.
		c.counts[c.last] += c.at - c.start
	}
	counts := &c.counts
	for _, b := range src {
		counts[b]++
	}
	last := src[n-1]
	tail := 1
	for i := n - 2; i >= 0 && src[i] == last; i-- {
		tail++
	}
	prevAt := c.at
	c.at = prevAt + n
	if tail == n && prevAt > 0 && c.last == last {
		// Tail run continues across boundary; back out its count into open run [c.start, c.at).
		c.counts[last] -= c.at - c.start
	} else {
		c.start = c.at - tail
		c.counts[last] -= tail
	}
	c.last = last
	v.sampler.putSlice(&f.actions, src)
}

// A borrowed lexical prefix is needed only when a reduction actually
// branches. It is never stored in the action workspace.
func (v *actionSelection) submit(f *flowField, src *GrammarStream, b byte) {
	c, p := &v.runs, v.plan
	if c.at != 0 && c.last != b {
		c.closeRun(c.last, c.at)
	}
	c.last = b
	c.at++
	if p.source != nil {
		if !v.sourceActive && (p.sample != nil && c.at > p.sample.limit || v.fixed != nil && v.fixed.width != 0) {
			v.forkSource(&f.actions)
		}
		if v.sourceActive {
			v.source.sourceByte(b)
		}
	}
	length := c.at - c.start
	omit := length > p.Runs.keep && !p.Runs.skip[b]
	if f.actions.status != 0 {
		f.actions.dropped++
		return
	}
	if v.reduced {
		if !omit {
			v.emit(f, b)
		}
		return
	}
	if z := v.fixed; z != nil && z.width != 0 {
		if c.at == 1 {
			v.fork(f, src)
		}
		z.put(c.at-1, b)
		// The alternate spelling cannot be selected after maxView.
		// Keep only its committed non-repeated symbols up to that limit.
		if !omit && len(v.pending) < p.Runs.maxView {
			v.pending = append(v.pending, b)
		}
		return
	}
	if !v.holding {
		if !omit {
			v.send(&f.actions, b)
			return
		}
		v.fork(f, src)
	}
	if len(v.pending) == p.MaxPending {
		f.actions.status = Overflow
		f.actions.dropped += len(v.pending) + 1
		return
	}
	v.pending = append(v.pending, b)
	if c.at > p.Minimum && (c.hit || omit && length >= p.Runs.threshold) {
		if c.overflow {
			f.actions.status = Overflow
			return
		}
		deleted := c.deleted
		if omit {
			deleted += length - p.Runs.keep
		}
		v.commit(f, deleted, nil)
	}
}

// The open run is absent from gaps. deleted already includes its tail.
func (v *actionSelection) commit(f *flowField, deleted int, source *flowActionReader) {
	if v.plan.source != nil && !v.sourceActive && source == nil {
		v.forkSource(&f.actions)
	}
	v.reduced, v.holding = true, false
	base := len(f.actions.raw)
	if v.sampler.plan != nil {
		base = v.sampler.n
	}
	from := 0
	last := 0
	for _, gap := range v.runs.gaps {
		until := gap.end + last - base
		for _, b := range v.pending[from:until] {
			if source != nil {
				source.put(b)
			}
			v.emit(f, b)
		}
		from = gap.end + gap.skip - base
		if source != nil {
			for _, b := range v.pending[until:from] {
				source.put(b)
			}
		}
		last = gap.skip
	}
	end := len(v.pending) - (deleted - last)
	for _, b := range v.pending[from:end] {
		if source != nil {
			source.put(b)
		}
		v.emit(f, b)
	}
	if source != nil {
		for _, b := range v.pending[end:] {
			source.put(b)
		}
	}
	clear(v.pending)
	v.pending = v.pending[:0]
}

func (v *actionSelection) send(a *flowActionReader, b byte) {
	if v.sampler.plan != nil {
		v.sampler.put(a, b)
	} else {
		a.put(b)
	}
}
func (v *actionSelection) finish(f *flowField, s SurfaceFacts) (int, SurfaceFacts) {
	width, surface := v.resolve(f, s)
	if f.actions.status == 0 && v.sampler.plan != nil {
		if v.sampler.finish(&f.actions) {
			v.report.Sampled = true
			width = len(f.actions.raw)
			v.report.Width = width
		}
	}
	return width, surface
}
func (v *actionSelection) resolve(f *flowField, s SurfaceFacts) (int, SurfaceFacts) {
	c := &v.runs
	a := &f.actions
	width := c.at
	v.report = ActionSpelling{Width: width, SourceWidth: width}
	if a.status != 0 || !v.holding && !v.reduced {
		return width, s
	}
	source := c.Finish()
	if z := v.fixed; z != nil && z.width != 0 {
		if z.width != width {
			a.status |= Invalid
			return width, s
		}
		if source.Overflow || !source.Matched {
			z.finish(a)
			v.report.Width = len(a.raw)
			v.report.Sampled = true
			if source.Matched {
				v.report.SourceEntropy = source.Entropy
			}
			v.report.SourceMeasured = source.Matched
			return v.report.Width, s
		}
		if source.ViewWidth != len(v.pending) {
			a.status |= Overflow
			return width, s
		}
		v.holding, v.reduced = false, true
		for _, b := range v.pending {
			v.emit(f, b)
		}
	}
	if source.Overflow {
		a.status = Overflow
		return width, s
	}
	if v.holding {
		choose := source.Matched && width >= v.plan.Minimum
		if choose && v.plan.SplitAtMinimum && width == v.plan.Minimum {
			// At this one width, the original split itself is a condition.
			if v.boundary == nil {
				v.boundary = new(partitionCursor)
			}
			v.boundary.reset(a.plan.parts)
			v.boundary.finish(append(a.raw, v.pending...), s)
			choose = v.boundary.facts.Count() > 1
		}
		if !choose {
			for _, b := range v.pending {
				v.send(a, b)
			}
			return width, s
		}
		var alternate *flowActionReader
		if v.plan.originalAtMinimum && width == v.plan.Minimum {
			if v.minimum == nil {
				v.minimum = new(flowActionReader)
			}
			alternate = v.minimum
			if !alternate.forkPending(a) {
				a.status |= Invalid
				return width, s
			}
		}
		v.commit(f, c.deleted, alternate)
		if alternate != nil {
			alternate.parts.finish(alternate.raw, s)
			if alternate.parts.facts.Status != 0 {
				a.status |= alternate.parts.facts.Status
				return width, s
			}
			v.minimumAvailable = alternate.parts.facts.Count() == 1
			v.minimumSource = v.plan.source != nil
			if v.minimumAvailable || v.minimumSource {
				alternate.close(false, width)
			}
		}
	}
	v.report = ActionSpelling{Width: source.ViewWidth, SourceWidth: width, Reduced: true, SourceMeasured: true, SourceEntropy: source.Entropy}
	if source.ViewWidth <= a.plan.parts.Short {
		g := v.shadow
		if g == nil || g.field.Raw.Bytes != source.ViewWidth {
			a.status = Invalid
			return width, s
		}
		l, w := &g.raw, &g.field.Raw
		if pending := l.right | l.suffix; pending != 0 {
			l.accept(g, w, pending, w.Bytes)
		}
		if t := g.plan.surface; t != nil {
			l.finishSurface(t, w)
		}
		s = w.Surface
	}
	return source.ViewWidth, s
}
