package ragel

import "errors"

// FlowPart is a caller-assigned production ID. Part zero is reserved for
// standalone projection. Compiled plans use a bounded direct dispatch.
type FlowPart uint8

const (
	FlowContent FlowPart = 0
	flowParts            = 64
)

// FlowBinding binds one production to a role and optional projections.
// An omitted projection is unknown, including when its result would be
// zero. Forms run on the same bytes as the baseline lexer.
type FlowBinding struct {
	// Effective binds actions and sampled grams to the decoded spelling
	// declared by the field, or its raw spelling when no decoder applies.
	// The physical grammar, phrase and name observers retain both views.
	Effective bool
	// RetainSource declares an independent original-spelling action result
	// for recoverable transform failures. The winning track is selected at
	// commit. It never recovers a budget failure or an incomplete source.
	RetainSource bool
	// OriginalActions requests the physical spelling on an effective
	// column in addition to normal recovery. If untouched both observations
	// borrow the same action result. They are never reconstructed at readout.
	OriginalActions bool
	// Actions is an optional compiled event consumer for this part.
	Actions *FlowActionPlan
	// GramSample uses source symbols plus shared decoder events.
	GramSample *GramSamplePlan
	// GramStride is a signed sequence over the submitted source. It
	// requires a single, contiguous field with an announced final extent.
	GramStride *GramStridePlan
	// Phrase is run by the field cursor on each distinct spelling.
	// Scalar-only projection helpers do not request this grammar.
	Phrase    *PhrasePlan
	Part      FlowPart
	Role      Role
	Forms     *ASCIIClassifier
	WholeWord *WordPlan
	Exact     *ExactWords
	Rollup    *RollupPlan
	// Distribution supersedes Rollup on wider columns. Declaring both
	// would compute overlapping statistics for the same view.
	Distribution *DistributionPlan
}

type FlowSchema struct {
	Sources   []FlowSource
	Grammar   Schema
	Bindings  []FlowBinding
	MaxFields int
}

type flowRoute struct {
	language                          *valueLanguage
	symbols                           *columnReductionSpec
	syntax                            *SyntaxOptions
	effective, retainSource, original bool
	actions                           *FlowActionPlan
	grams                             *GramSamplePlan
	stride                            *GramStridePlan
	phrase                            *PhrasePlan
	rollup                            *RollupPlan
	distribution                      *DistributionPlan
	role                              Role
	forms                             *ASCIIClassifier
	word                              *WordPlan
	exact                             *ExactWords
	emptyFold                         bool
	plain                             bool
}

// FlowPlan is immutable. Dispatch does not search for a registration at
// run time. Multiple physical parts can share a single role and its DFA.
type FlowPlan struct {
	sources   []*flowSource
	fields    [flowParts]flowRoute
	grammar   *GrammarPlan
	maxFields int
}

func CompileFlow(spec FlowSchema) (*FlowPlan, error) {
	if spec.MaxFields < 0 {
		return nil, errors.New("ragel: negative field budget")
	}
	p := &FlowPlan{maxFields: spec.MaxFields}
	if p.maxFields == 0 {
		p.maxFields = 1024
	}
	g, err := CompileSchema(spec.Grammar)
	if err != nil {
		return nil, err
	}
	p.grammar = g
	var seen [flowParts]bool
	for _, b := range spec.Bindings {
		if b.Exact != nil && len(b.Exact.out) < 2 {
			return nil, errors.New("ragel: invalid field dictionary")
		}
		if b.Phrase != nil && len(b.Phrase.rows) == 0 || b.Distribution != nil && (b.Rollup != nil || b.Distribution.limit == 0) || b.Rollup != nil && b.Rollup.limit == 0 || b.Part >= flowParts || seen[b.Part] || b.Forms != nil && len(b.Forms.next) < 2 || b.WholeWord != nil && len(b.WholeWord.out) == 0 {
			return nil, errors.New("ragel: invalid flow binding")
		}
		if (b.RetainSource || b.OriginalActions) && (!b.Effective || b.GramSample != nil) {
			return nil, errors.New("ragel: source recovery requires effective actions without a sample subscriber")
		}
		if b.Effective && (b.Actions == nil || b.GramStride != nil) {
			return nil, errors.New("ragel: effective columns need actions without a physical stride")
		}
		if b.Actions != nil && b.Actions.prog == nil {
			return nil, errors.New("ragel: uncompiled field actions")
		}
		if b.GramStride != nil && (p.maxFields != 1 || b.GramStride.Capacity() < 1) {
			return nil, errors.New("ragel: ordered grams need a compiled single-field plan")
		}
		seen[b.Part] = true
		emptyFold := b.Phrase == nil && b.Forms == nil && b.WholeWord == nil && b.Exact == nil && b.Rollup == nil && b.Distribution == nil
		p.fields[b.Part] = flowRoute{
			effective: b.Effective, retainSource: b.RetainSource, original: b.OriginalActions, actions: b.Actions, grams: b.GramSample, stride: b.GramStride, phrase: b.Phrase,
			role: b.Role, forms: b.Forms, word: b.WholeWord, exact: b.Exact, rollup: b.Rollup, distribution: b.Distribution,
			emptyFold: emptyFold,
			plain:     emptyFold && !b.Effective && b.Actions == nil && b.GramSample == nil && b.GramStride == nil,
		}
	}
	for i := range p.fields {
		if !seen[i] {
			p.fields[i].emptyFold = true
			p.fields[i].plain = true
		}
	}
	if err := p.bindSources(spec.Sources, seen); err != nil {
		return nil, err
	}
	return p, nil
}

// FlowIdentity belongs to a single physical field. Parent distinguishes
// adjacent pairs even if a name or value is empty. Ordinals are zero based.
type FlowIdentity struct {
	Origin ExtentOrigin
	// Boundary is the framing status of just this occurrence. In
	// particular, a recovered delimiter error is not a transform error.
	Boundary        GrammarStatus
	Scope           Scope
	Input           FlowKind
	Property        PropertyIdentity
	Discontinuous   bool
	Part            FlowPart
	Ordinal, Parent int
	Bare            bool
	// Joined identifies a selected key + delimiter + value. Its ListEvent
	// still reports the exact key/value split.
	Joined bool
	// Extended means the deferred delimiter was retained as a suffix
	// under the declared membership and length conditions.
	Extended bool
	// ListKey is the committed list name slot plus one. Zero means absent,
	// not subscribed or not resolved within the name budget.
	ListKey uint8
}

// FlowOutput is borrowed until the next field or Reset. All values obtained
// through its accessors are independent snapshots. Copy the facts needed
// for ranking or evidence before the next physical field.
type FlowOutput struct{ field *flowField }

func (o FlowOutput) Identity() FlowIdentity {
	if o.field == nil {
		return FlowIdentity{}
	}
	return o.field.id
}

// SourceRole is the original production, before the projection binding
// groups related fields into a shared role.
func (o FlowOutput) SourceRole() Role {
	if o.field == nil {
		return 0
	}
	return o.field.stream.field.Role
}
func (o FlowOutput) Facts() FieldFacts {
	if o.field == nil {
		return FieldFacts{Status: Invalid}
	}
	v := o.field.stream.field.FieldFacts
	v.Role = o.field.role
	return v
}

// FactsPtr returns a read-only pointer to the field's live FieldFacts and its
// bound projection Role without copying the struct. Valid only during the
// current field callback.
func (o FlowOutput) FactsPtr() (*FieldFacts, Role) {
	if o.field == nil {
		return nil, 0
	}
	return &o.field.stream.field.FieldFacts, o.field.role
}

// SharedPrefix returns the number of logical derived octets inherited
// from the raw track. These still count toward the declared view budget.
func (o FlowOutput) SharedPrefix() int {
	if o.field == nil {
		return 0
	}
	if o.Alias() {
		return o.field.stream.field.Raw.Bytes
	}
	return max(0, o.field.forkAt)
}

func (o FlowOutput) Alias() bool { return o.field != nil && o.field.alias != RawView }
func (o FlowOutput) Forms(view GrammarView) (uint64, bool) {
	l := o.track(view)
	if l == nil || l.forms == nil {
		return 0, false
	}
	return l.forms.outOff(l.state), true
}

func (o FlowOutput) track(view GrammarView) *flowFold {
	f := o.field
	if f == nil {
		return nil
	}
	if view == RawView {
		return &f.raw
	}
	if f.stream.field.Derived.View != view || f.stream.derived.stopped {
		return nil
	}
	if f.alias != RawView {
		return &f.raw
	}
	return &f.decoded
}

// FlowStats counts logical field input and materialized transforms.
// WireBytes includes framing. An identity or shared prefix is charged
// once to the raw lane and never counted as a second lexical pass.
type FlowStats struct {
	// PathBytes are component submissions inside SeriesBytes, not new input.
	PathFields, PathBytes, PathDropped, PathActions, PathActionBytes int
	// ResolvedBytes counts symbols accepted by a dependent locator,
	// including work for incomplete or superseded spellings. Only
	// ResolvedFields - ResolvedWithheld have a committed interpretation.
	ResolvedFields, ResolvedBytes, ResolvedWithheld int
	SeriesFields, SeriesBytes, SeriesIncomplete     int
	// Delivery counts include aliases. IntervalStarts and LocalStarts
	// count only distinct action executions.
	Columns, TailDeliveries, PrefixDeliveries, WindowDeliveries int
	// Source actions exclude views aliased to the selected model spelling.
	SourceStarts, SourceBytes int
	// ReducedBytes counts symbols after run selection, before action dispatch.
	ReducedFields, ReducedBytes int
	// Intervals partition the parent, locals carry a distinct lexical
	// boundary. Neither is included in whole-column action counts.
	IntervalStarts, IntervalBytes, LocalStarts, LocalBytes int
	// ActionBytes counts consumed transitions. Pending lookahead is
	// included only once it becomes visible to the action program.
	ActionStarts, ActionBytes, ActionDropped int
	// Recovery records physical forks separately from action executions.
	RecoveryForks, RecoverySymbols, RecoveredFields int
	// PhraseBytes is the number of consumed bytes for active phrase
	// productions. Forks copy state and are not cursor restarts.
	PhraseStarts, PhraseForks, PhraseBytes, PhraseShared int
	// UnboundBytes counts field octets retained only by the baseline
	// morphology on exhaustion. No complete field is inferred from them.
	UnboundBytes                                             int
	WireBytes, Fields, FieldBytes, DerivedBytes, SharedBytes int
	DerivedStarts, Events, Dropped, Recoveries               int
}

// FlowWord records a whole-alphabet projection. A delimiter produces
// a known non-word. It cannot leave prefix tags on a subsequent field.
type FlowWord struct {
	Tags, Hits byte
	Whole      bool
}

func (o FlowOutput) Word(view GrammarView) (FlowWord, bool) {
	f := o.track(view)
	if f == nil || f.word == nil {
		return FlowWord{}, false
	}
	if !f.whole || o.field.stream.field.Raw.Bytes == 0 || view != RawView && o.field.stream.field.Derived.Bytes == 0 {
		return FlowWord{}, true
	}
	return FlowWord{Tags: f.run.span.Tags, Hits: f.run.span.Hits, Whole: true}, true
}

// Rollup returns a detached summary only if the route subscribed to it.
// Incomplete summaries contain the observed width, with no partial counts.
// A stopped derived lane has no committed statistics.
func (o FlowOutput) Rollup(view GrammarView) (Rollup, bool) {
	l := o.track(view)
	if l == nil || l.roll == nil {
		return Rollup{}, false
	}
	if l.roll.plan == nil {
		width := o.field.stream.field.Raw.Bytes
		if view != RawView {
			width = o.field.stream.field.Derived.Bytes
		}
		return Rollup{Width: width}, true
	}
	return l.roll.finish(), true
}

type flowFold struct {
	phrase                *flowPhrase
	committed             uint16
	hasCommitted          bool
	exact                 *ExactWords
	node                  uint16
	roll                  *rollupState
	dist                  *DistributionReader
	word                  *WordPlan
	run                   wordRun
	whole                 bool
	followed, initial, at uint8
	forms                 *ASCIIClassifier
	state                 uint16
}

func (r *flowFold) reset(p *flowRoute, roll *rollupState, dist *DistributionReader) {
	r.dist = nil
	if p.distribution != nil {
		r.dist = dist
		dist.Reset(p.distribution)
	}
	r.roll = nil
	if p.rollup != nil {
		r.roll = roll
		roll.reset(p.rollup)
	}
	r.resetProjection(p)
}
func (r *flowFold) resetProjection(p *flowRoute) {
	r.phrase = nil
	r.word = p.word
	r.hasCommitted = false
	r.exact, r.node = p.exact, 1
	r.run = wordRun{}
	r.whole = p.word != nil
	r.followed, r.initial, r.at = 0, 0, 0
	r.forms = p.forms
	r.state = p.forms.initOff()
}
func (r *flowFold) put(b byte) {
	r.accumulate(b, r.roll, false)
}

// Closed columns may bind a separate aggregate and fuse the whole-word
// reducer into the dictionary transition. All other effects are shared.
func (r *flowFold) accumulate(b byte, roll *rollupState, wholeWord bool) {
	if fp := r.phrase; fp != nil && !fp.stopped {
		if fp.cursor.n == 0 && fp.cursor.row == 0 && fp.plan.dead0[b] {
			fp.cursor.n = 1
			fp.stopped = true
		} else {
			fp.stopped = !fp.Put(b)
		}
	}
	if p := r.exact; p != nil && r.node != 0 {
		r.node = p.next[int(r.node)*p.width+int(p.class[b])]
	}
	if roll != nil && roll.plan != nil {
		roll.put(b)
	}
	if r.dist != nil {
		r.dist.Put(b)
	}
	if !wholeWord {
		r.projectWord(b)
	} else if r.forms != nil && r.state != 0 {
		r.state = r.forms.stepOff(r.state, b)
	}
}

func (r *flowFold) projectWord(b byte) {
	// The full-field word is observable only up to the first
	// delimiter. RunHits, however, is an OR over the whole field.
	// Keep that reduction live across runs. A delimiter resets only
	// the finite trigram lookbehind and the pending head match.
	if w := r.word; w != nil {
		fw := w.fast[b]
		if fw.code != 0 {
			hit := w.out[r.run.base+int(fw.code)]
			r.run.span.Hits |= hit
			r.run.span.Tags |= fw.tags
			r.run.base = r.run.prev + int(fw.s1)
			r.run.prev = int(fw.s2)
			if r.at < 3 {
				r.at++
				if r.at == 3 {
					r.initial = hit
				}
			}
		} else {
			r.whole = false
			if w.followedBy[b>>6]&(1<<(b&63)) != 0 {
				r.followed |= r.initial
			}
			r.at, r.initial = 0, 0
			r.run.base, r.run.prev = 0, 0
		}
	}
	if r.forms != nil && r.state != 0 {
		r.state = r.forms.stepOff(r.state, b)
	}
}

// Exact returns an anchored spelling ID for a committed field view.
// A miss in an active dictionary (zero, true) is distinct from absence.
// As with Forms, a truncated interval is not proof about a complete field.
func (o FlowOutput) Exact(view GrammarView) (uint16, bool) {
	v := o.track(view)
	if v != nil && v.hasCommitted {
		return v.committed, true
	}
	if v == nil || v.exact == nil {
		return 0, false
	}
	return v.exact.out[v.node], true
}

// PropertyTags reports the observed marks on the current value only.
func (o FlowOutput) PropertyTags() uint16 {
	if o.field == nil {
		return 0
	}
	return o.field.valueTags
}
