package ragel

import "errors"

// RegionReducer subscribes to the primary stream. It receives neither
// the input nor a scanner. Returning false retires a satisfied reducer.
// EndRegion seals the result once, including for empty fields and aliases.
// Implementations must use bounded state and have no external side effects.
type RegionReducer interface {
	BeginRegion(width int, variant uint64)
	ConsumeSymbol(RegionSymbol) bool
	EndRegion()
}

// RegionReduction is a typed capability for a single family of reducers.
// The compiled plan can be shared by workers. Only the matching plan can
// borrow its result, and only within the current receiver.
type RegionReduction[T RegionReducer] struct{ spec *regionReductionSpec }
type regionReductionSpec struct {
	allowed  uint64
	newState func() RegionReducer
}

func CompileRegionReduction[T RegionReducer](allowed uint64, factory func() T) (*RegionReduction[T], error) {
	if factory == nil {
		return nil, errors.New("ragel: missing region reducer factory")
	}
	return &RegionReduction[T]{&regionReductionSpec{allowed, func() RegionReducer { return factory() }}}, nil
}

type reductionKey struct {
	plan    *regionReductionSpec
	variant uint64
	source  *sourceBinding
}

// SubscribeNext applies to one Push, including budget skips. Fast scalar
// certificates bypass the cursor and do not promise the optional product.
func (p *RegionReduction[T]) SubscribeNext(s *RegionScanner, variant uint64) error {
	if p == nil || p.spec == nil || variant&^p.spec.allowed != 0 {
		return errRegionConfig
	}
	if s == nil || !s.outputs.listening() || s.nextReduction.plan != nil {
		return errRegionState
	}
	s.nextReduction = reductionKey{plan: p.spec, variant: variant}
	return nil
}

// Read borrows a sealed result. It must not be modified or retained. A
// borrowed output with a recycled index, width or lane is not sufficient.
func (p *RegionReduction[T]) Read(o RegionOutput) (T, bool) {
	return p.Lookup(ProductsOf(o))
}

// RegionProducts is a lease on completed reducers. Unlike RegionOutput it
// has no path to deferred operations, decoded views, or mutable statistics.
// A consumer may retain a copy of the resulting facts, never this lease.
type RegionProducts struct {
	delivery     *regionDelivery
	lane         *Scratch
	index, width int
	lease        uint64
	source       bool
}

// ProductsOf narrows a delivery to an opaque result lease. It neither obtains nor creates a view.
func ProductsOf(o RegionOutput) RegionProducts {
	return RegionProducts{delivery: o.delivery, lane: o.lane, index: o.index, width: o.width, lease: o.lease}
}
func (o RegionProducts) Index() int { return o.index }
func (o RegionProducts) Width() int { return o.width }

func (o RegionProducts) valid() bool {
	return o.lane != nil && o.delivery != nil && o.delivery.activeLane == o.lane && o.delivery.lease == o.lease
}

// CopyPrintable detaches a token that the primary stream already produced.
func (o RegionProducts) CopyPrintable(dst *PrintableToken, view GrammarView) bool {
	if o.source || !o.valid() || dst == nil {
		return false
	}
	return dst.Capture(RegionFacts{delivery: o.delivery, lane: o.lane, width: o.width, lease: o.lease}, view)
}

// Lookup can only return the result of this exact declared reduction.
func (p *RegionReduction[T]) Lookup(o RegionProducts) (T, bool) {
	var empty T
	if p == nil || p.spec == nil || !o.valid() {
		return empty, false
	}
	r := &o.lane.reduction
	if o.source {
		if !r.sealed || !r.emitsSource || r.source == nil {
			return empty, false
		}
		r = &r.source.product
	}
	if r.key.plan != p.spec || !r.sealed || r.width != o.width {
		return empty, false
	}
	v, ok := r.state.(T)
	return v, ok
}

type regionReduction struct {
	key            reductionKey
	allocated      *regionReductionSpec
	state          RegionReducer
	width, seen    int
	active, sealed bool
	emitsSource    bool
	source         *sourceLane
}

// Separate alternate subscriptions on the same spelling. This is
// only a bucket hint. Equality still checks the plan and full variant.
func (k reductionKey) bucketSalt() uint8 {
	return uint8((k.variant * 0x9e3779b97f4a7c15) >> 57)
}

func (s *RegionScanner) reductionFor(i int) reductionKey {
	if s.outputs.listening() {
		return s.outputs.slots[i].reduction
	}
	return reductionKey{}
}
func (r *regionReduction) begin(key reductionKey, n int) {
	r.key = key
	r.active, r.sealed, r.emitsSource = false, false, false
	if key.plan == nil {
		return
	}
	if r.allocated != key.plan {
		r.allocated = key.plan
		r.state = key.plan.newState()
	}
	r.width, r.seen = n, 0
	r.state.BeginRegion(n, key.variant)
	r.active = true
	if key.source != nil {
		if r.source == nil {
			r.source = new(sourceLane)
		}
		r.emitsSource = true
		r.source.start(key)
	}
}
func (r *regionReduction) consume(b byte, i int, scopes *scopeViews) {
	if r.seen != i {
		r.active = false
		r.key = reductionKey{}
		return
	}
	r.seen++
	if r.emitsSource {
		r.source.step(b, i)
	}
	v := RegionSymbol{Byte: b, Offset: i}
	if scopes != nil {
		if a := scopes.raw.activation; a != nil && !a.closed && a.scan.token.end == i+1 {
			v.token = &a.scan
		}
	}
	r.accept(v)
}
func (r *regionReduction) accept(v RegionSymbol) {
	if !r.emitsSource || r.source.main {
		r.active = r.state.ConsumeSymbol(v)
		if r.emitsSource {
			r.source.main = r.active
			r.active = true
		}
	}
}
func (r *regionReduction) end() {
	if r.key.plan == nil || r.sealed || r.active && r.seen != r.width {
		return
	}
	r.state.EndRegion()
	if r.emitsSource {
		r.source.finish()
		// Keep the origin identity in the alias key through the last
		// borrow. A primary-only field may have identical normalized
		// bytes. It must never acquire this secondary product.
		r.key.source.edits, r.key.source.patch = nil, nil
	}
	r.active = false
	r.sealed = true
}

// RegionSymbol is valid during ConsumeSymbol only. Offset names the
// physical byte being committed. A matching lexical column may supply
// resumable prefix state without buffering or revisiting a word.
type RegionSymbol struct {
	Byte   byte
	Offset int
	token  *activationLexer
}

// WordPrefix fills dst only for the exact word plan and physical start.
// A projected classifier state must never be used with a different DFA.
func (v RegionSymbol) WordPrefix(plan *LexemePlan, start int, dst *LexemeFacts) bool {
	if v.token == nil || v.token.plan.source.words != plan || dst == nil {
		return false
	}
	t := &v.token.token
	if t.run != activationWordRun || !t.physical || t.first.Start != start || t.end != v.Offset+1 || t.count != t.end-start {
		return false
	}
	*dst = LexemeFacts{RawHash: t.raw, FoldHash: t.fold, Shape: t.shape, Match: LexemeMatch{plan: plan, state: t.physicalState}}
	return true
}

// SpaceStart reports a live run of ASCII spaces, excluding tabs.
func (v RegionSymbol) SpaceStart() (int, bool) {
	if v.token != nil && v.Byte == ' ' {
		t := &v.token.token
		if t.run == activationSpacingRun && t.space >= 0 && t.end == v.Offset+1 {
			return t.space, true
		}
	}
	return 0, false
}
