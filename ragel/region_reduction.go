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
	s.nextReduction = reductionKey{p.spec, variant}
	return nil
}

// Read borrows a sealed result. It must not be modified or retained. A
// borrowed output with a recycled index, width or lane is not sufficient.
func (p *RegionReduction[T]) Read(o RegionOutput) (T, bool) {
	var empty T
	if p == nil || p.spec == nil || o.lane == nil || o.delivery == nil ||
		o.delivery.activeLane != o.lane || o.delivery.lease != o.lease {
		return empty, false
	}
	r := &o.lane.reduction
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
}

func (s *RegionScanner) reductionFor(i int) reductionKey {
	if s.outputs.listening() {
		return s.outputs.slots[i].reduction
	}
	return reductionKey{}
}
func (r *regionReduction) begin(key reductionKey, n int) {
	r.key = key
	r.active, r.sealed = false, false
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
}
func (r *regionReduction) consume(b byte, i int, scopes *scopeViews) {
	if r.seen != i {
		r.active = false
		r.key = reductionKey{}
		return
	}
	r.seen++
	v := RegionSymbol{Byte: b, Offset: i}
	if scopes != nil {
		if a := scopes.raw.activation; a != nil && !a.closed && a.scan.token.end == i+1 {
			v.token = &a.scan
		}
	}
	r.active = r.state.ConsumeSymbol(v)
}
func (r *regionReduction) end() {
	if r.key.plan == nil || r.sealed || r.active && r.seen != r.width {
		return
	}
	r.state.EndRegion()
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
