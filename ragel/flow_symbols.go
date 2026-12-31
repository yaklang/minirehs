package ragel

import "errors"

// ColumnReducer consumes the effective column BEFORE sampling and windowing.
// Every committed byte arrives from the transport cursor, never from an action
// buffer. A reducer owns its state and does not have access to the input,
// the dispatcher, mutable grammar state or another field's decoder.
type ColumnReducer interface {
	BeginSymbols(FlowIdentity)
	PushSymbol(byte, UnitSource) bool
	EndSymbols()
}

// ColumnReduction ties a result type to one compiled subscription. Its key is
// private so an unrelated subscriber cannot read the reduction.
type ColumnReduction[T ColumnReducer] struct{ def *columnReductionSpec }

type columnReductionSpec struct {
	create func() ColumnReducer
	limit  int
}

func CompileColumnReduction[T ColumnReducer](limit int, create func() T) (*ColumnReduction[T], error) {
	if limit <= 0 || create == nil {
		return nil, errors.New("ragel: invalid symbol subscription")
	}
	return &ColumnReduction[T]{&columnReductionSpec{create: func() ColumnReducer { return create() }, limit: limit}}, nil
}

// Bind returns a separate plan. Sharing one slot across disjoint field
// roles is safe because the runtime has only one active physical scalar.
// Synthetic derived children have independent delivery contracts.
func (p *ColumnReduction[T]) Bind(plan *FlowPlan, parts ...FlowPart) (*FlowPlan, error) {
	if plan == nil || p == nil || p.def == nil || len(parts) == 0 {
		return nil, errors.New("ragel: missing symbol binding")
	}
	q := *plan
	for _, part := range parts {
		if part >= flowParts {
			return nil, errors.New("ragel: invalid symbol part")
		}
		route := &q.fields[part]
		if route.actions == nil || !route.effective || route.symbols != nil {
			return nil, errors.New("ragel: symbols require a unique effective column")
		}
		route.symbols = p.def
	}
	return &q, nil
}

// SymbolWork counts subscriber advances, not byte reads. Inherited
// symbols are included in Primary and not counted in Alternate.
type SymbolWork struct {
	Primary, Alternate, Inherited uint32
}

// SymbolDelivery distinguishes an absent subscription from an empty,
// complete column, overflow, wrong spelling, and a partial transfer.
type SymbolDelivery struct {
	Width, Reduced int
	Work           SymbolWork
	View           GrammarView
	Status         GrammarStatus
	Committed      bool
}

type columnReductionSlot struct {
	spec   *columnReductionSpec
	worker ColumnReducer
	out    SymbolDelivery
}

func (s *columnReductionSlot) begin(p *columnReductionSpec, id FlowIdentity) {
	if s.spec != p {
		s.spec, s.worker = p, p.create()
	}
	s.out = SymbolDelivery{}
	s.worker.BeginSymbols(id)
}
func (s *columnReductionSlot) put(b byte, unit UnitSource) {
	s.out.Width++
	if s.out.Status != 0 {
		return
	}
	if s.out.Width > s.spec.limit {
		s.out.Status = Overflow
		return
	}
	s.out.Reduced++
	if !s.worker.PushSymbol(b, unit) {
		s.out.Status = Partial
	}
}
func (s *columnReductionSlot) end(f *flowField) {
	s.worker.EndSymbols()
	if sub, ok := s.worker.(interface{ SymbolWork() SymbolWork }); ok {
		s.out.Work = sub.SymbolWork()
	}
	v := f.actionSource()
	s.out.View = v.View
	if s.out.Width != v.Bytes || f.effective == nil || f.effective.source.selected || v.Transform != 0 {
		s.out.Status |= Invalid
	}
	s.out.Committed = true
}

// Read is valid only in CommitField. A reducer publishing immutable
// snapshots can give callers a longer lifetime. Failure never returns a
// reducer from an earlier field.
func (p *ColumnReduction[T]) Read(o FlowOutput) (T, SymbolDelivery) {
	var none T
	if p == nil || o.field == nil || o.field.symbols == nil {
		return none, SymbolDelivery{}
	}
	s := o.field.symbols
	if p.def != s.spec || !s.out.Committed {
		return none, SymbolDelivery{}
	}
	if s.out.Status != 0 {
		return none, s.out
	}
	return s.worker.(T), s.out
}

// SymbolSpan maps the unsampled column. It is independent of the
// selection offsets used by ActionRawSpan.
func (o FlowOutput) SymbolSpan(lo, hi int) (start, end int, ok bool) {
	f := o.field
	if f == nil || f.symbols == nil || !f.symbols.out.Committed || f.symbols.out.Status != 0 ||
		lo < 0 || hi <= lo || hi > f.symbols.out.Width {
		return
	}
	start, _ = f.sourceByte(lo)
	_, end = f.sourceByte(hi - 1)
	if start < f.stream.field.RawStart || end > f.stream.field.RawEnd || start >= end {
		return 0, 0, false
	}
	return start, end, true
}

// ColumnDemand is a data-only declaration. Parts use caller-assigned IDs.
// A local grammar compiler selects the bounded observers required for the
// requested products. No production names or vocabularies live here.
type ColumnDemand struct {
	Parts, GapParts uint64
	Gap, Substitute byte
	Products        ColumnProducts
}
type ColumnProducts uint16

const (
	ColumnPredicates ColumnProducts = 1 << iota
	ColumnSequences
	ColumnInvocations
	ColumnArguments
	ColumnMarkup
)
