package ragel

// ReductionFacts binds a token reduction to exactly one grammar and
// its coordinate system. Observations borrow the result through the
// current region delivery. They never grant access to input or a lexer.
type ReductionFacts struct {
	Summary   Observation[SyntaxSummary]
	Registers Observation[TokenRegisters]
	field     *FieldSyntax
	resources *ResourceRelationSet
	attrs     *HTMLAttributeSet
}

// Reduction selects an actual lane. The declared transport projection
// can differ even when its length equals that of a normalized lane.
func (a *ActionFacts) Reduction(k TrackKind) (r ReductionFacts) {
	wire, t := a.track(TrackRaw), a.track(k)
	if wire == nil || wire.lexer.limit == 0 || t == nil || t.lexer.limit == 0 || t.grammar == nil || !t.grammar.done || t.fieldLex.only != 0 {
		return
	}
	r.Summary.item = &t.grammar.out
	r.Registers.item = t.grammar.Reduction()
	r.resources = t.grammar.ResourceRelations()
	r.attrs = t.grammar.HTMLAttributes()
	return
}

// FieldReduction includes partial observations. The caller can test
// coverage explicitly without silently substituting a raw grammar.
func (a *ActionFacts) FieldReduction() (r ReductionFacts) {
	t := a.track(TrackRaw)
	if t == nil || t.lexer.limit == 0 || t.grammar == nil {
		return
	}
	if f := t.grammar.FieldSyntax(); f != nil {
		r.field = f
		r.Summary.item = f.Summary
		r.Registers.item = t.grammar.FieldReduction()
		r.resources = t.grammar.FieldResourceRelations()
		r.attrs = t.grammar.FieldHTMLAttributes()
	}
	return
}

// ResourceRelations borrows the completed resource references for this view.
func (r ReductionFacts) ResourceRelations() Observation[ResourceRelationSet] {
	return Observation[ResourceRelationSet]{r.resources}
}

// HTMLAttributes borrows the completed attribute metadata for this view.
func (r ReductionFacts) HTMLAttributes() Observation[HTMLAttributeSet] {
	return Observation[HTMLAttributeSet]{r.attrs}
}

// Mapped reports whether this reduction has a declared field view using enc.
func (r ReductionFacts) Mapped(enc FieldEncoding) bool {
	return r.field != nil && r.field.Encoding == enc
}

// MappedBytes returns the decoded prefix length covered by field coordinates.
func (r ReductionFacts) MappedBytes() (uint32, bool) {
	if r.field == nil {
		return 0, false
	}
	return r.field.Mapped, true
}

// EditChanges returns the number of source substitutions recorded on the field view.
func (r ReductionFacts) EditChanges() (uint32, bool) {
	if r.field == nil {
		return 0, false
	}
	return r.field.Changes, true
}

// HasError reports whether the field decoder stopped on an invalid or truncated escape.
func (r ReductionFacts) HasError() bool {
	return r.field != nil && r.field.ErrorAt >= 0
}

// ReductionCoverage describes the exact interval covered by the processed
// prefix. Successful mapping alone implies neither complete syntax
// nor successful reduction. The summary retains all status bits.
type ReductionCoverage struct {
	Encoding        FieldEncoding
	Changes         uint32
	Runs            int
	From, To        uint32
	ErrorAt         int
	Limited, Mapped bool
}

// Coverage reports declared-field coordinates only. For a physical
// track, use SyntaxFacts.TrackRawRange with the original track index.
func (r ReductionFacts) Coverage() (out ReductionCoverage) {
	if r.Summary.item == nil {
		return
	}
	n := r.Summary.item.Processed
	f := r.field
	if f == nil {
		return
	}
	out = ReductionCoverage{Encoding: f.Encoding, Changes: f.Changes, Runs: f.EditRuns(), ErrorAt: f.ErrorAt, Limited: f.MapLimited}
	out.From, out.To, out.Mapped = f.RawRange(0, n)
	return
}

// RawRange maps an interval [start, end) from the declared field view back
// to original wire offsets without exposing raw bytes.
func (r ReductionFacts) RawRange(start, end uint32) (uint32, uint32, bool) {
	if r.field == nil {
		return start, end, r.Summary.item != nil && start <= end
	}
	return r.field.RawRange(start, end)
}
