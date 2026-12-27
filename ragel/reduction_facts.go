package ragel

// ReductionFacts binds a token reduction to exactly one grammar and
// its coordinate system. Observations borrow the result through the
// current region delivery. They never grant access to input or a lexer.
type ReductionFacts struct {
	Summary   Observation[SyntaxSummary]
	Registers Observation[TokenRegisters]
	field     *FieldSyntax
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
	}
	return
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
