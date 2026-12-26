package morpheme

import "github.com/yaklang/minirehs/ragel"

// CompileActivation reserves the structural classes and binds the
// remaining classes to a consumer-defined field automaton.
func (p *IdentifierPlan) CompileActivation(spec ragel.ActivationSpec) (*ragel.ActivationPlan, error) {
	spec.WordShift = uint8(len(identifierClasses) + 1)
	return p.projection.CompileActivation(spec)
}

// Activate publishes projections for FeedProjected in the same pass
// that selects the consumer's requested grammars.
func (f *IdentifierField) Activate(p *ragel.ActivationPlan, decoder *ragel.SymbolPlan, hits *[]ragel.ActivationHit) (uint32, bool) {
	if f == nil {
		return 0, false
	}
	return f.field.Activate(p, decoder, hits)
}
