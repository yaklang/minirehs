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

// RequestJSONKeys adds a bounded key projection to the activation walk.
func (f *IdentifierField) RequestJSONKeys(plan *ragel.JSONKeyPlan, layout bool) {
	if f != nil {
		f.field.RequestJSONKeys(plan, layout)
	}
}

// JSONKeys never substitutes a different spelling or another field's facts.
func (f *IdentifierField) JSONKeys(plan *ragel.JSONKeyPlan, view []byte, layout bool) (ragel.JSONKeyFacts, bool) {
	if f == nil {
		return ragel.JSONKeyFacts{}, false
	}
	return f.field.JSONKeys(plan, view, layout)
}

// OutputJSONKeys resolves a subscribed track on an active delivery.
func (f *IdentifierField) OutputJSONKeys(plan *ragel.JSONKeyPlan, out ragel.RegionOutput, useNormalized, layout bool) (ragel.JSONKeyFacts, bool) {
	if f == nil {
		return plan.EvalOn(out, useNormalized, layout)
	}
	return f.field.OutputJSONKeys(plan, out, useNormalized, layout)
}

// ReadActivation obtains a completed decision and optional projected
// lexemes for one declared track. It has no access to the input.
func ReadActivation(plan *ragel.ActivationPlan, facts ragel.RegionFacts, track ragel.TrackKind, words *IdentifierField, work *ragel.LexemeWork) (uint32, bool) {
	mask, projection, ok := plan.Activation(facts, track, words != nil, work)
	if words != nil {
		*words = IdentifierField{field: projection}
	}
	return mask, ok
}

// ReadSymbolActivation returns the submitted logical view and the physical
// identifier facts that remain valid for the original field.
func ReadSymbolActivation(plan *ragel.ActivationPlan, facts ragel.RegionFacts, d *ragel.SymbolPlan, words *IdentifierField, work *ragel.LexemeWork, hits *[]ragel.ActivationHit) (uint32, bool) {
	mask, projection, ok := plan.SymbolActivation(facts, d, words != nil, work, hits)
	if words != nil {
		*words = IdentifierField{field: projection}
	}
	return mask, ok
}
