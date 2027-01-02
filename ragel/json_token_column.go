package ragel

// SubscribeValues shares the raw token spelling of an existing JSON
// production. A string's classification can be delayed until a colon is
// seen. Keys, framing and discarded events never deliver a value.
// A separate component grammar or delegated prefix would create another
// owner of these bytes, so neither may be combined with this contract.
func (r *JSONContainerReader) SubscribeValues(p *TokenColumnPlan, dst *TokenColumn, fold ActionFold) error {
	if r == nil || r.p == nil || r.p.spec.TokenSpelling == nil || r.lex != nil || r.token.column != nil || r.pos != r.start || r.done || p == nil || p.grammar == nil || dst == nil {
		return errGrammarLifecycle
	}
	dst.reset(p, fold)
	r.token.column = dst
	return nil
}
