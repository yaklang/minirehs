package ragel

import "errors"

// SyntaxBinding associates a grammar with a physical part. Its Field
// option describes a possible interpretation of that part. Neither
// acceptance nor an effective action view changes the base spelling.
type SyntaxBinding struct {
	Part    FlowPart
	Options SyntaxOptions
}

// WithSyntax returns a specialization reusing the same machine and all
// existing action programs. The primary action cursor owns an unchanged
// input. When the transport forks, the original-spelling subscriber owns
// the separate physical syntax. This contract never exposes input bytes.
func (p *FlowPlan) WithSyntax(bindings ...SyntaxBinding) (*FlowPlan, error) {
	if p == nil {
		return nil, errGrammarLifecycle
	}
	q := *p
	seen := [flowParts]bool{}
	for _, b := range bindings {
		if b.Part >= flowParts || seen[b.Part] || q.fields[b.Part].actions == nil {
			return nil, errors.New("ragel: duplicate or unbound syntax product")
		}
		seen[b.Part] = true
		o, err := b.Options.limits()
		if err != nil {
			return nil, err
		}
		if o.Languages == 0 {
			q.fields[b.Part].syntax = nil
			continue
		}
		q.fields[b.Part].syntax = &o
	}
	return &q, nil
}

// BoundSyntax reads completed output only. A sampled or shortened
// spelling cannot claim complete source coverage. A failed read clears
// previously borrowed facts even when the same caller reuses storage.
func (o FlowOutput) BoundSyntax(dst *SyntaxFacts, views, suffix *Interpretations) bool {
	if views != nil {
		*views = Interpretations{}
	}
	if suffix != nil {
		*suffix = Interpretations{}
	}
	if dst == nil {
		return false
	}
	*dst = SyntaxFacts{}
	if o.field == nil || o.field.physical == nil {
		return false
	}
	src := o.field.physical
	a := FlowActions{&src.actions}
	if src.syntax == nil || src.actions.lane == nil || src.actions.applied != src.syntax || src.actions.plan == nil || src.actions.cursor != src.stream.field.Raw.Bytes ||
		src.selActive && (src.selection.report.Sampled || src.selection.report.Reduced) || !a.ReadSyntax(dst) {
		return false
	}
	if views != nil {
		a.ReadInterpretations(views, false)
	}
	if suffix != nil {
		a.ReadInterpretations(suffix, true)
	}
	return true
}

// OriginalActions returns committed original spelling reductions. The
// borrowed observation does not represent a sample, a prefix, a repeated
// run with omissions or a partial decoding of the input.
func (o FlowOutput) OriginalActions() (FlowActions, bool) {
	if o.field == nil || !o.field.original {
		return FlowActions{}, false
	}
	src := o.field.physical
	if src == nil || src.actions.status != 0 || src.actions.plan == nil || src.actions.partitioned ||
		src.selActive && (src.selection.report.Reduced || src.selection.report.Sampled) ||
		src.actions.cursor != src.stream.field.Raw.Bytes || src.stream.field.Raw.Status != 0 {
		return FlowActions{}, false
	}
	return FlowActions{&src.actions}, true
}
