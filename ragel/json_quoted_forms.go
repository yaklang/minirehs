package ragel

import "errors"

// WithQuotedForms returns a separate plan for literal interiors in the
// embedded, escaped-delimiter dialect. A nil classifier disables that role.
// The DFA advances with the existing token cursor, including across feeds.
// No spelling, member name or content from a previous token is retained.
func (p *JSONContainerPlan) WithQuotedForms(keys, values *ASCIIClassifier) (*JSONContainerPlan, error) {
	if p == nil || p.spec.Records != JSONQuotedRecord || keys != nil && len(keys.next) < 2 || values != nil && len(values.next) < 2 {
		return nil, errors.New("ragel: literal forms require a compiled quoted-record plan")
	}
	q := *p
	q.quotedKey, q.quotedValue = keys, values
	return &q, nil
}

func (p *JSONContainerPlan) quotedForm(key bool) *ASCIIClassifier {
	if key {
		return p.quotedKey
	}
	return p.quotedValue
}

// QuotedForms is valid after a successful Next reports a complete
// quoted key or string. A committed zero is distinct from an inactive,
// invalid or incomplete token. The next cursor operation expires the value.
func (r *JSONContainerReader) QuotedForms() (uint64, bool) {
	if r == nil || r.p == nil || !r.quotedReady {
		return 0, false
	}
	form := r.p.quotedForm(r.key)
	if form == nil {
		return 0, false
	}
	return form.output[r.quotedState], true
}
