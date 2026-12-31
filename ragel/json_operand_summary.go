package ragel

import "errors"

// WithKeySpelling specializes the member-name output for a consumer that
// needs its own role vocabulary. The source plan remains immutable. The
// key cursor collects spelling before the colon and publishes it only for
// a committed key. Values keep the original subscriptions and budgets.
func (p *JSONContainerPlan) WithKeySpelling(keys *SpellingPlan) (*JSONContainerPlan, error) {
	if p == nil || keys == nil {
		return nil, errors.New("ragel: missing container or key spelling plan")
	}
	spec := p.spec
	if p.components.Plan != nil {
		spec.Components = &p.components
	}
	spec.KeySpelling = keys
	return CompileJSONContainer(spec)
}
