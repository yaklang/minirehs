package ragel

import "errors"

// CompileSelector restricts a grammar to identity and previously committed
// context. Validate the original graph, including branches folded away.
func CompileSelector(s Schema) (*GrammarPlan, error) {
	p, err := compileSchemaGraph(s)
	if err != nil {
		return nil, err
	}
	if len(s.Grammar.Triggers) > 0 {
		return nil, errors.New("ragel: no projection in context selector")
	}
	for _, op := range p.nodes {
		switch op.op {
		case condFalse, condTrue, condRole, condChoice, condMedia:
		default:
			return nil, errors.New("ragel: selector depends on unavailable field")
		}
	}
	p.specialize()
	return p, nil
}

// Project evaluates a completed raw view or a context-only selector.
// It neither reopens the source nor retains the input facts.
func (p *GrammarPlan) Project(role Role, raw ViewFacts, media MediaReference) FieldFacts {
	raw.Classes = p.lex.classify(raw.Words)
	v := grammarEval{plan: p, media: media, field: MachineField{FieldFacts: FieldFacts{Role: role, Raw: raw}}}
	v.commit()
	return v.field.FieldFacts
}

// Add commits a single reference using the event origin.
func (m *MediaReference) Add(f *MediaFacts, base int) { m.commit(f, base) }
