package ragel

import "errors"

// WithSourceForms installs whole-source forms on the existing layout
// cursor. Only a closed record can qualify, regardless of later cuts.
func (p *PartitionDeliveryPlan) WithSourceForms(forms *ColumnForms) (*PartitionDeliveryPlan, error) {
	if p == nil || forms == nil || p.forms != nil {
		return nil, errors.New("ragel: missing or conflicting source forms")
	}
	q := *p
	q.forms = forms
	return &q, nil
}

// ValueLanguage binds complete, anchored forms to effective columns. A
// declared alternate spelling can change a single literal symbol. Bytes
// introduced by another transport transformation are never substituted.
type ValueLanguage struct {
	Parts, AlternateParts uint64
	Literal, Substitute   byte
	Forms                 *ColumnForms
}
type valueLanguage struct{ ValueLanguage }

// WithValueLanguage accepts finite languages only. Readers requiring
// captures, record or table state belong to the source layout.
func (p *FlowPlan) WithValueLanguage(s ValueLanguage) (*FlowPlan, error) {
	f := s.Forms
	if p == nil || s.Parts == 0 || f == nil || len(f.groups) == 0 || f.table != nil || f.record != nil || f.host != nil || len(f.spans)+len(f.nested) != 0 ||
		s.AlternateParts&^s.Parts != 0 || s.AlternateParts != 0 && s.Literal == s.Substitute {
		return nil, errors.New("ragel: invalid value language")
	}
	q := *p
	spec := &valueLanguage{s}
	for i := range q.fields {
		if s.Parts&(1<<i) == 0 {
			continue
		}
		x := &q.fields[i]
		if !x.effective || x.actions == nil || x.language != nil {
			return nil, errors.New("ragel: value language requires a unique effective field")
		}
		x.language = spec
	}
	return &q, nil
}

// ValueForms describes an unsampled effective spelling. Alternate is a
// separate result, never merged into Forms. Inherited counts symbols
// before the first actual substitution, not an additional traversal.
type ValueForms struct {
	Forms, Alternate           uint64
	Width, Advanced, Inherited int
	View                       GrammarView
	Status                     GrammarStatus
	Committed, Forked          bool
}
type languageRuntime struct {
	p          *valueLanguage
	a, b       columnAlphabet
	out        ValueForms
	substitute bool
}

func (c *languageRuntime) start(p *valueLanguage, part FlowPart) {
	*c = languageRuntime{p: p, substitute: p.AlternateParts&(1<<part) != 0}
	for i := range p.Forms.groups {
		c.a.states[i] = 1
	}
}
func (a *columnAlphabet) symbol(p *ColumnForms, b byte) {
	if a.unmapped {
		return
	}
	if p.sourceFlags[b]&1 != 0 {
		a.unmapped = true
		return
	}
	v, ok := a.decode(p, b)
	if ok {
		a.transfer(p, v)
	}
}
func (c *languageRuntime) put(b byte, source UnitSource) {
	d := &c.out
	d.Width++
	if d.Width > c.p.Forms.limit {
		d.Status = Overflow
		return
	}
	alt := b
	if c.substitute && source == UnitLiteral && b == c.p.Literal {
		if !d.Forked {
			c.b = c.a
			d.Inherited = d.Advanced
			d.Forked = true
		}
		alt = c.p.Substitute
	}
	c.a.symbol(c.p.Forms, b)
	if d.Forked {
		c.b.symbol(c.p.Forms, alt)
	}
	d.Advanced++
}
func (c *languageRuntime) finish(f *flowField) {
	d := &c.out
	v := f.actionSource()
	d.View, d.Committed = v.View, true
	if d.Width != v.Bytes || f.effective == nil || f.effective.source.selected || v.Transform != 0 {
		d.Status |= Invalid
	}
	if d.Status != 0 {
		return
	}
	d.Forms = c.a.accepted(c.p.Forms)
	if d.Forked {
		d.Alternate = c.b.accepted(c.p.Forms)
	}
}

// ValueForms returns only the detached summary for this exact subscription.
func (o FlowOutput) ValueForms(p *ColumnForms) ValueForms {
	if o.field != nil {
		if z := o.field.language; z != nil && z.p.Forms == p && z.out.Committed {
			return z.out
		}
	}
	return ValueForms{}
}
