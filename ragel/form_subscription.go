package ragel

// FormProjection is caller-owned storage, reusable after the last consumer
// commits a pair. Keys and values receive distinct field identities.
// The contiguous and fragmented readers execute the same transitions.
type FormProjection struct{ components formComponents }

// Project subscribes the components before the first read. Framing offsets
// remain relative to data. Field and observer offsets include the origin.
func (c *FormCursor) Project(x FormComponents, origin int, dst *FormProjection, observe func(GrammarEvent)) error {
	if c == nil || c.p == nil || c.pos != 0 || dst == nil || x.Plan == nil {
		return errGrammarLifecycle
	}
	if origin < 0 || origin > int(^uint(0)>>1)-len(c.data) {
		return errGrammarOffset
	}
	d := &dst.components
	d.joined = nil
	d.operand = nil
	d.terminal = nil
	d.stream.Reset(x.Plan, observe)
	d.keyRole, d.valueRole = x.Key, x.Value
	d.base = origin
	d.key, d.value = FieldFacts{}, FieldFacts{}
	c.projection = d
	return nil
}

func (p *FormProjection) Stats() GrammarStats { return p.components.stream.Stats() }

// Fields points into the last successful Next. Copy any facts that must
// survive the next pair. A missing value has zero role.
func (p *FormProjection) Fields() (key, value *FieldFacts) {
	return &p.components.key, &p.components.value
}

func (l *formComponents) start(pos int) error {
	l.key, l.value = FieldFacts{}, FieldFacts{}
	if t := l.terminal; t != nil {
		t.begin(false, 0)
	}
	if o := l.operand; o != nil {
		o.begin()
	}
	if j := l.joined; j != nil {
		j.begin(l.base + pos)
	}
	l.stream.prior, l.stream.uncertain = 0, 0
	return l.stream.Begin(l.keyRole, l.base+pos)
}
