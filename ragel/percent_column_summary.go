package ragel

// PercentColumn records a second spelling of one transfer. The primary
// reader owns the decoder and source positions. A column consumes each
// emission once and never accepts an uncommitted prefix. A rejected
// policy is local to its column.
type PercentColumn struct {
	out      PercentProjection
	overflow bool
}

// Start binds disjoint caller storage. Only the two transport switches
// may differ here. Consumer-specific rejection uses PercentProjection.Read.
func (c *PercentColumn) Start(plan *PercentPlan, storage []byte) error {
	*c = PercentColumn{}
	if plan == nil || plan.options.Reject != [4]uint64{} || !plan.options.AllowMalformed || plan.options.RequireUTF8 {
		return errGrammarLifecycle
	}
	c.out = PercentProjection{plan: plan, data: storage[:0]}
	return nil
}
func (c *PercentColumn) emit(b byte) {
	v := &c.out
	if len(v.data) == cap(v.data) {
		c.overflow = true
		return
	}
	v.data = append(v.data, b)
	v.mask[b>>6] |= 1 << (b & 63)
}
func (c *PercentColumn) push(b byte, kind uint16) {
	if kind&requestEscape != 0 {
		switch c.out.plan.escaped[b] {
		case percentKeep:
			c.emit('%')
			c.emit('0')
			c.emit('0')
			return
		case percentReject:
			c.overflow = true
			return
		default:
			b = byte(c.out.plan.escaped[b])
		}
	} else if kind&requestPlus != 0 && c.out.plan.options.PlusAsSpace {
		b = ' '
	}
	c.emit(b)
}

// FeedColumns advances an ordinary, literal-plus percent reader with
// source spans enabled. Consumers must supply the same columns on every
// feed. The source is only delivered to FeedWordPrefixes. The additional
// outputs observe its at-most-three newly committed symbols per step.
func (r *TextReader) FeedColumns(chunk []byte, final bool, leads *ASCIIClassifier, visit func(WordFacts) bool, columns ...*PercentColumn) (stopped bool, status GrammarStatus) {
	w := &r.wire
	if r.done || w.view.plan == nil || w.view.plan.options != (PercentOptions{AllowMalformed: true}) || w.transient || w.omitOffsets {
		return false, Invalid
	}
	for _, c := range columns {
		if c == nil || c.out.plan == nil || c.out.ok {
			return false, Invalid
		}
	}
	for i := 0; i < len(chunk) || i == 0 && len(chunk) == 0; i++ {
		start := len(w.origin)
		end := min(i+1, len(chunk))
		stopped, status = r.FeedWordPrefixes(chunk[i:end], final && end == len(chunk), leads, visit)
		if status&Overflow != 0 || status&Invalid != 0 && status&Recovered == 0 {
			return
		}
		for j := start; j < len(w.origin); j++ {
			for _, c := range columns {
				c.push(w.view.data[j], w.origin[j])
			}
		}
	}
	if final && w.view.ok {
		for _, c := range columns {
			if c.overflow {
				status |= Overflow
				continue
			}
			c.out.trace = w.view.trace
			// Mapping ASCII plus and NUL never changes UTF-8 validity.
			c.out.valid, c.out.ok = w.view.valid, true
		}
	}
	return
}
func (c *PercentColumn) Projection() PercentProjection {
	if c == nil || !c.out.ok {
		return PercentProjection{}
	}
	return c.out
}

// SourceAlphabet returns the original byte classes for a completed
// position-tracking percent subscription. A transient spelling or a
// view without source measurements cannot answer this query.
func (r *TextReader) SourceAlphabet() ([4]uint64, bool) {
	if !r.done || r.wire.omitOffsets || r.wire.transient || !r.wire.view.ok || r.status&Overflow != 0 {
		return [4]uint64{}, false
	}
	return r.wire.RawMask, true
}
