package ragel

// ColumnSuffix proves whether a possible separator is actually terminal
// padding. Require is an intersection of nonempty byte classes. Only the
// original column is tested. Deferred symbols are owned by the machine.
type ColumnSuffix struct {
	MinWidth, Multiple, MaxTail int
	Allow                       [4]uint64
	Require                     [][4]uint64
}

func (p *ColumnSuffix) valid() bool {
	if p.MinWidth < 1 || p.Multiple < 1 || p.MaxTail < 1 || p.MaxTail > 32 || p.Allow == ([4]uint64{}) || len(p.Require) > 64 {
		return false
	}
	for _, set := range p.Require {
		if set == ([4]uint64{}) {
			return false
		}
		for i, v := range set {
			if v&^p.Allow[i] != 0 {
				return false
			}
		}
	}
	return true
}

func (p *ColumnSuffix) accepts(v *ViewFacts, n int) bool {
	if v.Status != 0 || v.Bytes < p.MinWidth || n > p.MaxTail || (v.Bytes+n)%p.Multiple != 0 {
		return false
	}
	for i, b := range v.Mask {
		if b&^p.Allow[i] != 0 {
			return false
		}
	}
	for _, set := range p.Require {
		if set[0]&v.Mask[0]|set[1]&v.Mask[1]|set[2]&v.Mask[2]|set[3]&v.Mask[3] == 0 {
			return false
		}
	}
	return true
}

// LinkHeld resolves a deferred delimiter followed by more data. Only
// the first pending byte is a separator. Any remainder starts right.
func LinkHeld(left, right Role) Op { return action(opLinkHeld, uint64(left)|uint64(right)<<16) }

// EndHeld closes a deferred link at a physical boundary. Only a
// subscribed terminal suffix may extend the left field. An ordinary
// assignment still commits an empty right field when appropriate.
func EndHeld(left, right Role) Op { return action(opEndHeld, uint64(left)|uint64(right)<<16) }

func (c *MachineCursor) resolveLink(left, right Role, end bool) {
	h, s := &c.held, &c.stream
	if !h.tail || h.failed || h.n == 0 || c.pos != h.start+h.n || c.padding.n != 0 || s.active && (s.field.Role != left || s.field.RawEnd != h.start) {
		c.status |= Invalid | Partial
		h.reset()
		return
	}
	if f := c.flow; end && f != nil && s.active && !c.gap && f.port.Next == right && f.port.Suffix != nil && f.port.Suffix.accepts(&s.field.Raw, h.n) {
		f.field.id.Extended = true
		c.resolveTail(left, 0, 0)
		c.emit(left)
		return
	}
	c.commitAt(left, true, h.data[0], h.start)
	c.resolveTail(right, 0, 1)
	if end {
		c.emit(right)
	}
}
