package ragel

// Link actions belong to the declaring name, while an entry probe belongs
// to the value. Bind the two once for the unique list port of this source.
// The action for each input symbol is the product of the Take-edge class,
// trim/quote membership and the anchored dictionary's alphabet class.
type probeValueColumn struct {
	list *ListProgram
	op   [256]uint32
}

func (pr *edgeProbe) bindValue(ports []FlowPort, role Role) {
	for i := range ports {
		port := &ports[i]
		g := port.List
		if port.Next != role || g == nil || g.members != nil || g.extra != nil {
			continue
		}
		col := &probeValueColumn{list: g}
		for j, attr := range pr.attr {
			op := uint32(attr) | uint32(g.fields.table[j])<<8
			if g.values != nil {
				op |= uint32(g.values.class[j]) << 16
			}
			col.op[j] = op
		}
		pr.value = col
		return
	}
}

// Eligibility is established before changing any observer. Only the
// contiguous start of a linked value can use the combined entry. Live
// object, form and duplicate-value subscriptions stay on their own
// transitions in the grammar cursor.
func (p *probeValueColumn) available(c *MachineCursor, role Role, b byte) bool {
	f := c.flow
	if f == nil || c.gap || f.expect != role || f.group.List != p.list ||
		f.source.linkedTail != p.list || c.stream.emitting() || c.stream.sequence != nil {
		return false
	}
	s := &f.pair.pair
	return s.ledger == nil && !s.forms && !s.extra && s.event.Equal >= 0 &&
		c.pos-f.start == s.event.Equal+1 && !(b == '%' && p.list.fields.objects != nil)
}

// Every admitted symbol now has its list effect before lexical dispatch.
// Keep the current trie state distinct from the last non-trimmed one.
// In particular, a chunk ending in padding can continue with a non-space.
func (p *probeValueColumn) prefix(s *listScan, src []byte) (n int, summary uint8, exit byte, exitAttr uint8) {
	d := p.list.values
	node := s.literal
	active := node != 0 || s.event.ValueID != 0
	var last uint16
	var right uint32
	end := 0
	s.left = p.op[src[0]]&(uint32(listQuote)<<8) != 0
	s.object = false
	for i, b := range src {
		op := p.op[b]
		if op&uint32(probeInNoFork) == 0 {
			exit, exitAttr = b, uint8(op)
			break
		}
		n = i + 1
		summary |= uint8(op)
		if node != 0 {
			node = d.next[int(node)*d.width+int(op>>16)]
		}
		if op&(uint32(listTrim)<<8) == 0 {
			end, last, right = n, node, op
		}
	}
	s.literal = node
	if end > 0 {
		s.event.End = s.event.Equal + 1 + end
		s.right = right&(uint32(listQuote)<<8) != 0
		if active {
			s.event.ValueID = d.out[last]
		}
	}
	return
}
