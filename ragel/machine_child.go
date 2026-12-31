package ragel

import "errors"

// DelimiterChild names a bounded subordinate production. It applies
// to exactly one role. The selection is latched at the start of each
// occurrence. The child uses the machine's existing field and stack budgets.
type DelimiterChild struct {
	Role             Role
	Start            string
	Require, Exclude uint64
}

// Validate the closure of the reachable graph, including dynamic jumps,
// error continuations and stack returns. A child must never control the
// enclosing byte budget, the framing register, or the message lifetime.
func (p *MachinePlan) validateChild() error {
	if p.delim == nil || p.delim.child == 0 {
		return nil
	}
	states := make([]bool, len(p.rows))
	edges := make([]bool, len(p.edges))
	var q []uint16
	add := func(i uint16) {
		if i != 0 && !states[i] {
			q = append(q, i)
			states[i] = true
		}
	}
	add(p.delim.child)
	for i := 0; i < len(q); i++ {
		row := &p.rows[q[i]]
		for _, n := range row.table {
			if n == 0 || edges[n] {
				continue
			}
			edges[n] = true
			e := &p.edges[n]
			add(e.next)
			for _, o := range e.ops {
				switch o.kind {
				case opOpenExtent, opEnvelope, opBound, opSegment, opSaveToken, opSealToken, opDelimited, opStop, opDigit:
					return errors.New("ragel: subordinate production controls parent framing")
				case opJump, opEnter, opLeave:
					add(o.to)
					add(o.zero)
				}
			}
		}
	}
	return nil
}

func (c *MachineCursor) deliverSymbol(b byte) {
	d := &c.delim
	if d.inner == 0 {
		c.take(d.role, b)
		return
	}
	e := &c.plan.edges[c.plan.rows[d.inner].table[b]]
	state := c.state
	c.state = e.next
	d.local = true
	if e.take != 0 {
		c.take(e.take, b)
	} else {
		c.run(e.ops, b)
	}
	d.local = false
	d.inner, c.state = c.state, state
}

func (c *MachineCursor) finishChild(short bool) {
	d := &c.delim
	if d.inner == 0 {
		return
	}
	pos := c.pos
	if d.held > 0 {
		c.pos = d.pos[0]
	}
	d.local = true
	id := c.plan.rows[d.inner].eof
	if !short && id != 0 {
		c.run(c.plan.edges[id].ops, 0)
	}
	if short || id == 0 || c.nesting.depth != d.floor || c.stream.active {
		c.status |= Partial | Recovered
		if c.stream.active {
			c.stream.field.Status |= Partial | c.plan.short
			c.emit(0)
		}
	}
	c.pos = pos
	c.nesting.depth = d.floor
	c.nesting.skipped = 0
	d.inner, d.local, d.floor = 0, false, 0
}
