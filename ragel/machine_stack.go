package ragel

// Scope identifies a physical occurrence within a message. Sibling
// containers can have equal depths without sharing any local state.
type Scope struct {
	ID, Parent int
	Depth, Tag uint8
}

type machineFrame struct {
	id    int
	after uint16
	tag   uint8
}
type machineStack struct {
	frames [64]machineFrame
	serial int
	depth  uint8
}

func (s *machineStack) scope() Scope {
	if s.depth == 0 {
		return Scope{}
	}
	a := s.frames[s.depth-1]
	r := Scope{ID: a.id, Tag: a.tag, Depth: s.depth}
	if s.depth > 1 {
		r.Parent = s.frames[s.depth-2].id
	}
	return r
}
func (c *MachineCursor) enter(o *instruction) {
	s := &c.nesting
	if s.depth >= c.plan.depth {
		c.status |= Overflow | Recovered
		c.state = o.zero
		return
	}
	s.serial++
	s.frames[s.depth] = machineFrame{id: s.serial, after: o.to, tag: uint8(o.arg)}
	s.depth++
}
func (c *MachineCursor) leave(o *instruction) {
	s := &c.nesting
	if s.depth == 0 {
		c.status |= Invalid | Recovered
		c.state = o.to
		return
	}
	s.depth--
	f := s.frames[s.depth]
	if f.tag != uint8(o.arg) {
		c.status |= Invalid | Recovered
	}
	c.state = f.after
}
