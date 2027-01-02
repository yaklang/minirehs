package ragel

// Scope identifies a physical occurrence within a message. Sibling
// containers can have equal depths without sharing any local state.
type Scope struct {
	ID, Parent int
	Depth, Tag uint8
}

type scopeKey struct {
	role                Role
	ordinal, start, end int
}
type machineFrame struct {
	key   scopeKey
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
	next := machineFrame{id: s.serial, after: o.to, tag: uint8(o.arg)}
	if s.depth > 0 {
		next.key = s.frames[s.depth-1].key
	}
	s.frames[s.depth] = next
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

// Bind at the same close edge on the general and specialized paths.
// Nothing is recovered by searching the source for a matching name.
func (c *MachineCursor) bindScopeKey(f *flowRuntime, gap bool) {
	s := &c.nesting
	x := &f.field
	if s.depth == 0 {
		return
	}
	k := &s.frames[s.depth-1].key
	if f.port.Role == f.port.ScopedBy {
		*k = scopeKey{}
		if !gap {
			*k = scopeKey{role: f.port.Role, ordinal: x.id.Ordinal, start: x.stream.field.RawStart, end: x.stream.field.RawEnd}
		}
	} else if k.role == f.port.ScopedBy {
		x.id.Parent = k.ordinal
		x.keyStart, x.keyEnd = k.start, k.end
	}
}

// ScopedKey returns the committed key interval for a scoped value.
// Empty keys have a valid zero-width interval. A link is not a scope key.
func (o FlowOutput) ScopedKey() (start, end int, ok bool) {
	x := o.field
	if x == nil || x.id.Parent == x.id.Ordinal || x.keyEnd < 0 {
		return 0, 0, false
	}
	return x.keyStart, x.keyEnd, true
}
