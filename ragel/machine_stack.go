package ragel

// Scope identifies a physical occurrence within a message. Sibling
// containers can have equal depths without sharing any local state.
type Scope struct {
	ID, Parent int
	// Owner is the nearest enclosing frame with this same tag. Frames
	// of a different tag can separate a declaration from its context.
	Owner      int
	Depth, Tag uint8
}

type scopeKey struct {
	spelling            SpellingFacts
	role                Role
	ordinal, start, end int
}
type machineFrame struct {
	key   scopeKey
	id    int
	owner uint8
	after uint16
	tag   uint8
}

const inlineScopes = 64

type machineStack struct {
	frames  [inlineScopes]machineFrame
	spill   *[inlineScopes]machineFrame
	serial  int
	skipped int
	restore uint16
	depth   uint8
}

func (s *machineStack) entry(at uint8) *machineFrame {
	if at < inlineScopes {
		return &s.frames[at]
	}
	return &s.spill[at-inlineScopes]
}
func (s *machineStack) accepts(role Role, mask uint64) bool {
	if mask == 0 {
		return true
	}
	if s.depth == 0 || s.skipped != 0 {
		return false
	}
	k := &s.entry(s.depth - 1).key
	return k.role == role && k.spelling.Present && k.spelling.Forms&mask != 0
}
func (s *machineStack) scope() Scope {
	if s.depth == 0 {
		return Scope{}
	}
	a := s.entry(s.depth - 1)
	r := Scope{ID: a.id, Tag: a.tag, Depth: s.depth}
	if a.owner != 0 {
		r.Owner = s.entry(a.owner - 1).id
	}
	if s.depth > 1 {
		r.Parent = s.entry(s.depth - 2).id
	}
	return r
}
func (c *MachineCursor) enter(o *instruction) {
	s := &c.nesting
	if s.depth >= c.plan.depth {
		c.status |= Overflow | Recovered
		c.progress.Continuation |= Overflow | Recovered
		if o.arg&(1<<8) != 0 {
			if s.skipped == 0 {
				s.restore = o.to
			}
			s.skipped++
		}
		c.state = o.zero
		return
	}
	s.serial++
	next := machineFrame{id: s.serial, after: o.to, tag: uint8(o.arg)}
	if s.depth > 0 {
		next.key = s.entry(s.depth - 1).key
		// Resolve ancestry at entry, never by storing or replaying input.
		// Bound the search by the compiled maximum stack depth.
		for n := s.depth; n != 0; n-- {
			if s.entry(n-1).tag == next.tag {
				next.owner = n
				break
			}
		}
	}
	if s.depth == inlineScopes && s.spill == nil {
		s.spill = new([inlineScopes]machineFrame)
	}
	*s.entry(s.depth) = next
	s.depth++
}
func (c *MachineCursor) leave(o *instruction) {
	s := &c.nesting
	if s.skipped > 0 {
		s.skipped--
		if s.skipped == 0 {
			c.state = s.restore
		}
		return
	}
	if s.depth == 0 || c.delim.local && s.depth <= c.delim.floor {
		c.status |= Invalid | Recovered
		c.progress.Continuation |= Invalid | Recovered
		c.state = o.to
		return
	}
	s.depth--
	f := s.entry(s.depth)
	if f.tag != uint8(o.arg) {
		c.status |= Invalid | Recovered
		c.progress.Continuation |= Invalid | Recovered
	}
	c.state = f.after
}

// Bind at the same close edge on the general and specialized paths.
// Nothing is recovered by searching the source for a matching name.
func (c *MachineCursor) bindScopeKey(f *flowRuntime, gap bool) {
	s := &c.nesting
	x := &f.field
	x.scopedSpelling = SpellingFacts{}
	if s.depth == 0 || s.skipped != 0 {
		return
	}
	k := &s.entry(s.depth - 1).key
	if f.port.Role == f.port.ScopedBy || f.port.KeyAlias {
		*k = scopeKey{}
		if !gap {
			*k = scopeKey{role: f.port.ScopedBy, ordinal: x.id.Ordinal, start: x.stream.field.RawStart, end: x.stream.field.RawEnd}
			// Freeze this occurrence, not the key most recently read in a
			// child production. The parent remains live across nested siblings.
			if a := x.series; a != nil && a.rule.Spelling != nil && a.out.Width == x.stream.field.Raw.Bytes {
				a.out.Key = a.spell.finish(a.rule.Spelling)
				k.spelling = a.out.Key
			}
		}
	} else if k.role == f.port.ScopedBy {
		x.id.Parent = k.ordinal
		x.keyStart, x.keyEnd = k.start, k.end
		x.scopedSpelling = k.spelling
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

// ScopedSpelling returns the spelling reduction owned by the enclosing
// scope. A scope without an installed key subscription has no spelling.
func (o FlowOutput) ScopedSpelling() SpellingFacts {
	if _, _, ok := o.ScopedKey(); ok {
		return o.field.scopedSpelling
	}
	return SpellingFacts{}
}
