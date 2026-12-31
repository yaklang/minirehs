package ragel

// Withhold delays a leading symbol until the grammar can distinguish
// framing from data. It may only be used before a field starts. The
// provisional prefix consists of at most 32 contiguous bytes.
func Withhold() Op { return action(opWithhold, 0) }

// PublishPrefix starts role at the first provisional offset, delivering
// each pending symbol once to the same readers as Take. The cursor never
// rewinds. Empty prefixes have no effect.
func PublishPrefix(role Role) Op { return action(opPublish, uint64(role)) }

// DropPrefix consumes a recognized leader as framing, without activating
// another action lane or submitting a zero-length field.
func DropPrefix() Op { return action(opDropHeld, 0) }

type provisionalPrefix struct {
	start, n     int
	data         [32]byte
	failed, tail bool
}

func (p *provisionalPrefix) reset() {
	clear(p.data[:p.n])
	p.n, p.start, p.failed, p.tail = 0, 0, false, false
}
func (c *MachineCursor) withhold(b byte, tail bool) {
	h := &c.held
	if h.failed {
		return
	}
	if !tail && c.stream.active || h.n != 0 && (c.pos != h.start+h.n || h.tail != tail) {
		c.status |= Invalid | Recovered
		h.failed = true
		return
	}
	if h.n == len(h.data) {
		c.status |= Overflow | Partial
		h.failed = true
		return
	}
	if h.n == 0 {
		h.start, h.tail = c.pos, tail
	}
	h.data[h.n] = b
	h.n++
}
func (c *MachineCursor) publishPrefix(role Role) {
	h := &c.held
	if h.n == 0 {
		return
	}
	if c.stream.active || h.failed || h.tail {
		c.status |= Invalid | Partial
		h.reset()
		return
	}
	c.beginAt(role, h.start)
	for j, v := range h.data[:h.n] {
		if c.flow != nil {
			c.flow.put(v, h.start+j, c.gap)
		}
		c.stream.acceptByte(v)
	}
	c.stream.stats.RawBytes += h.n
	h.reset()
}

// Delay holds a possible separator and its bounded lookahead, up to
// 32 contiguous bytes. No symbol is delivered until resolution.
func Delay() Op { return action(opDelay, 0) }

// Resume appends the provisional symbols to the live field (or opens it
// if it is still empty). They belong to the same physical column.
func Resume(role Role) Op { return action(opResume, uint64(role)) }

// Separate closes the left column at the tentative delimiter, discards
// width framing symbols, and delivers the rest to right. With a zero
// left role an absent column is not emitted, as in Flush.
func Separate(left, right Role, width uint8) Op {
	return action(opSeparate, uint64(left)|uint64(right)<<16|uint64(width)<<32)
}
func (c *MachineCursor) resolveTail(role, next Role, skip int) {
	h := &c.held
	s := &c.stream
	if !h.tail || h.failed || h.n < skip || c.pos != h.start+h.n || c.padding.n != 0 || s.active && (role != 0 && role != s.field.Role || s.field.RawEnd != h.start) {
		c.status |= Invalid | Partial
		h.reset()
		return
	}
	if next != 0 {
		c.commitAt(role, false, 0, h.start)
		role = next
	}
	if skip < h.n {
		if !s.active {
			c.beginAt(role, h.start+skip)
		}
		for i := skip; i < h.n; i++ {
			v := h.data[i]
			if c.flow != nil {
				c.flow.put(v, h.start+i, c.gap)
			}
			s.acceptByte(v)
		}
		s.stats.RawBytes += h.n - skip
	}
	h.reset()
}
