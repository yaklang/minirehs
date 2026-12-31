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
	start, n int
	data     [32]byte
	failed   bool
}

func (p *provisionalPrefix) reset() {
	clear(p.data[:p.n])
	p.n, p.start, p.failed = 0, 0, false
}
func (c *MachineCursor) withhold(b byte) {
	h := &c.held
	if h.failed {
		return
	}
	if c.stream.active || h.n != 0 && c.pos != h.start+h.n {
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
		h.start = c.pos
	}
	h.data[h.n] = b
	h.n++
}
func (c *MachineCursor) publishPrefix(role Role) {
	h := &c.held
	if h.n == 0 {
		return
	}
	if c.stream.active || h.failed {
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
