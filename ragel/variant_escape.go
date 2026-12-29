package ragel

// escape decodes a single pending byte-only unit. A malformed escape
// may finish the preceding prefix and start a fresh unit at this byte.
func (q *referenceUnit) escape(p *EscapePlan, b byte, out *[6]byte) (int, bool) {
	if q.used == 1 {
		switch x := p.action[b]; x {
		case escapePair:
			q.offer(b, 4)
			return 0, false
		case escapeUnit:
			q.offer(b, 6)
			return 0, false
		case escapeLiteral:
		default:
			out[0] = byte(x)
			q.used = 0
			return 1, true
		}
	} else if q.used > 1 && syntaxBytes[b].hex < 16 {
		if !q.offer(b, 0) {
			return 0, false
		}
		n := q.used
		q.used = 0
		var code uint16
		for _, c := range q.buf[2:n] {
			code = code<<4 | uint16(syntaxBytes[c].hex)
		}
		if code <= 255 {
			out[0] = byte(code)
			return 1, true
		}
		copy(out[:], q.buf[:n])
		return n, false
	}
	n := q.used
	if n > 0 {
		copy(out[:], q.buf[:n])
		q.used = 0
	}
	if b == '\\' {
		q.offer(b, 2)
		return n, false
	}
	out[n] = b
	return n + 1, false
}
func (c *variantStream) rewrite(b byte) {
	var block [6]byte
	n, ok := c.escape.escape(c.p.Escape, b, &block)
	if ok {
		c.shorter++
	}
	for _, v := range block[:n] {
		c.unescaped.step(c.a, v)
	}
}
func (c *variantStream) flushEscape() {
	for _, v := range c.escape.buf[:c.escape.used] {
		c.unescaped.step(c.a, v)
	}
	c.escape.used = 0
}
