package ragel

import "errors"

// DelimiterSpec binds a message-local token to record boundaries. A
// boundary occupies its own line and consists of Prefix, the captured
// token, the optional Final suffix, then padding. The separator before
// it belongs to framing. BeforeEnd is an optional first separator byte.
// With a nonzero Tag, each new section also opens an independent scope.
type DelimiterSpec struct {
	Prefix, Final, Padding string
	LineEnd, BeforeEnd     byte
	Limit                  int
	Continue, End          string
	EmitEmpty              bool
	Tag                    uint8
	// Child optionally dispatches the committed value bytes to another
	// production in this machine. The delimiter remains the sole owner of
	// framing and releases each byte once. No child can invoke a delimiter.
	Child DelimiterChild
	Clear uint64
	// RecoveryLimit is an optional hard bound on a noncanonical token.
	// The nominal limit still applies and its violation is recorded.
	RecoveryLimit int
}

const maxCapture = 512
const maxPending = maxCapture + 48

type compiledDelimiter struct {
	DelimiterSpec
	pad               [256]bool
	more, done, child uint16
}

func compileDelimiter(d DelimiterSpec, ids map[string]uint16) (*compiledDelimiter, error) {
	p := &compiledDelimiter{DelimiterSpec: d, more: ids[d.Continue], done: ids[d.End]}
	if d.Limit < 1 || d.Limit > 128 || d.RecoveryLimit > maxCapture || d.RecoveryLimit != 0 && d.RecoveryLimit < d.Limit || len(d.Prefix)+len(d.Final) > 32 || d.Final == "" || p.more == 0 || p.done == 0 || d.LineEnd == d.BeforeEnd {
		return nil, errors.New("ragel: invalid delimiter budget, separator or continuation")
	}
	if a := d.Child; a != (DelimiterChild{}) {
		p.child = ids[a.Start]
		if p.child == 0 || a.Role == 0 || a.Require&a.Exclude != 0 {
			return nil, errors.New("ragel: invalid subordinate production")
		}
	}
	for i := range len(d.Padding) {
		p.pad[d.Padding[i]] = true
	}
	if p.pad[d.LineEnd] || p.pad[d.Final[0]] || d.BeforeEnd != 0 && p.pad[d.BeforeEnd] {
		return nil, errors.New("ragel: ambiguous delimiter padding")
	}
	for _, part := range []string{d.Prefix, d.Final} {
		for i := range len(part) {
			if part[i] == d.LineEnd || d.BeforeEnd != 0 && part[i] == d.BeforeEnd {
				return nil, errors.New("ragel: separator in delimiter")
			}
		}
	}
	return p, nil
}

// SaveToken copies one byte to the bounded token register, independently
// of the current field's ordinary subscriptions. A second definition can
// never silently replace the first.
func SaveToken() Op          { return action(opSaveToken, 0) }
func SealToken() Op          { return action(opSealToken, 0) }
func Delimited(role Role) Op { return action(opDelimited, uint64(role)) }

type delimiterCursor struct {
	token                               [maxCapture]byte
	pending                             [maxPending]byte
	pos                                 [maxPending]int
	n, held, matched, suffix            int
	role                                Role
	sealed, bad, miss, leading, started bool
	leadingAt, start                    int
	inner                               uint16
	floor                               uint8
	local                               bool
	opening                             openingLine
	facts                               DelimiterFacts
}

func (d *delimiterCursor) reset() {
	clear(d.token[:max(d.n, d.opening.n)])
	d.opening = openingLine{}
	d.facts = DelimiterFacts{}
	clear(d.pending[:d.held])
	d.n, d.held, d.matched, d.suffix = 0, 0, 0, 0
	d.sealed, d.bad, d.miss, d.leading, d.started = false, false, false, false, false
	d.role, d.inner, d.floor, d.local = 0, 0, 0, false
}

func (c *MachineCursor) saveToken(b byte) {
	d, p := &c.delim, c.plan.delim
	if d.bad {
		return
	}
	switch {
	case d.sealed:
		if p.RecoveryLimit > 0 {
			c.markDelimiter(Invalid | Ambiguous | Recovered)
			return
		}
		d.bad = true
		c.status |= Ambiguous | Invalid
	case d.n == max(p.Limit, p.RecoveryLimit):
		d.bad = true
		c.markDelimiter(Overflow | Invalid)
	case b == p.LineEnd || p.BeforeEnd != 0 && b == p.BeforeEnd:
		d.bad = true
		c.status |= Invalid
	default:
		if d.n == p.Limit {
			c.markDelimiter(Invalid | Recovered)
		}
		d.token[d.n] = b
		d.n++
	}
}
func (c *MachineCursor) sealToken() {
	d := &c.delim
	if d.sealed && c.plan.delim.RecoveryLimit > 0 {
		c.markDelimiter(Invalid | Ambiguous | Recovered)
		return
	}
	if d.n == 0 || d.sealed || d.bad {
		d.bad = true
		c.status |= Invalid
		return
	}
	d.sealed = true
}

// The single lookahead queue contains only the previous separator and a
// possible marker. A mismatch releases each retained byte once, with its
// original absolute offset (including across physical gaps).
func (d *delimiterCursor) hold(b byte, at int) {
	d.pending[d.held], d.pos[d.held] = b, at
	d.held++
}
func (c *MachineCursor) releaseMarker() {
	d := &c.delim
	end := c.pos
	d.miss = true
	for i := 0; i < d.held; i++ {
		c.pos = d.pos[i]
		c.deliverSymbol(d.pending[i])
	}
	c.pos = end
	d.held = 0
}
func (c *MachineCursor) literalSymbol(b byte, at int) {
	d, p := &c.delim, c.plan.delim
	if !d.miss {
		n := len(p.Prefix) + d.n
		ok := false
		switch {
		case d.matched < len(p.Prefix):
			ok = b == p.Prefix[d.matched]
		case d.matched < n:
			ok = b == d.token[d.matched-len(p.Prefix)]
		case d.suffix == 0 && d.matched == n && b == p.Final[0]:
			d.suffix++
			ok = true
		case d.suffix > 0 && d.suffix < len(p.Final):
			if b == p.Final[d.suffix] {
				d.suffix++
				ok = true
			}
		default:
			ok = p.pad[b]
		}
		if ok && d.held < maxPending {
			d.matched++
			d.hold(b, at)
			return
		}
		if ok {
			c.status |= Overflow | Recovered
		}
		c.releaseMarker()
	}
	end := c.pos
	c.pos = at
	c.deliverSymbol(b)
	c.pos = end
}

func (c *MachineCursor) delimited(role Role, b byte) {
	d, p := &c.delim, c.plan.delim
	if p.RecoveryLimit != 0 && !d.started && !d.facts.Closed && !d.opening.ended && !d.bad {
		if c.openingByte(role, b) {
			return
		}
	}
	if d.bad || !d.sealed {
		c.status |= Invalid | Recovered
		c.take(role, b)
		return
	}
	if d.role == 0 {
		d.role, d.start = role, c.pos
		if a := p.Child; p.child != 0 && a.Role == role && c.flags&a.Require == a.Require && c.flags&a.Exclude == 0 {
			d.inner, d.floor = p.child, c.nesting.depth
		}
	}
	if b == p.LineEnd {
		if !c.endMarker(false) {
			if d.leading {
				d.hold(p.BeforeEnd, d.leadingAt)
			}
			d.hold(b, c.pos)
		}
		d.leading = false
		return
	}
	if d.leading {
		c.literalSymbol(p.BeforeEnd, d.leadingAt)
		d.leading = false
	}
	if p.BeforeEnd != 0 && b == p.BeforeEnd {
		d.leading, d.leadingAt = true, c.pos
	} else {
		c.literalSymbol(b, c.pos)
	}
}
func (c *MachineCursor) endMarker(eof bool) bool {
	d, p := &c.delim, c.plan.delim
	if d.miss || d.matched < len(p.Prefix)+d.n || d.suffix > 0 && d.suffix != len(p.Final) {
		c.releaseMarker()
		d.miss, d.matched, d.suffix = false, 0, 0
		return false
	}
	final := d.suffix != 0
	if d.inner != 0 {
		c.finishChild(false)
	} else if c.stream.active {
		c.emit(0)
	} else if p.EmitEmpty && (d.started || p.Tag == 0) {
		end := c.pos
		c.pos = d.start
		c.emit(d.role)
		c.pos = end
	}
	if p.Tag != 0 && d.started {
		c.leave(&instruction{arg: uint64(p.Tag), to: p.done})
	}
	if final {
		c.state = p.done
		d.facts.Closed = true
	} else {
		d.facts.Sections++
		c.state = p.more
		if p.Tag != 0 {
			c.enter(&instruction{arg: uint64(p.Tag), to: p.more, zero: p.done})
		}
		if eof {
			c.status |= Partial
		}
	}
	d.matched, d.suffix, d.held = 0, 0, 0
	d.started, d.leading, d.role = !final, false, 0
	c.flags &^= p.Clear
	return true
}
func (c *MachineCursor) flushDelimiter() {
	d := &c.delim
	if d.leading {
		c.literalSymbol(c.plan.delim.BeforeEnd, d.leadingAt)
		d.leading = false
	}
	c.releaseMarker()
	c.finishChild(true)
	d.role, d.inner, d.floor, d.local = 0, 0, 0, false
}
func (c *MachineCursor) endDelimiter() {
	d := &c.delim
	if d.leading {
		c.literalSymbol(c.plan.delim.BeforeEnd, d.leadingAt)
		d.leading = false
	}
	if !c.endMarker(true) {
		c.finishChild(true)
		d.role = 0
		c.status |= Partial
	}
}
