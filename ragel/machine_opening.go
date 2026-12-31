package ragel

// DelimiterFacts is independent of the individual child status. A
// noncanonical but recoverable selector never certifies complete framing.
type DelimiterFacts struct {
	Sections int
	Status   GrammarStatus
	Closed   bool
}

func (r *FlowCursor) Delimiter() DelimiterFacts { return r.machine.delim.facts }

func (c *MachineCursor) markDelimiter(st GrammarStatus) {
	c.delim.facts.Status |= st
	c.status |= st
}

type openingLine struct {
	prefix, n      int
	ended, pending bool
}

// An opt-in recovery can bind a missing register from the first physical
// marker. For a declared selector only case-equivalent bytes may recover.
// A mismatch cannot choose an unrelated token for a subsequent section.
// The opening is recognized incrementally. No body prefix is re-submitted.
func (c *MachineCursor) openingByte(role Role, b byte) bool {
	d, p := &c.delim, c.plan.delim
	a := &d.opening
	if d.role == 0 {
		d.role, d.start = role, c.pos
	}
	if a.prefix < len(p.Prefix) {
		if b == p.Prefix[a.prefix] {
			a.prefix++
		} else {
			c.markDelimiter(Invalid | Recovered)
			a.prefix = 0
			if b == p.Prefix[0] {
				a.prefix++
			}
		}
		return true
	}
	if b == p.LineEnd {
		a.ended = true
		if !d.sealed && a.n > 0 {
			d.n, d.sealed = a.n, true
			c.markDelimiter(Invalid | Recovered)
		}
		if a.n == 0 || a.n != d.n || !d.sealed {
			c.markDelimiter(Invalid | Partial)
			d.bad = true
			return true
		}
		d.matched = len(p.Prefix) + a.n
		c.endMarker(false)
		return true
	}
	if !a.pending && p.BeforeEnd != 0 && b == p.BeforeEnd {
		a.pending = true
		return true
	}
	if a.pending || a.n >= p.RecoveryLimit {
		a.ended, d.bad = true, true
		c.markDelimiter(Invalid | Overflow)
		return false
	}
	if d.sealed {
		if a.n == d.n && p.pad[b] {
			return true
		}
		if a.n == d.n || !sameSelectorByte(b, d.token[a.n]) {
			a.ended, d.bad = true, true
			c.markDelimiter(Invalid | Recovered)
			return false
		}
		if b != d.token[a.n] {
			c.markDelimiter(Invalid | Recovered)
		}
	}
	d.token[a.n] = b
	a.n++
	return true
}

func sameSelectorByte(a, b byte) bool {
	return a == b || a^b == 32 && a|32 >= 'a' && a|32 <= 'z'
}
