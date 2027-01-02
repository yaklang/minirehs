package ragel

// A prefix can bind a query member, a semicolon-delimited attribute,
// or a second occurrence of the same typed prefix on a subsequent line.
// All three consume the live component cursor. Different newline encodings
// are ordered by grammar precedence, not by when the field was requested.
type referenceEnvelope struct {
	key, term               uint16
	start, offset           int
	wanted, done, pairs, eq bool
	lines                   lineBoundary
}

func (e *referenceEnvelope) reset(i int)                  { *e = referenceEnvelope{start: i + 1} }
func (e *referenceEnvelope) clone(src *referenceEnvelope) { *e = *src }

func (e *referenceEnvelope) push(p *ReferenceLayoutSpec, z *ReferenceSections, i int, b byte) {
	if z.Start&p.RepeatedPrefix != 0 {
		e.lines.push(p, b)
		return
	}
	if e.done {
		return
	}
	query := z.Start&p.QueryPrefixes != 0
	if !e.pairs {
		if query && b == '?' || !query && b == ';' {
			if query && i <= 4 || !query && i-e.start < 3 {
				e.done = true
				return
			}
			e.pairs = true
			e.key = 1
		}
		return
	}
	if query && b == '&' || !query && b == ';' {
		if query && e.wanted {
			e.done = true
		}
		e.key, e.offset, e.eq, e.wanted = 1, 0, false, false
		return
	}
	if !e.eq {
		if b == '=' {
			e.eq = true
			m := p.Keys.output[e.key]
			e.wanted = query && m&p.QueryKeys != 0 || !query && m&p.AttributeKeys != 0
		} else {
			e.key = p.Keys.next[e.key][b]
			e.offset++
		}
		return
	}
	if !e.wanted {
		return
	}
	if query {
		var bits uint64
		e.term, bits, _ = p.ValueTerms.Step(e.term, b)
		if bits != 0 {
			z.Paired = true
			e.done = true
		}
	} else {
		z.Attribute = true
		e.done = true
	}
}

func (e *referenceEnvelope) finish(p *ReferenceLayoutSpec, z *ReferenceSections) {
	if z.Start&p.RepeatedPrefix != 0 {
		z.Repeated = e.lines.matches()
	}
}

type lineBoundary struct {
	suffix                    ReferenceReader
	n, extent                 int
	value, body, space, saved bool
	level, escape, phase      uint8
	last                      byte
	dfa                       uint16
}

func (r *lineBoundary) push(p *ReferenceLayoutSpec, b byte) {
	ws := b == ' ' || b >= '\t' && b <= '\r'
	if !r.value {
		if ws {
			return
		}
		r.value = true
	}
	var level uint8
	if b == '\n' {
		level = 2
		if r.last == '\r' {
			level = 3
		}
	}
	r.last = b
	switch {
	case r.escape == 3 && b == 'n':
		level = 1
		r.escape = 0
	case r.escape == 2 && b == '\\':
		r.escape = 3
	case r.escape == 1 && b == 'r':
		r.escape = 2
	case b == '\\':
		r.escape = 1
	default:
		r.escape = 0
	}
	if level > r.level {
		r.level, r.phase, r.dfa = level, 1, 1
		r.body, r.space, r.saved = false, false, false
		r.n, r.extent = 0, 0
		return
	}
	switch r.phase {
	case 1:
		if ws && r.dfa == 1 {
			return
		}
		r.dfa = p.Prefix.next[r.dfa][b]
		if r.dfa == 0 {
			r.phase = 0
			return
		}
		if p.Prefix.output[r.dfa]&p.RepeatedPrefix != 0 {
			r.phase = 2
			r.suffix = p.Reference.Start()
		}
	case 2:
		if !r.body && ws {
			return
		}
		r.body = true
		if ws && !r.space {
			r.saved = r.matches()
		}
		r.space = ws
		r.n++
		if !ws {
			r.extent = r.n
		}
		r.suffix.advance(b)
	}
}
func (r *lineBoundary) matches() bool {
	if r.phase != 2 || r.extent < 5 {
		return false
	}
	if r.space {
		return r.saved
	}
	f := r.suffix
	return f.Feed(nil, true) == 0 && !f.f.Dirty && (f.f.Host.Qualified || f.f.At >= 0)
}
