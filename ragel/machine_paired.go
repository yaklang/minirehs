package ragel

import "math/bits"

// After a spelling fork, only equivalent local automata may reconverge.
// Widths, masks, histogram counts, prior hits, offsets and window
// alignment remain private to each lane. Never cross an output action.
func (s *GrammarStream) pairedSymbols(a *spanProgram, src []byte, b byte, pos int, f *flowRuntime, gap bool) (int, byte) {
	l, d := &s.raw, &s.derived
	m := &d.surfaceState
	if a.word == nil || d.stopped || !d.haveIdent && d.quote == 0 || d.escape || d.expr.number.active || d.expr.pending || m.pending || m.line || m.block || m.infix || m.utf8 != 0 || s.json.pending() || l.ac[0] != d.ac[0] || l.lastKind != d.lastKind {
		return 0, b
	}
	v, u := &s.field.Raw, &s.field.Derived
	tr, td := &l.terminal, &d.terminal
	hr, hd := &l.aggregate, &d.aggregate
	if x := s.listeners; x != nil {
		if x.actions.plan != nil || x.grams.plan != nil || x.stride.p != nil {
			return 0, b
		}
		tr, td = &x.raw, &x.decoded
		hr, hd = tr.roll, td.roll
	} else if !s.terminalActive {
		return 0, b
	}
	if hr == nil || hd == nil || !hr.histogram || !hd.histogram || tr.word != a.word || td.word != a.word ||
		tr.at < 3 || td.at < 3 || tr.run.prev != td.run.prev || tr.run.base != td.run.base || tr.state != 0 || td.state != 0 ||
		tr.dist != nil || td.dist != nil || tr.exact != nil && tr.node != 0 || td.exact != nil && td.node != 0 ||
		tr.phrase != nil && !tr.phrase.stopped || td.phrase != nil && !td.phrase.stopped {
		return 0, b
	}
	remaining := s.plan.limits.DerivedBytes - s.stats.DerivedBytes
	if remaining < 1 {
		return 0, b
	}

	w, j := a.word, s.plan.lex.combined
	ac, kind := l.ac[0], l.lastKind
	base, prev := tr.run.base, tr.run.prev
	var hits, tags byte
	var shape uint32
	var flags uint16
	n, atoms := 0, 0
	prior, last := l.last, l.last
	for {
		op := a.sym[b]
		if op == 0 {
			break
		}
		next := j.next[int(ac)+int(j.alpha[b])]
		if next >= 32768 {
			break
		}
		ac = next
		if f != nil {
			f.put(b, pos+n, gap)
		}
		hr.wide[b]++
		hd.wide[b]++
		code := int(op >> 16 & 63)
		hits |= w.out[base+code]
		tags |= byte(op >> 24)
		base, prev = (prev+code)*w.stride, code*w.stride
		delta := shapeStep[kind&31][b]
		kind = delta.kind
		shape |= delta.bound
		atoms += int(delta.add)
		flags |= uint16(op)
		bit := uint64(1) << (b & 63)
		v.Mask[b>>6] |= bit
		u.Mask[b>>6] |= bit
		prior, last = last, b
		n++
		if n == len(src) {
			break
		}
		b = src[n]
		if n == remaining {
			break
		}
	}
	if n == 0 {
		return 0, b
	}
	if n == 1 {
		m.previous = d.last
	} else {
		m.previous = prior
	}
	l.surfaceState.previous = prior
	t := s.plan.surface
	for lane := 0; lane < 2; lane++ {
		if lane == 1 {
			l, v, tr, hr = d, u, td, hd
		}
		l.last, l.lastKind, l.ac[0] = last, kind, ac
		l.prevIdent = ^(^l.prevIdent << uint(n))
		l.suffix, l.right = 0, 0
		tr.run.span.Hits |= hits
		tr.run.span.Tags |= tags
		tr.run.base, tr.run.prev = base, prev
		hr.out.Width += n
		i := v.Bytes
		v.Bytes += n
		v.Atoms += atoms
		v.Boundaries |= shape
		st := &l.surfaceState
		if l.quote == 0 {
			st.maybeLine = false
		}
		v.Surface.Flags |= flags
		v.Surface.Trimmed = v.Bytes - st.leading
		for q := a.totals; q != 0; q &= q - 1 {
			v.Surface.Totals[bits.TrailingZeros8(q)] += uint32(n)
		}
		if v.Words&t.Interior != 0 {
			st.priorMarker = true
		}
		if t.Syntax {
			for q := i | 31; q < v.Bytes; q += 32 {
				if q >= 63 {
					st.window.consider(q + 1)
				}
				st.window.prev, st.window.cur = st.window.cur, 0
			}
		}
	}
	s.field.RawEnd += n
	s.stats.RawBytes += n
	s.stats.DerivedBytes += n
	s.stats.MatcherSteps += n * 2
	return n, b
}
