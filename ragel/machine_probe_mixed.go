package ragel

import "math/bits"

// foldOpenPrefix executes a fresh, identity-spelling column. The probe
// supplies both ends of a single take and action interval, not an EOF.
// In particular a split marker, an open identifier, a pending operator
// and a decoder fork must all be resumable after this returns.
func (s *GrammarStream) foldOpenPrefix(a *spanProgram, chunk []byte, pos int, r *flowFold, roll *rollupState) {
	l, v := &s.raw, &s.field.Raw
	t, st := s.plan.surface, &l.surfaceState
	lex := &s.plan.lex
	islands := s.field.Active&ProjectIslands != 0
	act := openProbeActions(s.listeners, len(chunk))
	phrase := r.phrase
	if phrase != nil && phrase.stopped {
		phrase = nil
	}
	w, fs, node := r.word, r.state, r.node
	var tags, hits, at, first, follow byte
	p := a.product
	off := uint16(1)

	var simple uint32
	for i, b := range chunk {
		start := pos + i
		s.field.RawEnd = start + 1
		if act.dst != nil {
			act.dst[i] = b
			if act.sel != nil {
				act.selectByte(i, b)
			}
		}
		if phrase != nil && !phrase.Put(b) {
			phrase.stopped = true
			phrase = nil
		}
		if node != 0 && r.exact != nil {
			node = r.exact.next[int(node)*r.exact.width+int(r.exact.class[b])]
		}
		if roll.plan != nil {
			roll.put(b)
		}
		if r.retireDead && (roll.plan == nil || roll.histogram) {
			fs = 0
		} else if fs != 0 && r.forms != nil {
			fs = r.forms.stepOff(fs, b)
		}
		cell := p.steps[int(off)+int(p.alphabet[b])]
		off = uint16(cell)
		fw := w.fast[b]
		if fw.code != 0 {
			hit := byte(cell >> 16)
			tags |= fw.tags
			hits |= hit

			if at < 3 {
				at++
				if at == 3 {
					first = hit
				}
			}
		} else {
			r.whole = false
			if w.followedBy[b>>6]&(1<<(b&63)) != 0 {
				follow |= first
			}
			at, first = 0, 0
		}
		op := a.sym[b]
		if op == 0 || st.pending || st.line || st.block || st.infix || (st.utf8 != 0 && st.utf8 != 12) || l.escape || l.expr.pending || l.expr.number.active || (l.quote == 0 && !l.haveIdent && b-'0' <= 9 && v.Expr.State != Unsubscribed) {
			s.foldProductSymbol(p, cell, b, start)
			continue
		}
		l.right = 0
		v.Mask[b>>6] |= uint64(1) << (b & 63)
		d := shapeStep[l.lastKind&31][b]
		l.lastKind = d.kind
		v.Atoms += int(d.add)
		v.Boundaries |= d.bound
		if l.quote == 0 {
			st.maybeLine = false
			if !l.haveIdent && s.field.Active&projectStruct != 0 {
				if islands || s.field.Active&ProjectExpression != 0 {
					l.candidate = grammarHead{valid: b-'0' > 9}
				}
				l.identStart, l.identRaw, l.haveIdent = i, start, true
			}
		}
		st.previous = l.last
		v.Surface.Flags |= uint16(op)
		v.Surface.Trimmed = i + 1 - st.leading
		if v.Words&t.Interior != 0 {
			st.priorMarker = true
		}
		if t.Syntax && i&31 == 31 {
			if i >= 63 {
				st.window.consider(i + 1)
			}
			st.window.prev, st.window.cur = st.window.cur, 0
		}
		simple++
		if cell >= 1<<31 {
			seen := v.Words
			if islands {
				seen = 0
			}
			direct := l.wordState.matchOutputs(lex, i, true, seen, lex.combined.hits[p.restore(off)>>(p.shift&15)])
			v.Bytes++
			if direct != 0 {
				l.accept(s, v, direct, start+1)
			}
		} else {
			l.suffix = 0
			l.pushIdent(true)
			v.Bytes++
		}
		l.last = b
	}
	for bitsLeft := a.totals; bitsLeft != 0; bitsLeft &= bitsLeft - 1 {
		v.Surface.Totals[bits.TrailingZeros8(bitsLeft)] += simple
	}
	l.ac[0] = p.restore(off)
	r.at, r.initial, r.run.span.Hits, r.followed, r.run.span.Tags = at, first, hits, follow, tags
	restoreWordTail(r, l)
	r.state, r.node = fs, node
	n := len(chunk)
	act.commit(s.listeners, pos+n)
	s.stats.RawBytes += n
	s.stats.MatcherSteps += n
	if s.joined {
		s.stats.JoinedBytes += n
		s.stats.DerivedBytes += n
	}
}
