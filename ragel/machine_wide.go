package ragel

// Prepare a single alphabet after the terminal's last possible change of
// mode. The only remaining sequence history has two code positions.
type wideOpcode struct {
	row               uint16
	code, tags, alpha byte
	in, ident, follow bool
}
type wideProgram [256]wideOpcode

func compileWide(a *spanProgram, k *GrammarPlan, row *machineRow, id uint16) {
	if a.word == nil || len(k.triggers) != 0 || k.terminal == nil || k.terminal.rollup == nil || !k.terminal.rollup.wideEntropy {
		return
	}
	w := a.word
	var work wideProgram
	a.universal = true
	for i := range work {
		if row.table[i] != id {
			a.universal = false
		}
		e := w.alphabet[i]
		code := e.id()
		work[i] = wideOpcode{uint16(int(code) * w.stride), code, e.tags(), byte(k.lex.combined.alpha[i]), row.table[i] == id, grammarIdent(byte(i)), w.followedBy[i>>6]>>(i&63)&1 != 0}
	}
	a.wide = &work
}

func (s *GrammarStream) longRaw(a *spanProgram, src []byte, b byte, pos int) (int, byte) {
	if s.guard != nil || s.sequence != nil || s.joined || s.field.Derived.View != RawView || s.emitting() || s.escape.n != 0 {
		return 0, b
	}
	l := &s.raw
	r, hist := &l.terminal, &l.aggregate
	if x := s.listeners; x != nil {
		if x.actions.plan != nil || x.stride.p != nil || x.grams.plan != nil {
			return 0, b
		}
		r = &x.raw
		hist = r.roll
	} else if !s.terminalActive {
		return 0, b
	}
	if r.word != a.word || r.forms == nil || r.state != 0 || r.dist != nil || r.exact != nil && r.node != 0 || r.phrase != nil && !r.phrase.stopped || hist == nil || !hist.histogram {
		return 0, b
	}
	v := &s.field.Raw
	j := s.plan.lex.combined
	w := a.word
	row := a.wide
	prev, base := r.run.prev, r.run.base
	at, first, match, follow, tags := r.at, r.initial, r.run.span.Hits, r.followed, r.run.span.Tags
	state := l.ac[0]
	n := 0
	t := s.plan.surface
	delayed := a.universal && len(src) >= 640 && hist.out.Width == v.Bytes
	st := &l.surfaceState
	for {
		op := row[b]
		if !op.in {
			break
		}
		hist.wide[b]++
		if op.code != 0 {
			hit := w.out[base+int(op.code)]
			match |= hit
			tags |= op.tags
			if at < 3 {
				at++
				if at == 3 {
					first = hit
				}
			}
			base = prev*w.stride + int(op.row)
			prev = int(op.row)
		} else {
			if op.follow {
				follow |= first
			}
			r.whole = false
			first, at, prev, base = 0, 0, 0, 0
		}
		if l.right != 0 {
			if !op.ident {
				l.accept(s, v, l.right, pos+n)
			}
			l.right = 0
		}
		d := shapeStep[l.lastKind&31][b]
		v.Atoms += int(d.add)
		v.Boundaries |= d.bound
		l.lastKind = d.kind
		if delayed {
			prev := st.previous
			st.previous = l.last
			if t.Syntax {
				st.window.push(v.Bytes, b)
			}
			if !t.Trim[b] {
				v.Surface.Trimmed = v.Bytes + 1 - st.leading
			} else if v.Surface.Trimmed == 0 {
				st.leading++
			}
			if t.CheckUTF8 {
				st.utf8 = stepUTF8State(st.utf8, b)
			}
			if c := t.paren[b]; c > 0 {
				st.levels[c-1]++
				v.Surface.Depth = max(st.levels[c-1], v.Surface.Depth)
			} else if c < 0 && st.levels[-c-1] != 0 {
				st.levels[-c-1]--
			}
			if v.Words&t.Interior != 0 {
				st.priorMarker = true
			}
			if l.quote == 0 || st.infix || l.escape || b == l.quote || b == t.Escape || st.line || st.block {
				was := l.quote != 0
				if l.surfaceTransition(t, v, b, prev) {
					if v.Expr.State != Unsubscribed {
						l.expr.masked(s, v, l, b, pos+n+1, was)
					}
				} else if s.field.Active&(ProjectGroups|ProjectIslands) != 0 {
					l.structureSymbol(s, v, b, pos+n, pos+n+1)
				}
			}
		} else {
			bit := uint64(1) << (b & 63)
			m := &v.Mask[b>>6]
			l.surfaceState.seen = *m&bit != 0
			*m |= bit

			l.structure(s, v, b, pos+n, pos+n+1)
		}
		q := j.next[int(state)+int(op.alpha)]
		state = q & 32767
		if q >= 32768 {
			seen := v.Words
			if s.field.Active&ProjectIslands != 0 {
				seen = 0
			}
			direct := l.wordState.matchOutputs(&s.plan.lex, v.Bytes, op.ident, seen, j.hits[state>>(j.shift&15)])
			v.Bytes++
			if direct != 0 {
				l.accept(s, v, direct, pos+n+1)
			}
		} else {
			l.suffix = 0
			l.pushIdent(op.ident)
			v.Bytes++
		}
		l.last = b
		n++
		if n == len(src) {
			break
		}
		b = src[n]
	}
	r.run.prev, r.run.base = prev, base
	r.at, r.initial, r.run.span.Hits, r.followed, r.run.span.Tags = at, first, match, follow, tags
	if delayed {
		hist.wide.aggregateSurface(t, v)
	}
	hist.out.Width += n
	l.ac[0] = state
	s.field.RawEnd += n
	s.stats.RawBytes += n
	s.stats.MatcherSteps += n
	return n, b
}
