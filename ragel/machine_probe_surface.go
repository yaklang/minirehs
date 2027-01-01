package ragel

// A prefix of a surface-only column has no expression, field group or
// transform state. Compile the overlapping population counts into byte
// lanes. Each batch has at most 255 symbols, bounding the sum of each lane. All
// delimiter and quote state still belongs to the ordinary surface cursor.
type probeSurfaceOp struct {
	totals, win                      uint64
	flags                            uint16
	alpha                            byte
	ident, counted, trim, structural bool
}
type probeSurface [256]probeSurfaceOp

func compileProbeSurface(g *GrammarPlan) *probeSurface {
	t := g.surface
	p := new(probeSurface)
	for i := range p {
		b := byte(i)
		o := &p[b]
		o.flags, o.alpha = t.Flags[b], g.lex.combined.alpha[b]
		o.ident, o.counted, o.trim = grammarIdent(b), t.Counted[b], t.Trim[b]
		o.structural = t.paren[b] != 0 || t.flags[b]&surfaceQuote != 0 ||
			len(t.LineOpen) != 0 && b == t.LineOpen[0] ||
			len(t.BlockOpen) != 0 && b == t.BlockOpen[0]
		if t.Syntax {
			o.win = syntaxWindowTable[b]
		}
		for j := 0; j < 8; j++ {
			o.totals |= uint64((t.Totals[b]>>j)&1) << (8 * j)
		}
	}
	return p
}

// No list, property-name or terminal observers can be bound here.
// A property value can inherit a dictionary from its committed key.
func canBindProbeSurface(role Role, ports []FlowPort, routes *[flowParts]flowRoute) bool {
	if routes == nil {
		return true
	}
	if int(role) >= len(ports) || ports[role].Role != role {
		return false
	}
	p := &ports[role]
	r := &routes[p.Part]
	return p.List == nil && p.Properties == nil && r.grams == nil && r.stride == nil &&
		r.rollup == nil && r.distribution == nil && r.forms == nil && r.word == nil && r.phrase == nil &&
		(r.actions == nil || r.actions.intervals != nil)
}

// Unlike an identifier, a bare surface never needs a width proof. Offer
// each symbol directly to the edge and its subscribers together, leaving
// the separator for the usual commit. This also covers unknown lengths
// and malformed fields: the stream remains live at the end of each batch.
func (c *MachineCursor) openSurfaceEntry(edge *machineEdge, pr *edgeProbe, src []byte) int {
	s := &c.stream
	c.state = edge.next
	s.plan = pr.prog
	s.beginProbed(edge.take, c.pos, pr)
	if f := c.flow; f != nil {
		f.open(s, edge.take, c.pos)
		f.field.id.Scope = c.nesting.scope()
	}
	n := min(len(src), 255)
	x := s.listeners
	if x != nil && x.actions.plan != nil {
		// Bound the batch by the earliest possible selector change.
		// There is no second scan to measure equal runs.
		a := &x.actions
		n = min(n, a.plan.max)
		if sel := a.plan.selection; sel != nil {
			n = min(n, sel.Minimum-1, sel.Runs.keep)
			if sel.sample != nil {
				n = min(n, sel.sample.limit-1)
			}
		}
		if n <= 0 || x.selActive || !a.deferred || a.status != 0 || len(a.raw) != 0 ||
			x.effective != nil && x.effective.nextPhysical != c.pos {
			s.acceptByte(src[0])
			s.stats.RawBytes++
			c.pos++
			return 1
		}
	}
	n = pr.surface.feed(s, src[:n], c.pos, x, &pr.attr)
	c.pos += n
	return n
}

func (p *probeSurface) feed(s *GrammarStream, src []byte, pos int, x *flowField, attr *[256]uint8) int {
	l, v := &s.raw, &s.field.Raw
	t, lex := s.plan.surface, &s.plan.lex
	j := lex.combined
	st := &l.surfaceState
	a := openProbeActions(x, len(src))
	var ex *ExactWords
	var node uint16
	if x != nil {
		ex, node = x.raw.exact, x.raw.node
	}
	var packed, words uint64
	var ac uint16
	var flags uint16
	var kind byte
	var bound uint32
	var atoms int
	var last byte
	n := 0
	for i, b := range src {
		if attr[b]&probeInNoFork == 0 {
			break
		}
		n = i + 1
		o := &p[b]
		if a.dst != nil {
			a.dst[i] = b
			if a.sel != nil {
				a.selectByte(i, b)
			}
		}
		if ex != nil && node != 0 {
			node = ex.next[int(node)*ex.width+int(ex.class[b])]
		}
		if l.right != 0 {
			if !o.ident {
				words |= l.right
			}
			l.right = 0
		}
		bit := uint64(1) << (b & 63)
		m := &v.Mask[b>>6]
		if o.counted {
			v.Surface.Count++
			if *m&bit == 0 {
				v.Surface.Distinct++
			}
		}
		*m |= bit
		d := shapeStep[kind&31][b]
		kind = d.kind
		atoms += int(d.add)
		bound |= d.bound
		flags |= o.flags
		packed += o.totals
		if t.Syntax {
			st.window.cur += o.win
			if i&31 == 31 {
				if i >= 63 {
					st.window.consider(i + 1)
				}
				st.window.prev, st.window.cur = st.window.cur, 0
			}
		}
		if !o.trim {
			v.Surface.Trimmed = i + 1 - st.leading
		} else if v.Surface.Trimmed == 0 {
			st.leading++
		}
		if t.CheckUTF8 && st.utf8 != 12 && (b >= 128 || st.utf8 != 0) {
			st.utf8 = stepUTF8State(st.utf8, b)
		}
		if words&t.Interior != 0 {
			st.priorMarker = true
		}
		if o.structural || l.quote != 0 || st.pending || st.line || st.block || st.infix {
			if q := t.paren[b]; q > 0 {
				st.dirtyParens = true
				st.levels[q-1]++
				v.Surface.Depth = max(v.Surface.Depth, st.levels[q-1])
			} else if q < 0 && st.levels[-q-1] != 0 {
				st.levels[-q-1]--
			}
			if t.flags[b]&surfaceQuote != 0 {
				v.Surface.Quotes++
			}
			l.last = last
			l.surfaceTransition(t, v, b, st.previous)
		}
		st.previous = last
		last = b
		q := j.next[int(ac)+int(o.alpha)]
		ac = q & 32767
		if q < 32768 {
			l.suffix = 0
			l.pushIdent(o.ident)
		} else {
			words |= l.wordState.matchOutputs(lex, i, o.ident, words, j.hits[ac>>(j.shift&15)])
		}
	}
	l.ac[0], l.last, l.lastKind = ac, last, kind
	v.Words, v.Classes = words, lex.classify(words)
	v.Atoms, v.Bytes, v.Boundaries = atoms, n, bound
	v.Surface.Flags = flags
	for i := range v.Surface.Totals {
		v.Surface.Totals[i] = uint32(byte(packed))
		packed >>= 8
	}
	if x != nil {
		x.raw.node = node
		if a.dst != nil {
			a.dst = a.dst[:n]
		}
		a.commit(x, pos+n)
	}
	s.field.RawEnd = pos + n
	s.stats.RawBytes += n
	s.stats.MatcherSteps += n
	return n
}
