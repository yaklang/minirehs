package ragel

import "math/bits"

func isPlainPostForkByte(view GrammarView, b byte) bool {
	if view == JSONView {
		return b >= 32 && b < 128 && b != '\\' && b != '"'
	}
	return b != '%' && (view != FormView || b != '+')
}

// postForkSpan keeps a forked field (PercentView, FormView, or JSONView) inside
// a single dual-lane loop across [A-Za-z0-9]+ runs, valid %HH / + / \x escapes,
// and 1:1 ASCII punctuation without bouncing back to MachineCursor.Feed.
func (s *GrammarStream) postForkSpan(a *spanProgram, row *machineRow, id uint16, src []byte, b byte, pos int, f *flowRuntime, gap bool) (int, byte) {
	if s.guard != nil || s.sequence != nil || s.emitting() || s.joined || s.field.Derived.View == RawView || s.derived.stopped || s.gramDecoderActive() {
		return 0, b
	}
	var tr, td *flowFold
	var hr, hd *rollupState
	hasListeners := false
	if x := s.listeners; x != nil {
		if x.actions.plan != nil || x.grams.plan != nil || x.stride.p != nil {
			return 0, b
		}
		hasListeners = true
		tr, td = &x.raw, &x.decoded
		hr, hd = tr.roll, td.roll
	} else if s.terminalActive {
		hr, hd = &s.raw.aggregate, &s.derived.aggregate
	}

	view := s.field.Derived.View
	// Promote compact rollups in O(1) when an immediate plain prefix proves Width > limit.
	if s.escape.n == 0 && !s.json.pending() &&
		((hr != nil && !hr.histogram && hr.plan != nil && !hr.finalized && hr.plan.wideEntropy) ||
			(hd != nil && !hd.histogram && hd.plan != nil && !hd.finalized && hd.plan.wideEntropy)) {
		maxCheck := len(src)
		if remBudget := s.plan.limits.DerivedBytes - s.stats.DerivedBytes; remBudget < maxCheck {
			maxCheck = remBudget
		}
		if maxCheck > 65 {
			maxCheck = 65
		}
		plainK := 0
		for plainK < maxCheck {
			ch := src[plainK]
			if row.table[ch] != id || !isPlainPostForkByte(view, ch) {
				break
			}
			plainK++
		}
		if plainK > 0 {
			if hr != nil && !hr.histogram && hr.plan != nil && !hr.finalized && hr.plan.wideEntropy && hr.out.Width+plainK > hr.plan.limit {
				hr.promote()
				hr.histogram = true
			}
			if hd != nil && !hd.histogram && hd.plan != nil && !hd.finalized && hd.plan.wideEntropy && hd.out.Width+plainK > hd.plan.limit {
				hd.promote()
				hd.histogram = true
			}
		}
	}

	limit := s.plan.limits.DerivedBytes
	n := 0
	for n < len(src) && !s.derived.stopped {
		if s.escape.n != 0 || s.json.pending() {
			if f != nil {
				f.put(b, pos+n, gap)
			}
			s.acceptByte(b)
			s.stats.RawBytes++
			n++
			if n == len(src) {
				break
			}
			b = src[n]
			if row.table[b] != id {
				break
			}
			continue
		}

		if a.sym[b] != 0 && n+1 < len(src) && a.sym[src[n+1]] != 0 {
			if k, nextB := s.pairedSymbols(a, src[n:], b, pos+n, f, gap); k != 0 {
				n += k
				if n == len(src) {
					break
				}
				b = nextB
				if row.table[b] != id {
					break
				}
				continue
			}
		}

		if view != JSONView && b == '%' && n+2 < len(src) && s.stats.DerivedBytes < limit {
			b1, b2 := src[n+1], src[n+2]
			if row.table[b1] == id && row.table[b2] == id {
				h1, h2 := unhexByte(b1), unhexByte(b2)
				if h1 >= 0 && h2 >= 0 {
					p0 := pos + n
					if f != nil {
						f.put('%', p0, gap)
						f.put(b1, p0+1, gap)
						f.put(b2, p0+2, gap)
					}
					s.field.RawEnd = p0 + 1
					if hasListeners {
						tr.put('%')
					}
					s.raw.consumeLookahead(s, &s.field.Raw, '%', p0, p0+1, true, b1)
					s.escape.start = p0
					s.escape.n = 1

					s.field.RawEnd = p0 + 2
					if hasListeners {
						tr.put(b1)
					}
					s.escape.digit = int8(h1)
					s.raw.consumeLookahead(s, &s.field.Raw, b1, p0+1, p0+2, true, b2)
					s.escape.first, s.escape.firstAt, s.escape.high = b1, p0+1, byte(h1)<<4
					s.escape.n = 2

					s.field.RawEnd = p0 + 3
					if hasListeners {
						tr.put(b2)
					}
					s.escape.digit = int8(h2)
					has3 := n+3 < len(src) && row.table[src[n+3]] == id
					var b3 byte
					if has3 {
						b3 = src[n+3]
					}
					s.raw.consumeLookahead(s, &s.field.Raw, b2, p0+2, p0+3, has3, b3)
					s.escape.n = 0

					decB := byte(h1<<4 | h2)
					s.field.Derived.Boundaries |= MorphBoundDecodeDelta | MorphBoundEncEscape
					s.stats.DerivedBytes++
					if hasListeners {
						td.put(decB)
					}
					has3Der := has3 && isPlainPostForkByte(view, b3) && s.stats.DerivedBytes < limit
					s.derived.consumeLookahead(s, &s.field.Derived, decB, p0, p0+3, has3Der, b3)
					s.stats.RawBytes += 3
					n += 3
					if n == len(src) {
						break
					}
					b = src[n]
					if row.table[b] != id {
						break
					}
					continue
				}
			}
		}

		if view == FormView && b == '+' && s.stats.DerivedBytes < limit {
			p0 := pos + n
			if f != nil {
				f.put('+', p0, gap)
			}
			s.field.RawEnd = p0 + 1
			if hasListeners {
				tr.put('+')
			}
			has1 := n+1 < len(src) && row.table[src[n+1]] == id
			var b1 byte
			if has1 {
				b1 = src[n+1]
			}
			s.raw.consumeLookahead(s, &s.field.Raw, '+', p0, p0+1, has1, b1)
			s.field.Derived.Boundaries |= MorphBoundDecodeDelta
			s.stats.DerivedBytes++
			if hasListeners {
				td.put(' ')
			}
			has1Der := has1 && isPlainPostForkByte(view, b1) && s.stats.DerivedBytes < limit
			s.derived.consumeLookahead(s, &s.field.Derived, ' ', p0, p0+1, has1Der, b1)
			s.stats.RawBytes++
			n++
			if n == len(src) {
				break
			}
			b = src[n]
			if row.table[b] != id {
				break
			}
			continue
		}

		if view == JSONView && b == '\\' && n+1 < len(src) && s.stats.DerivedBytes < limit {
			c := src[n+1]
			val := jsonSimpleEscapes[c]
			if row.table[c] == id && val != 0 {
				p0 := pos + n
				if f != nil {
					f.put('\\', p0, gap)
					f.put(c, p0+1, gap)
				}
				s.field.RawEnd = p0 + 1
				if hasListeners {
					tr.put('\\')
				}
				s.raw.consumeLookahead(s, &s.field.Raw, '\\', p0, p0+1, true, c)

				s.field.RawEnd = p0 + 2
				if hasListeners {
					tr.put(c)
				}
				has2 := n+2 < len(src) && row.table[src[n+2]] == id
				var b2 byte
				if has2 {
					b2 = src[n+2]
				}
				s.raw.consumeLookahead(s, &s.field.Raw, c, p0+1, p0+2, has2, b2)

				s.field.Derived.Boundaries |= MorphBoundDecodeDelta | MorphBoundEncEscape
				s.stats.DerivedBytes++
				if hasListeners {
					td.put(val)
				}
				has2Der := has2 && isPlainPostForkByte(view, b2) && s.stats.DerivedBytes < limit
				s.derived.consumeLookahead(s, &s.field.Derived, val, p0, p0+2, has2Der, b2)
				s.stats.RawBytes += 2
				n += 2
				if n == len(src) {
					break
				}
				b = src[n]
				if row.table[b] != id {
					break
				}
				continue
			}
		}

		if isPlainPostForkByte(view, b) && s.stats.DerivedBytes < limit {
			p0 := pos + n
			if f != nil {
				f.put(b, p0, gap)
			}
			s.field.RawEnd = p0 + 1
			if hasListeners {
				tr.put(b)
			}
			has1 := n+1 < len(src) && row.table[src[n+1]] == id
			var b1 byte
			if has1 {
				b1 = src[n+1]
			}
			s.raw.consumeLookahead(s, &s.field.Raw, b, p0, p0+1, has1, b1)
			s.stats.DerivedBytes++
			if hasListeners {
				td.put(b)
			}
			has1Der := has1 && isPlainPostForkByte(view, b1) && s.stats.DerivedBytes < limit
			s.derived.consumeLookahead(s, &s.field.Derived, b, p0, p0+1, has1Der, b1)
			s.stats.RawBytes++
			n++
			if n == len(src) {
				break
			}
			b = src[n]
			if row.table[b] != id {
				break
			}
			continue
		}

		// Malformed escape, \uXXXX, UTF-8, or budget boundary: step via acceptByte.
		if f != nil {
			f.put(b, pos+n, gap)
		}
		s.acceptByte(b)
		s.stats.RawBytes++
		n++
		if n == len(src) {
			break
		}
		b = src[n]
		if row.table[b] != id {
			break
		}
	}
	return n, b
}

// After a spelling fork, advance both raw and derived lanes in lockstep
// across non-forking identifier/quoted spans. Supports diverged lastKind
// right after an escape, auto-attaching identifier state on byte 0, 3-byte
// WordPlan convergence to a single lookup per byte, and selfMask Forms skipping.
func (s *GrammarStream) pairedSymbols(a *spanProgram, src []byte, b byte, pos int, f *flowRuntime, gap bool) (int, byte) {
	l, d := &s.raw, &s.derived
	sr, m := &l.surfaceState, &d.surfaceState
	if a.word == nil || d.stopped || a.sym[b] == 0 ||
		l.escape || d.escape ||
		l.expr.number.active || d.expr.number.active ||
		l.expr.pending || d.expr.pending ||
		sr.pending || sr.line || sr.block || sr.infix || sr.utf8 != 0 ||
		m.pending || m.line || m.block || m.infix || m.utf8 != 0 ||
		s.json.pending() {
		return 0, b
	}
	v, u := &s.field.Raw, &s.field.Derived
	active := s.field.Active
	canStartIdent := b < '0' || b > '9' || v.Expr.State == Unsubscribed
	if !l.haveIdent && l.quote == 0 {
		if !canStartIdent {
			return 0, b
		}
		l.right = 0
		if active&(ProjectGroups|ProjectIslands) != 0 {
			if active&ProjectIslands != 0 {
				l.candidate = grammarHead{valid: b < '0' || b > '9'}
			}
			l.identStart, l.identRaw = v.Bytes, pos
			l.haveIdent = true
		}
		sr.maybeLine = false
	}
	if !d.haveIdent && d.quote == 0 {
		if !(b < '0' || b > '9' || u.Expr.State == Unsubscribed) {
			return 0, b
		}
		d.right = 0
		if active&(ProjectGroups|ProjectIslands) != 0 {
			if active&ProjectIslands != 0 {
				d.candidate = grammarHead{valid: b < '0' || b > '9'}
			}
			d.identStart, d.identRaw = u.Bytes, pos
			d.haveIdent = true
		}
		m.maybeLine = false
	}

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
	if hr == nil || hd == nil || tr.word != a.word || td.word != a.word ||
		tr.forms == nil || td.forms == nil || tr.forms != td.forms ||
		tr.dist != nil || td.dist != nil ||
		tr.exact != nil && tr.node != 0 || td.exact != nil && td.node != 0 ||
		tr.phrase != nil && !tr.phrase.stopped || td.phrase != nil && !td.phrase.stopped {
		return 0, b
	}
	capSpan := len(src)
	if remaining := s.plan.limits.DerivedBytes - s.stats.DerivedBytes; remaining < 1 {
		return 0, b
	} else if remaining < capSpan {
		capSpan = remaining
	}

	var member *listScan
	var spec *listActions
	var specFlat []uint16
	var specAlpha *[256]byte
	var memberOffset int
	if f != nil && f.linkedTail != nil && f.source.plainTail && !gap {
		scan := &f.pair.pair
		memberOffset = pos - f.start - scan.event.Equal - 1
		if memberOffset > 0 && !scan.object && scan.literal == 0 && scan.event.ValueID == 0 {
			member = scan
			if scan.forms {
				spec = f.linkedTail.fields
				if spec.forms != nil {
					specFlat = spec.forms.flat
					specAlpha = &spec.forms.alpha
				}
			}
			f = nil
		}
	}

	w, j := a.word, s.plan.lex.combined
	acR, acD := l.ac[0], d.ac[0]
	fsR, fsD := tr.state, td.state
	forms := tr.forms
	formsFlat := forms.flat
	formsAlpha := &forms.alpha
	stepFSR, stepFSD := fsR, fsD
	keepFSR, keepFSD := false, false
	if formsFlat != nil {
		if stepFSR != 0 {
			fid := uint16((uint64(stepFSR) * forms.magic) >> 32)
			if (a.symMask0&^forms.selfMask[fid][0])|(a.symMask1&^forms.selfMask[fid][1]) == 0 {
				keepFSR = true
				stepFSR = 0
			}
		}
		if stepFSD != 0 {
			fid := uint16((uint64(stepFSD) * forms.magic) >> 32)
			if (a.symMask0&^forms.selfMask[fid][0])|(a.symMask1&^forms.selfMask[fid][1]) == 0 {
				keepFSD = true
				stepFSD = 0
			}
		}
	}
	keepMemFS := false
	if spec != nil && specFlat != nil && member.formState != 0 {
		fid := uint16((uint64(member.formState) * spec.forms.magic) >> 32)
		if (a.symMask0&^spec.forms.selfMask[fid][0])|(a.symMask1&^spec.forms.selfMask[fid][1]) == 0 {
			keepMemFS = true
		}
	}
	wideR, wideD := hr.histogram, hd.histogram
	bothWide := wideR && wideD
	baseR, prevR := tr.run.base, tr.run.prev
	baseD, prevD := td.run.base, td.run.prev
	atR, initR, hitsR := tr.at, tr.initial, tr.run.span.Hits
	atD, initD, hitsD := td.at, td.initial, td.run.span.Hits
	var spanHits, tags byte
	var atomsR, atomsD, atomsCommon int
	var shapeR, shapeD, shapeCommon uint32
	var kind byte
	var flags uint16
	var mask0, mask1 uint64
	n := 0
	prior, last := l.last, l.last

	// 1. Peel up to 3 bytes until lastKind and WordPlan 2-byte trigram states converge across both lanes.
	for n == 0 || atR < 3 || atD < 3 || prevR != prevD || baseR != baseD {
		op := a.sym[b]
		if op == 0 {
			break
		}
		alpha := int(j.alpha[b])
		nextR := j.next[int(acR)+alpha]
		nextD := nextR
		if acD != acR {
			nextD = j.next[int(acD)+alpha]
		}
		if (nextR | nextD) >= 32768 {
			break
		}
		acR, acD = nextR, nextD

		if f != nil {
			f.put(b, pos+n, gap)
		} else if spec != nil {
			mAt := memberOffset + n
			if spec.limit != 0 && mAt >= spec.limit {
				member.forms = false
				member.event.Value = ListValue{}
				spec = nil
			} else {
				if member.formState != 0 && !keepMemFS {
					if specFlat != nil {
						member.formState = specFlat[int(member.formState)+int(specAlpha[b])]
					} else {
						member.formState = spec.forms.next[member.formState][b]
					}
				}
				if h := spec.contains; h != nil {
					member.words.step(h, b)
				}
				if mAt == member.marks.next {
					member.marks.consume(spec.windows, b)
				}
			}
		}

		if bothWide {
			hr.wide[b]++
			hd.wide[b]++
		} else {
			if wideR {
				hr.wide[b]++
			} else {
				hr.put(b)
			}
			if wideD {
				hd.wide[b]++
			} else {
				hd.put(b)
			}
		}

		fw := w.fast[b]
		tags |= fw.tags
		c := int(fw.code)
		hR := w.out[baseR+c]
		hitsR |= hR
		if atR < 3 {
			atR++
			if atR == 3 {
				initR = hR
			}
		}
		baseR, prevR = prevR+int(fw.s1), int(fw.s2)

		hD := w.out[baseD+c]
		hitsD |= hD
		if atD < 3 {
			atD++
			if atD == 3 {
				initD = hD
			}
		}
		baseD, prevD = prevD+int(fw.s1), int(fw.s2)

		if (stepFSR | stepFSD) != 0 {
			if formsFlat != nil {
				fa := int(formsAlpha[b])
				if stepFSR != 0 {
					stepFSR = formsFlat[int(stepFSR)+fa]
				}
				if stepFSD != 0 {
					stepFSD = formsFlat[int(stepFSD)+fa]
				}
			} else {
				if stepFSR != 0 {
					stepFSR = forms.next[stepFSR][b]
				}
				if stepFSD != 0 {
					stepFSD = forms.next[stepFSD][b]
				}
			}
		}

		if n == 0 {
			dR := shapeStep[l.lastKind&31][b]
			dD := shapeStep[d.lastKind&31][b]
			atomsR, shapeR = int(dR.add), dR.bound
			atomsD, shapeD = int(dD.add), dD.bound
			kind = dR.kind
		} else {
			delta := shapeStep[kind&31][b]
			kind = delta.kind
			shapeCommon |= delta.bound
			atomsCommon += int(delta.add)
		}

		flags |= uint16(op)
		bit := uint64(1) << (b & 63)
		hi := uint64(b >> 6)
		mask0 |= bit & (hi - 1)
		mask1 |= bit & -hi
		prior, last = last, b
		n++
		if n == capSpan {
			if n < len(src) {
				b = src[n]
			}
			break
		}
		b = src[n]
	}

	// 2. Converged fast loop: single WordPlan lookup, single shapeStep lookup, selfMask Forms skip.
	if n > 0 && n < capSpan && a.sym[b] != 0 {
		for {
			op := a.sym[b]
			if op == 0 {
				break
			}
			alpha := int(j.alpha[b])
			nextR := j.next[int(acR)+alpha]
			nextD := nextR
			if acD != acR {
				nextD = j.next[int(acD)+alpha]
			}
			if (nextR | nextD) >= 32768 {
				break
			}
			acR, acD = nextR, nextD

			if f != nil {
				f.put(b, pos+n, gap)
			} else if spec != nil {
				mAt := memberOffset + n
				if spec.limit != 0 && mAt >= spec.limit {
					member.forms = false
					member.event.Value = ListValue{}
					spec = nil
				} else {
					if member.formState != 0 && !keepMemFS {
						if specFlat != nil {
							member.formState = specFlat[int(member.formState)+int(specAlpha[b])]
						} else {
							member.formState = spec.forms.next[member.formState][b]
						}
					}
					if h := spec.contains; h != nil {
						member.words.step(h, b)
					}
					if mAt == member.marks.next {
						member.marks.consume(spec.windows, b)
					}
				}
			}

			if bothWide {
				hr.wide[b]++
				hd.wide[b]++
			} else {
				if wideR {
					hr.wide[b]++
				} else {
					hr.put(b)
				}
				if wideD {
					hd.wide[b]++
				} else {
					hd.put(b)
				}
			}

			fw := w.fast[b]
			tags |= fw.tags
			spanHits |= w.out[baseR+int(fw.code)]
			baseR, prevR = prevR+int(fw.s1), int(fw.s2)

			if (stepFSR | stepFSD) != 0 {
				if formsFlat != nil {
					fa := int(formsAlpha[b])
					if stepFSR != 0 {
						stepFSR = formsFlat[int(stepFSR)+fa]
					}
					if stepFSD != 0 {
						stepFSD = formsFlat[int(stepFSD)+fa]
					}
				} else {
					if stepFSR != 0 {
						stepFSR = forms.next[stepFSR][b]
					}
					if stepFSD != 0 {
						stepFSD = forms.next[stepFSD][b]
					}
				}
			}

			delta := shapeStep[kind&31][b]
			kind = delta.kind
			shapeCommon |= delta.bound
			atomsCommon += int(delta.add)
			flags |= uint16(op)
			bit := uint64(1) << (b & 63)
			hi := uint64(b >> 6)
			mask0 |= bit & (hi - 1)
			mask1 |= bit & -hi
			prior, last = last, b
			n++
			if n == capSpan {
				if n < len(src) {
					b = src[n]
				}
				break
			}
			b = src[n]
		}
		baseD, prevD = baseR, prevR
	}

	if n == 0 {
		return 0, b
	}
	v.Mask[0] |= mask0
	v.Mask[1] |= mask1
	u.Mask[0] |= mask0
	u.Mask[1] |= mask1
	if member != nil {
		member.event.End = member.event.Equal + 1 + memberOffset + n
		member.right = false
	}
	if n == 1 {
		m.previous = d.last
	} else {
		m.previous = prior
	}
	sr.previous = prior

	if !keepFSR {
		fsR = stepFSR
	}
	if !keepFSD {
		fsD = stepFSD
	}
	tr.state, td.state = fsR, fsD
	tr.run.span.Tags |= tags
	td.run.span.Tags |= tags
	tr.run.span.Hits = hitsR | spanHits
	td.run.span.Hits = hitsD | spanHits
	tr.at, tr.initial = atR, initR
	td.at, td.initial = atD, initD
	tr.run.base, tr.run.prev = baseR, prevR
	td.run.base, td.run.prev = baseD, prevD
	if wideR {
		hr.out.Width += n
	}
	if wideD {
		hd.out.Width += n
	}

	t := s.plan.surface
	for lane := 0; lane < 2; lane++ {
		ac := acR
		laneAtoms := atomsR + atomsCommon
		laneShape := shapeR | shapeCommon
		if lane == 1 {
			l, v, ac = d, u, acD
			laneAtoms = atomsD + atomsCommon
			laneShape = shapeD | shapeCommon
		}
		l.last, l.lastKind, l.ac[0] = last, kind, ac
		l.prevIdent = ^(^l.prevIdent << uint(n))
		l.suffix, l.right = 0, 0
		i := v.Bytes
		v.Bytes += n
		v.Atoms += laneAtoms
		v.Boundaries |= laneShape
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
