package ragel

import "math/bits"

// Prepare a single alphabet after the terminal's last possible change of
// mode. The only remaining sequence history has two code positions.
type wideOpcode struct {
	orBits            uint64
	s2                uint32
	row               uint16
	surfFlags         uint16
	code, tags, alpha byte
	formsAlpha        byte
	in, ident, follow bool
	fastIdent         bool
}

type wideProgram struct {
	dense                [256]uint64
	ops                  [256]wideOpcode
	fastMask0, fastMask1 uint64
	nonASCIIFlags        uint16
	nonASCIITotals       uint8
	fastNonASCII         bool
	fastNonASCIIRaw      bool
	native               *widePlanNative
}

func (w *wideProgram) disable(b byte) {
	w.dense[b] = 0
	w.ops[b].in = false
	w.ops[b].fastIdent = false
	if b < 64 {
		w.fastMask0 &^= uint64(1) << (b & 63)
	} else if b < 128 {
		w.fastMask1 &^= uint64(1) << (b & 63)
	} else {
		w.fastNonASCII = false
		w.fastNonASCIIRaw = false
	}
	w.native.disableByte(b)
}

type wideMatchCtx struct {
	runStart      int
	runStartBytes int
	pos           int
	lastOutput    int
	startHist     uint64
	prior         uint64
}

//go:noinline
func (s *GrammarStream) longRawMatch(mc *wideMatchCtx, state uint16, n int) {
	l, v := &s.raw, &s.field.Raw
	j := s.plan.lex.combined
	kOff := n - mc.runStart
	mc.prior = v.Words
	mc.lastOutput = kOff
	l.prevIdent = ^(^mc.startHist << uint(kOff))
	l.right = 0
	seen := v.Words
	if s.field.Active&ProjectIslands != 0 {
		seen = 0
	}
	direct := l.wordState.matchOutputs(&s.plan.lex, mc.runStartBytes+kOff, true, seen, j.hits[state>>(j.shift&15)])
	if direct != 0 {
		v.Bytes = mc.runStartBytes + kOff + 1
		l.accept(s, v, direct, mc.pos+n+1)
	}
}

func compileWide(a *spanProgram, k *GrammarPlan, row *machineRow, id uint16, dec Projection) {
	if a.word == nil || a.forms == nil || len(k.triggers) != 0 || k.terminal == nil || k.terminal.rollup == nil {
		return
	}
	w := a.word
	fm := a.forms
	t := k.surface
	var work wideProgram
	universal := dec == 0
	s2 := uint32(w.stride * w.stride)
	for i := range work.ops {
		b := byte(i)
		inEdge := row.table[i] == id
		if !inEdge {
			universal = false
		}
		inNoFork := inEdge
		if inNoFork {
			switch dec {
			case ProjectPercent:
				inNoFork = b != '%'
			case ProjectForm:
				inNoFork = b != '%' && b != '+'
			case ProjectJSON:
				inNoFork = b >= 32 && b < 128 && b != '\\' && b != '"'
			}
		}
		e := w.alphabet[i]
		code := e.id()
		tags := e.tags()
		var fAlpha byte
		if fm.flat != nil {
			fAlpha = fm.alpha[i]
		}
		fi := inNoFork && i < 128 && a.sym[i] != 0 && (b >= '0' && b <= '9' || isAlphaASCII(b))
		if fi {
			if p := a.product; p != nil {
				work.dense[i] = uint64(1)<<63 | uint64(p.alphabet[b]) | uint64(code)<<8 | uint64(t.Flags[b])<<16 | uint64(tags)<<32 | uint64(fAlpha)<<40
			}
			if i < 64 {
				work.fastMask0 |= uint64(1) << (uint(i) & 63)
			} else {
				work.fastMask1 |= uint64(1) << (uint(i) & 63)
			}
		}
		work.ops[i] = wideOpcode{
			orBits:     uint64(t.Flags[i]) | uint64(tags)<<16,
			s2:         uint32(code) * s2,
			row:        uint16(int(code) * w.stride),
			surfFlags:  t.Flags[i],
			code:       code,
			tags:       tags,
			alpha:      byte(k.lex.combined.alpha[i]),
			formsAlpha: fAlpha,
			in:         inNoFork,
			ident:      grammarIdent(b),
			follow:     w.followedBy[i>>6]>>(i&63)&1 != 0,
			fastIdent:  fi,
		}
	}
	fastNonASCII := true
	fastNonASCIIRaw := true
	nonASCIIFlags := t.Flags[128]
	nonASCIITotals := t.Totals[128]
	for i := 128; i < 256; i++ {
		b := byte(i)
		if !work.ops[i].in || work.ops[i].code != 0 || work.ops[i].follow ||
			t.Trim[i] || t.paren[i] != 0 || t.flags[i]&surfaceQuote != 0 ||
			t.Escape == b || syntaxWindowTable[i] != 0 ||
			(len(t.LineOpen) != 0 && (b == t.LineOpen[0] || b == t.LineOpen[1])) ||
			(len(t.BlockOpen) != 0 && (b == t.BlockOpen[0] || b == t.BlockOpen[1])) ||
			(len(t.BlockClose) != 0 && (b == t.BlockClose[0] || b == t.BlockClose[1])) ||
			t.LineEnd == b ||
			k.lex.combined.next[int(k.lex.combined.alpha[i])] != 0 {
			fastNonASCII = false
			fastNonASCIIRaw = false
			break
		}
		if t.Counted[i] || t.Flags[i] != nonASCIIFlags || t.Totals[i] != nonASCIITotals {
			fastNonASCIIRaw = false
		}
	}
	work.fastNonASCII = fastNonASCII
	work.fastNonASCIIRaw = fastNonASCIIRaw
	work.nonASCIIFlags = nonASCIIFlags
	work.nonASCIITotals = nonASCIITotals
	work.native = buildWidePlanNative(&work, a, k)
	if dec == 0 {
		a.universal = universal
		a.wide = &work
	} else {
		a.joinedWide = &work
	}
}

//go:noinline
func (s *GrammarStream) longRawNonASCII(row *wideProgram, src []byte, b byte, pos int, r *flowFold, hist *rollupState, state, fs uint16) (int, byte, bool) {
	l, v := &s.raw, &s.field.Raw
	j := s.plan.lex.combined
	ops := &row.ops
	if state != 0 && j.next[int(state)+int(ops[b].alpha)] != 0 {
		return 0, b, false
	}
	if fs != 0 {
		var nfs uint16
		if r.forms.flat != nil {
			nfs = r.forms.flat[int(fs)+int(ops[b].formsAlpha)]
		} else {
			nfs = r.forms.next[fs][b]
		}
		if nfs != 0 {
			return 0, b, false
		}
	}
	l.right = 0
	r.whole = false
	if l.lastKind != 255 {
		v.Atoms++
		if v.Bytes > 0 {
			v.Boundaries |= MorphBoundTypeChange
		}
		l.lastKind = 255
	}
	st := &l.surfaceState
	activeProj := s.field.Active
	if l.quote == 0 && !st.line && !st.block {
		st.maybeLine = false
		if !l.haveIdent && activeProj&projectStruct != 0 {
			if activeProj&(ProjectIslands|ProjectExpression) != 0 {
				l.candidate = grammarHead{valid: true}
			}
			l.identStart, l.identRaw = v.Bytes, pos
			l.haveIdent = true
		}
	}
	t := s.plan.surface
	capBytes := len(src)
	prevBefore := l.last
	startBytes := v.Bytes
	var m2, m3 uint64
	k := 0
	if !t.CheckUTF8 || st.utf8 == 12 {
		histWide := &hist.wide
		for {
			histWide[b]++
			bit := uint64(1) << (b & 63)
			hi := uint64((b >> 6) & 1)
			m2 |= bit & (hi - 1)
			m3 |= bit & -hi
			k++
			if k == capBytes {
				break
			}
			b = src[k]
			if b < 128 {
				break
			}
		}
	} else {
		utf8 := st.utf8
		histWide := &hist.wide
		for {
			histWide[b]++
			bit := uint64(1) << (b & 63)
			hi := uint64((b >> 6) & 1)
			m2 |= bit & (hi - 1)
			m3 |= bit & -hi
			if utf8 != 12 {
				utf8 = utf8DFATrans[utf8+utf8DFAClass[b]]
			}
			k++
			if k == capBytes {
				break
			}
			b = src[k]
			if b < 128 {
				break
			}
		}
		st.utf8 = utf8
	}
	v.Mask[2] |= m2
	v.Mask[3] |= m3
	v.Surface.Flags |= row.nonASCIIFlags
	for u := row.nonASCIITotals; u != 0; u &= u - 1 {
		v.Surface.Totals[bits.TrailingZeros8(u)] += uint32(k)
	}
	v.Bytes = startBytes + k
	v.Surface.Trimmed = v.Bytes - st.leading
	if t.Syntax {
		for idx := startBytes | 31; idx < v.Bytes; idx += 32 {
			if idx >= 63 {
				st.window.consider(idx + 1)
			}
			st.window.prev, st.window.cur = st.window.cur, 0
		}
	}
	if v.Words&t.Interior != 0 {
		st.priorMarker = true
	}
	if st.block {
		st.tail = false
	}
	l.suffix = 0
	l.prevIdent = ^(^l.prevIdent << uint(k))
	if k == 1 {
		st.previous = prevBefore
	} else {
		st.previous = src[k-2]
	}
	l.last = src[k-1]
	return k, b, true
}

func (s *GrammarStream) longRaw(a *spanProgram, row *wideProgram, src []byte, b byte, pos int, f *flowRuntime, gap bool) (int, byte) {
	if s.guard != nil || s.sequence != nil || s.emitting() || s.escape.n != 0 || s.json.pending() {
		return 0, b
	}
	if !s.joined && s.field.Derived.View != RawView && (!s.derived.stopped || s.gramDecoderActive()) {
		return 0, b
	}
	capBytes := len(src)
	if s.joined {
		left := s.plan.limits.DerivedBytes - s.stats.DerivedBytes
		if left < 4 {
			return 0, b
		}
		if left < capBytes {
			capBytes = left
		}
	}
	l := &s.raw
	r, hist := &l.terminal, &l.aggregate
	var rawAct *flowField
	var selected *effectiveColumn
	var rawActAllowed bool
	if x := s.listeners; x != nil {
		if x.stride.p != nil || x.grams.plan != nil {
			return 0, b
		}
		if x.actions.plan != nil {
			rawActAllowed = x.effective == nil || s.field.Derived.View == RawView || s.joined
			if rawActAllowed {
				selected = x.liveSelector(pos)
			}
			if rawActAllowed {
				if f == nil && (s.joined || s.field.Derived.View == RawView) && x.raw.roll != nil && x.raw.retireDead && (x.raw.roll.histogram || x.raw.roll.plan == nil) && x.raw.dist == nil && (x.raw.phrase == nil || x.raw.phrase.stopped) && (x.raw.exact == nil || x.raw.node == 0) {
					var d wideActionWindow
					if selected == nil {
						d = bindWideActions(x, row, pos, capBytes)
					} else {
						d = bindLiveActions(x, row, capBytes)
					}
					if d.dst != nil {
						return s.foldDeadActions(a, row, d, src, b, pos)
					}
				}
				if f == nil && a.product != nil && (s.joined || s.field.Derived.View == RawView) && x.raw.roll != nil && x.raw.roll.histogram && x.raw.word == a.word && a.forms != nil && x.raw.forms == a.forms && a.forms.flat != nil && x.raw.dist == nil && (x.raw.phrase == nil || x.raw.phrase.stopped) && (x.raw.exact == nil || x.raw.node == 0) {
					if off := a.product.start(l.ac[0], x.raw.run.base, a.word.stride); off != 0 {
						var d wideActionWindow
						if selected == nil {
							d = bindWideActions(x, row, pos, capBytes)
						} else {
							d = bindLiveActions(x, row, capBytes)
						}
						if d.dst != nil {
							return s.foldWideActions(a, row, d, off, src, b, pos)
						}
					}
				}
			}
			if rawActAllowed && selected == nil {
				probeCap := capBytes
				if !a.universal || s.joined || f != nil {
					if sel := x.actions.plan.selection; sel != nil {
						if rem := sel.Runs.keep - x.selRun; rem > 0 {
							if probeCap > rem {
								probeCap = rem
							}
						} else if probeCap > 64 {
							probeCap = 64
						}
					} else if probeCap > 120 {
						probeCap = 120
					}
				}
				lim := x.fastActionPrefix(src[:probeCap], pos, true)
				if lim == 0 {
					return 0, b
				}
				capBytes = lim
				rawAct = x
			}
		}
		r = &x.raw
		hist = r.roll
	} else if !s.terminalActive {
		return 0, b
	}
	if r.word != a.word || r.forms == nil || r.forms != a.forms || r.dist != nil || r.exact != nil && r.node != 0 || r.phrase != nil && !r.phrase.stopped || hist == nil || (!hist.histogram && (hist.plan != nil || !r.retireDead)) {
		return 0, b
	}
	var member *listScan
	var spec *listActions
	var specFlat []uint16
	var specAlpha *[256]byte
	var memberBaseOffset int
	if f != nil {
		if f.linkedTail == nil || !f.source.plainTail || gap {
			return 0, b
		}
		scan := &f.pair.pair
		memberBaseOffset = pos - f.start - scan.event.Equal - 1
		if memberBaseOffset <= 0 || scan.object || scan.literal != 0 || scan.event.ValueID != 0 {
			return 0, b
		}
		member = scan
		spec = f.linkedTail.fields
		if member.forms && spec.forms != nil {
			specFlat = spec.forms.flat
			specAlpha = &spec.forms.alpha
		}
	}

	if r.retireDead && (hist.histogram || hist.plan == nil) {
		return s.longRawDeadTerminal(a, row, src[:capBytes], b, pos, hist, f, member, spec, memberBaseOffset, rawAct, selected)
	}
	v := &s.field.Raw
	j := s.plan.lex.combined
	w := a.word
	formsFlat := r.forms.flat
	fs := r.state
	prev, base := r.run.prev, r.run.base
	at, first, match, follow, tags := r.at, r.initial, r.run.span.Hits, r.followed, r.run.span.Tags
	state := l.ac[0]
	n := 0
	t := s.plan.surface
	if selected == nil && !s.joined && a.universal && member == nil && capBytes >= 640 && hist.out.Width == v.Bytes {
		dn, db := s.longRawDelayed(a, row, src[:capBytes], b, pos, r, hist)
		if rawAct != nil && dn > 0 {
			rawAct.commitFastActionSlice(src[:dn], pos, true)
		}
		if dn < len(src) {
			db = src[dn]
		}
		return dn, db
	}
	st := &l.surfaceState
	activeProj := s.field.Active
	islands := activeProj&ProjectIslands != 0
	var identRunTotal int
	var fastSurfFlags uint16
	histWide := &hist.wide

	for {
		op := &row.ops[b]
		if !op.in {
			break
		}

		// Out-of-line fast contiguous non-ASCII (>=128) run handler (zero L1I bloat, zero register spills in longRaw).
		if selected == nil && b >= 128 && row.fastNonASCIIRaw && member == nil && !l.escape && !st.pending && !st.infix && !l.expr.pending && !l.expr.number.active {
			if k, nextB, ok := s.longRawNonASCII(row, src[n:capBytes], b, pos+n, r, hist, state, fs); ok {
				state, fs, at, first, prev, base = 0, 0, 0, 0, 0, 0
				n += k
				if n == capBytes {
					if n < len(src) {
						b = src[n]
					}
					break
				}
				b = nextB
				continue
			}
		}

		// Fused branch-pruned inner sub-loop for contiguous plain ASCII identifier or decimal runs,
		// including runs inside non-infix, unescaped quotations.
		decimal := l.expr.number.active
		if op.fastIdent && !st.pending && !st.line && !st.block && !st.infix && (st.utf8 == 0 || st.utf8 == 12) && !l.escape && !l.expr.pending &&
			(!decimal && (l.quote != 0 || l.haveIdent || b < '0' || b > '9' || v.Expr.State == Unsubscribed) ||
				decimal && l.quote == 0 && !l.haveIdent && b-'0' <= 9 && !l.expr.number.hex && !l.expr.number.exp) {
			l.right = 0
			if !decimal && l.quote == 0 {
				if !l.haveIdent && activeProj&projectStruct != 0 {
					if islands || activeProj&ProjectExpression != 0 {
						l.candidate = grammarHead{valid: b < '0' || b > '9'}
					}
					l.identStart, l.identRaw = v.Bytes, pos+n
					l.haveIdent = true
				}
				st.maybeLine = false
			} else if decimal {
				st.maybeLine = false
			}
			mc := wideMatchCtx{
				runStart:      n,
				runStartBytes: v.Bytes,
				pos:           pos,
				lastOutput:    -1,
				startHist:     l.prevIdent,
				prior:         v.Words,
			}
			prevBefore := l.last
			kind := l.lastKind
			var atoms int
			var orAcc uint64
			var mask0, mask1 uint64

			if !decimal && (fs == 0 || formsFlat != nil) && (member == nil || !member.forms || spec.forms == nil || member.formState == 0 || specFlat != nil) {
				var atom0 int
				peeled := false
				for !peeled || at < 3 || (member != nil && member.forms && ((spec.limit != 0 && memberBaseOffset+n >= spec.limit) || memberBaseOffset+n == member.marks.next)) {
					peeled = true
					hist.wide[b]++
					hit := w.out[base+int(op.code)]
					match |= hit
					if at < 3 {
						at++
						if at == 3 {
							first = hit
						}
					}
					base = prev + int(op.row)
					prev = int(op.s2)
					if fs != 0 {
						fs = formsFlat[int(fs)+int(op.formsAlpha)]
					}
					if member != nil && member.forms {
						mAt := memberBaseOffset + n
						if spec.limit != 0 && mAt >= spec.limit {
							member.forms = false
							member.event.Value = ListValue{}
						} else {
							if member.formState != 0 {
								member.formState = specFlat[int(member.formState)+int(specAlpha[b])]
							}
							if mAt == member.marks.next {
								member.marks.consume(spec.windows, b)
							}
							if spec.contains != nil {
								member.words.step(spec.contains, b)
							}
						}
					}
					step := shapeStep[kind&31][b]
					kind = step.kind
					atoms += int(step.add)
					atom0 = atoms
					orAcc |= op.orBits | (uint64(step.bound) << 32)
					bit := uint64(1) << (b & 63)
					hi := uint64(b >> 6)
					mask0 |= bit & (hi - 1)
					mask1 |= bit & -hi
					q := j.next[int(state)+int(op.alpha)]
					state = q & 32767
					if q >= 32768 {
						s.longRawMatch(&mc, state, n)
					}
					if selected != nil {
						selected.selectSymbol(b)
					}
					n++
					if n == capBytes {
						break
					}
					b = src[n]
					op = &row.ops[b]
					if !op.fastIdent {
						break
					}
				}

				if n < capBytes && op.fastIdent {
					fastCap := capBytes
					stepFS := fs
					keepFS := false
					if stepFS != 0 {
						id := uint16((uint64(stepFS) * r.forms.magic) >> 32)
						if (row.fastMask0&^r.forms.selfMask[id][0])|(row.fastMask1&^r.forms.selfMask[id][1]) == 0 {
							keepFS = true
							stepFS = 0
						}
					}
					var stepMemFS uint16
					keepMemFS := false
					var memContains *listContains
					var wAct, wSeen uint64
					if member != nil && member.forms {
						mAt := memberBaseOffset + n
						if spec.limit != 0 {
							if remLim := n + spec.limit - mAt; remLim < fastCap {
								fastCap = remLim
							}
						}
						if member.marks.next > mAt {
							if nextWin := n + (member.marks.next - mAt); nextWin < fastCap {
								fastCap = nextWin
							}
						}
						stepMemFS = member.formState
						if stepMemFS != 0 {
							id := uint16((uint64(stepMemFS) * spec.forms.magic) >> 32)
							if (row.fastMask0&^spec.forms.selfMask[id][0])|(row.fastMask1&^spec.forms.selfMask[id][1]) == 0 {
								keepMemFS = true
								stepMemFS = 0
							}
						}
						if c := spec.contains; c != nil && member.words.seen&c.last == 0 {
							memContains = c
							wAct, wSeen = member.words.active, member.words.seen
						}
					}
					jNext := j.next
					wOut := w.out
					ops := &row.ops
					prevHi := uint64(kind - 1)
					var numIdent uint64
					if stepFS == 0 && stepMemFS == 0 && memContains == nil {
						for {
							histWide[b]++
							match |= wOut[base+int(op.code)]
							base = prev + int(op.row)
							prev = int(op.s2)
							orAcc |= op.orBits
							bit := uint64(1) << (b & 63)
							hi := uint64(b >> 6)
							atoms += int(hi ^ prevHi)
							numIdent |= (^prevHi) & hi
							prevHi = hi
							mask0 |= bit & (hi - 1)
							mask1 |= bit & -hi
							q := jNext[int(state)+int(op.alpha)]
							state = q & 32767
							if q >= 32768 {
								s.longRawMatch(&mc, state, n)
							}
							if selected != nil {
								selected.selectSymbol(b)
							}
							n++
							if n == fastCap {
								if n < len(src) {
									b = src[n]
								}
								break
							}
							b = src[n]
							op = &ops[b]
							if !op.fastIdent {
								break
							}
						}
					} else if stepFS == 0 && stepMemFS == 0 {
						mcBegin := memContains.begin
						mcStep := &memContains.byteStep
						for {
							histWide[b]++
							match |= wOut[base+int(op.code)]
							base = prev + int(op.row)
							prev = int(op.s2)
							wAct = (wAct<<1 | mcBegin) & mcStep[b]
							wSeen |= wAct
							orAcc |= op.orBits
							bit := uint64(1) << (b & 63)
							hi := uint64(b >> 6)
							atoms += int(hi ^ prevHi)
							numIdent |= (^prevHi) & hi
							prevHi = hi
							mask0 |= bit & (hi - 1)
							mask1 |= bit & -hi
							q := jNext[int(state)+int(op.alpha)]
							state = q & 32767
							if q >= 32768 {
								s.longRawMatch(&mc, state, n)
							}
							if selected != nil {
								selected.selectSymbol(b)
							}
							n++
							if n == fastCap {
								if n < len(src) {
									b = src[n]
								}
								break
							}
							b = src[n]
							op = &ops[b]
							if !op.fastIdent {
								break
							}
						}
					} else {
						for {
							hist.wide[b]++
							match |= wOut[base+int(op.code)]
							base = prev + int(op.row)
							prev = int(op.s2)
							if stepFS != 0 {
								stepFS = formsFlat[int(stepFS)+int(op.formsAlpha)]
							}
							if stepMemFS != 0 {
								stepMemFS = specFlat[int(stepMemFS)+int(specAlpha[b])]
							}
							if memContains != nil {
								wAct = (wAct<<1 | memContains.begin) & memContains.byteStep[b]
								wSeen |= wAct
							}
							orAcc |= op.orBits
							bit := uint64(1) << (b & 63)
							hi := uint64(b >> 6)
							atoms += int(hi ^ prevHi)
							numIdent |= (^prevHi) & hi
							prevHi = hi
							mask0 |= bit & (hi - 1)
							mask1 |= bit & -hi
							q := jNext[int(state)+int(op.alpha)]
							state = q & 32767
							if q >= 32768 {
								s.longRawMatch(&mc, state, n)
							}
							if selected != nil {
								selected.selectSymbol(b)
							}
							n++
							if n == fastCap {
								if n < len(src) {
									b = src[n]
								}
								break
							}
							b = src[n]
							op = &ops[b]
							if !op.fastIdent {
								break
							}
						}
					}
					kind = byte(1 + prevHi)
					if atoms > atom0 {
						orAcc |= uint64(MorphBoundTypeChange) << 32
					}
					if numIdent != 0 {
						orAcc |= uint64(MorphBoundNumIdent) << 32
					}
					if !keepFS {
						fs = stepFS
					}
					if member != nil && member.forms {
						if !keepMemFS {
							member.formState = stepMemFS
						}
						if memContains != nil {
							member.words.active, member.words.seen = wAct, wSeen
						}
					}
				}
			} else {
				for {
					if decimal {
						l.expr.number.append(10, int64(b-'0'))
					}
					hist.wide[b]++
					hit := w.out[base+int(op.code)]
					match |= hit
					if at < 3 {
						at++
						if at == 3 {
							first = hit
						}
					}
					base = prev + int(op.row)
					prev = int(op.s2)
					if fs != 0 {
						if formsFlat != nil {
							fs = formsFlat[int(fs)+int(op.formsAlpha)]
						} else {
							fs = r.forms.next[fs][b]
						}
					}
					if member != nil && member.forms {
						mAt := memberBaseOffset + n
						if spec.limit != 0 && mAt >= spec.limit {
							member.forms = false
							member.event.Value = ListValue{}
						} else {
							if member.formState != 0 {
								if specFlat != nil {
									member.formState = specFlat[int(member.formState)+int(specAlpha[b])]
								} else {
									member.formState = spec.forms.next[member.formState][b]
								}
							}
							if mAt == member.marks.next {
								member.marks.consume(spec.windows, b)
							}
							if spec.contains != nil {
								member.words.step(spec.contains, b)
							}
						}
					}
					step := shapeStep[kind&31][b]
					kind = step.kind
					atoms += int(step.add)
					orAcc |= op.orBits | (uint64(step.bound) << 32)
					bit := uint64(1) << (b & 63)
					hi := uint64(b >> 6)
					mask0 |= bit & (hi - 1)
					mask1 |= bit & -hi
					q := j.next[int(state)+int(op.alpha)]
					state = q & 32767
					if q >= 32768 {
						s.longRawMatch(&mc, state, n)
					}
					if selected != nil {
						selected.selectSymbol(b)
					}
					n++
					if n == capBytes {
						break
					}
					b = src[n]
					op = &row.ops[b]
					if !op.fastIdent || (decimal && b-'0' > 9) {
						break
					}
				}
			}

			runLen := n - mc.runStart
			if decimal {
				l.expr.number.span.End = mc.runStartBytes + runLen
				l.expr.number.span.RawEnd = pos + n
				if l.expr.number.point {
					l.expr.number.frac += runLen
				}
			}
			if member != nil {
				member.event.End = member.event.Equal + 1 + memberBaseOffset + n
				member.right = false
			}
			l.prevIdent = ^(^mc.startHist << uint(runLen))
			if mc.lastOutput != runLen-1 {
				mc.prior = v.Words
				l.right, l.suffix = 0, 0
			}
			if mc.prior&t.Interior != 0 {
				st.priorMarker = true
			}
			l.lastKind = kind
			if runLen == 1 {
				st.previous = prevBefore
			} else {
				st.previous = src[n-2]
			}
			l.last = src[n-1]
			v.Bytes = mc.runStartBytes + runLen
			v.Atoms += atoms
			v.Boundaries |= uint32(orAcc >> 32)
			tags |= byte(orAcc >> 16)
			v.Surface.Trimmed = v.Bytes - st.leading
			v.Mask[0] |= mask0
			v.Mask[1] |= mask1
			fastSurfFlags |= uint16(orAcc)
			identRunTotal += runLen
			if t.Syntax {
				for k := mc.runStartBytes | 31; k < v.Bytes; k += 32 {
					if k >= 63 {
						st.window.consider(k + 1)
					}
					st.window.prev, st.window.cur = st.window.cur, 0
				}
			}
			if n == capBytes {
				if n < len(src) {
					b = src[n]
				}
				break
			}
			continue
		}

		// Non-fastIdent single-byte step (punctuation, '_', digits starting numbers, quotes/comments, UTF-8).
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
			base = prev + int(op.row)
			prev = int(op.s2)
		} else {
			if op.follow {
				follow |= first
			}
			r.whole = false
			first, at, prev, base = 0, 0, 0, 0
		}
		if fs != 0 {
			if formsFlat != nil {
				fs = formsFlat[int(fs)+int(op.formsAlpha)]
			} else {
				fs = r.forms.next[fs][b]
			}
		}
		if member != nil {
			if !member.forms {
				if code := spec.table[b]; code&listTrim == 0 {
					member.event.End = pos - f.start + n + 1
					member.right = code&listQuote != 0
				}
			} else {
				member.linkedValue(f.linkedTail, b, pos-f.start+n)
			}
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
		bit := uint64(1) << (b & 63)
		m := &v.Mask[b>>6]
		seen := *m&bit != 0
		st.seen = seen
		*m |= bit
		lop := &s.plan.laneOps[b]
		fastKind := lop.kind
		if fastKind == lanePlainArg {
			if l.expr.top == 0 {
				fastKind = lanePlainPunct
			} else {
				fastKind = laneSlow
			}
		}
		inCleanQuote := l.quote != 0 && lop.fastInQuote && !st.line && !st.block && !st.infix && !l.escape && (st.utf8 == 0 || st.utf8 == 12)
		cleanBase := l.quote == 0 && !st.pending && !st.line && !st.block && !st.infix && (st.utf8 == 0 || st.utf8 == 12) && !l.escape && !l.expr.pending
		cleanUnquoted := cleanBase && !l.expr.number.active
		numEnded := false
		if !inCleanQuote && cleanBase && l.expr.number.active {
			if fastKind == lanePlainSpace || (fastKind == lanePlainPunct && b != '.' && b != '+' && b != '-') {
				numEnded = true
			} else if fastKind == laneSlow && lop.lookaheadPunct && n+1 < capBytes && row.ops[src[n+1]].in && b != '.' && b != '+' && b != '-' && s.plan.noTwoByteToken(b, src[n+1], l.last) {
				fastKind = lanePlainPunct
				numEnded = true
			}
		}
		if !inCleanQuote && !numEnded && fastKind == laneSlow && lop.lookaheadPunct && n+1 < capBytes && row.ops[src[n+1]].in && cleanUnquoted && s.plan.noTwoByteToken(b, src[n+1], l.last) {
			fastKind = lanePlainPunct
		}
		if inCleanQuote || numEnded || (fastKind != laneSlow && cleanUnquoted) {
			st.previous = l.last
			if !inCleanQuote {
				st.maybeLine = false
				if numEnded {
					l.expr.endNumber(s, v)
				}
			}
			v.Surface.Flags |= lop.surfFlags
			i := v.Bytes
			if t.Syntax {
				st.window.cur += lop.win
				if i&31 == 31 {
					if i >= 63 {
						st.window.consider(i + 1)
					}
					st.window.prev, st.window.cur = st.window.cur, 0
				}
			}
			if lop.total0 >= 0 {
				v.Surface.Totals[lop.total0]++
				if lop.total1 >= 0 {
					v.Surface.Totals[lop.total1]++
					for tm := lop.totalsMore; tm != 0; tm &= tm - 1 {
						v.Surface.Totals[bits.TrailingZeros8(tm)]++
					}
				}
			}
			if lop.trim {
				if v.Surface.Trimmed == 0 {
					st.leading++
				}
			} else {
				v.Surface.Trimmed = i + 1 - st.leading
			}
			if lop.counted {
				v.Surface.Count++
				if !seen {
					v.Surface.Distinct++
				}
			}
			if v.Words&t.Interior != 0 {
				st.priorMarker = true
			}
			if !inCleanQuote {
				switch fastKind {
				case lanePlainAlpha:
					if !l.haveIdent && activeProj&projectStruct != 0 {
						if islands || activeProj&ProjectExpression != 0 {
							l.candidate = grammarHead{valid: true}
						}
						l.identStart, l.identRaw = i, pos+n
						l.haveIdent = true
					}
				case lanePlainDigit:
					if !l.haveIdent {
						if v.Expr.State != Unsubscribed {
							l.expr.number.start(GrammarSpan{pos + n, pos + n + 1, i, i + 1}, b, false)
							l.candidate.valid = false
						} else if activeProj&projectStruct != 0 {
							if islands || activeProj&ProjectExpression != 0 {
								l.candidate = grammarHead{valid: false}
							}
							l.identStart, l.identRaw = i, pos+n
							l.haveIdent = true
						}
					}
				case lanePlainSpace:
					if activeProj&projectStruct != 0 {
						if l.haveIdent && (v.Expr.State != Unsubscribed || islands) {
							l.endIdentifier(s, v, pos+n)
						}
						l.haveIdent = false
						if v.Expr.State != Unsubscribed {
							l.expr.addGap(s, v, lop.exprGap, false)
						}
						if (islands || activeProj&ProjectExpression != 0) && l.candidate.valid {
							if lop.islandGap != 0 {
								l.candidate.gaps |= lop.islandGap
							} else {
								l.candidate.valid = false
							}
						}
					}
				case lanePlainPunct:
					if activeProj&projectStruct != 0 {
						if l.haveIdent && (v.Expr.State != Unsubscribed || islands) {
							l.endIdentifier(s, v, pos+n)
						}
						l.haveIdent = false
						l.candidate.valid = false
						if v.Expr.State != Unsubscribed {
							if lop.hasExprOp {
								l.expr.operation(s, v, s.plan.expr.ops[b].opChoices, GrammarSpan{pos + n, pos + n + 1, i, i + 1})
							} else if l.expr.top != 0 {
								l.expr.boundary(s, v)
							} else {
								l.expr.value = exprOperand{}
								l.expr.gap = 0
							}
						}
					}
				}
			}
		} else {
			l.structure(s, v, b, pos+n, pos+n+1)
		}
		q := j.next[int(state)+int(op.alpha)]
		state = q & 32767
		if q >= 32768 {
			seen := v.Words
			if islands {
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
		if selected != nil {
			selected.selectSymbol(b)
		}
		n++
		if n == capBytes {
			if n < len(src) {
				b = src[n]
			}
			break
		}
		b = src[n]
	}
	if identRunTotal != 0 {
		v.Surface.Flags |= fastSurfFlags
		for u := a.totals; u != 0; u &= u - 1 {
			v.Surface.Totals[bits.TrailingZeros8(u)] += uint32(identRunTotal)
		}
	}
	r.state = fs
	r.run.prev, r.run.base = prev, base
	r.at, r.initial, r.run.span.Hits, r.followed, r.run.span.Tags = at, first, match, follow, tags
	hist.out.Width += n
	l.ac[0] = state
	if rawAct != nil && n > 0 {
		rawAct.commitFastActionSlice(src[:n], pos, true)
	}

	s.field.RawEnd += n
	s.stats.RawBytes += n
	s.stats.MatcherSteps += n
	if s.joined {
		s.stats.JoinedBytes += n
		s.stats.DerivedBytes += n
	}
	return n, b
}

// longRawDelayed scans universal >=640B raw spans (such as entity bodies)
// without per-byte Mask, Flags, Totals, or Count/Distinct updates; all
// commutative surface properties are reconstructed once from hist.wide.
func (s *GrammarStream) longRawDelayed(a *spanProgram, row *wideProgram, src []byte, b byte, pos int, r *flowFold, hist *rollupState) (int, byte) {
	l, v := &s.raw, &s.field.Raw
	j := s.plan.lex.combined
	jNext := j.next
	w := a.word
	wOut := w.out
	ops := &row.ops
	formsFlat := r.forms.flat
	fs := r.state
	prev, base := r.run.prev, r.run.base
	at, first, match, follow, tags := r.at, r.initial, r.run.span.Hits, r.followed, r.run.span.Tags
	state := l.ac[0]
	t := s.plan.surface
	doSyntax := t.Syntax
	escChar := t.Escape
	st := &l.surfaceState
	activeProj := s.field.Active
	islands := activeProj&ProjectIslands != 0
	capBytes := len(src)
	n := 0

	for {
		if row.native != nil && capBytes-n >= 64 && l.expr.top == 0 && !l.expr.pending && !l.expr.number.active && !st.pending && !st.infix {
			var k int
			k, state, fs, prev, base, at, first, match, follow, tags = runWideDelayedNative(
				row.native, s, src[n:capBytes], pos+n, r, hist,
				state, fs, prev, base, at, first, match, follow, tags,
			)
			if k > 0 {
				n += k
				if n == capBytes {
					break
				}
				b = src[n]
				continue
			}
		}
		// 0. Fast contiguous non-ASCII (>=128) run loop including byte 0:
		// settles lastKind/state/fs/at/right/haveIdent once on entry, then
		// every byte in the run only updates hist.wide[b]++ (and UTF-8 DFA until invalid 12).
		if b >= 128 && row.fastNonASCII && !l.escape && !st.pending && !st.infix && !l.expr.pending && !l.expr.number.active {
			canFast := state == 0 || jNext[int(state)+int(ops[b].alpha)] == 0
			if canFast && fs != 0 {
				var nfs uint16
				if formsFlat != nil {
					nfs = formsFlat[int(fs)+int(ops[b].formsAlpha)]
				} else {
					nfs = r.forms.next[fs][b]
				}
				if nfs != 0 {
					canFast = false
				}
			}
			if canFast {
				state = 0
				fs = 0
				l.right = 0
				if at != 0 {
					first, at, prev, base = 0, 0, 0, 0
				}
				r.whole = false
				if l.lastKind != 255 {
					v.Atoms++
					if v.Bytes > 0 {
						v.Boundaries |= MorphBoundTypeChange
					}
					l.lastKind = 255
				}
				if l.quote == 0 && !st.line && !st.block {
					st.maybeLine = false
					if !l.haveIdent && activeProj&projectStruct != 0 {
						if islands || activeProj&ProjectExpression != 0 {
							l.candidate = grammarHead{valid: true}
						}
						l.identStart, l.identRaw = v.Bytes, pos+n
						l.haveIdent = true
					}
				}
				runStart := n
				startBytes := v.Bytes
				prevBefore := l.last
				if !t.CheckUTF8 || st.utf8 == 12 {
					for {
						hist.wide[b]++
						n++
						if n == capBytes {
							break
						}
						b = src[n]
						if b < 128 {
							break
						}
					}
				} else {
					utf8 := st.utf8
					for {
						hist.wide[b]++
						if utf8 != 12 {
							utf8 = utf8DFATrans[utf8+utf8DFAClass[b]]
						}
						n++
						if n == capBytes {
							break
						}
						b = src[n]
						if b < 128 {
							break
						}
					}
					st.utf8 = utf8
				}
				runLen := n - runStart
				v.Bytes = startBytes + runLen
				v.Surface.Trimmed = v.Bytes - st.leading
				if doSyntax {
					for k := startBytes | 31; k < v.Bytes; k += 32 {
						if k >= 63 {
							st.window.consider(k + 1)
						}
						st.window.prev, st.window.cur = st.window.cur, 0
					}
				}
				if v.Words&t.Interior != 0 {
					st.priorMarker = true
				}
				if st.block {
					st.tail = false
				}
				l.suffix = 0
				l.prevIdent = ^(^l.prevIdent << uint(runLen))
				if runLen == 1 {
					st.previous = prevBefore
				} else {
					st.previous = src[n-2]
				}
				l.last = src[n-1]
				if n == capBytes {
					break
				}
				continue
			}
		}

		op := &ops[b]

		// 1. Minimal zero-spill [A-Za-z0-9]+ sub-loop for BOTH unquoted and non-infix quoted runs
		// (zero shapeStep loads, zero Mask/Flags/Totals, split stepFS==0 tight loop).
		if op.fastIdent && !st.line && !st.block && !st.infix && (st.utf8 == 0 || st.utf8 == 12) && !l.escape &&
			(l.quote != 0 || (!st.pending && !l.expr.pending && !l.expr.number.active && (l.haveIdent || b < '0' || b > '9' || v.Expr.State == Unsubscribed))) {
			l.right = 0
			if l.quote == 0 {
				if !l.haveIdent && activeProj&projectStruct != 0 {
					if islands || activeProj&ProjectExpression != 0 {
						l.candidate = grammarHead{valid: b < '0' || b > '9'}
					}
					l.identStart, l.identRaw = v.Bytes, pos+n
					l.haveIdent = true
				}
				st.maybeLine = false
			}
			mc := wideMatchCtx{
				runStart:      n,
				runStartBytes: v.Bytes,
				pos:           pos,
				lastOutput:    -1,
				startHist:     l.prevIdent,
				prior:         v.Words,
			}
			prevBefore := l.last
			kind := l.lastKind
			var atoms, atom0 int
			var bd uint32
			var runTags byte

			peeled := false
			for !peeled || at < 3 {
				peeled = true
				hist.wide[b]++
				hit := wOut[base+int(op.code)]
				match |= hit
				runTags |= op.tags
				if at < 3 {
					at++
					if at == 3 {
						first = hit
					}
				}
				base = prev + int(op.row)
				prev = int(op.s2)
				if fs != 0 {
					if formsFlat != nil {
						fs = formsFlat[int(fs)+int(op.formsAlpha)]
					} else {
						fs = r.forms.next[fs][b]
					}
				}
				step := shapeStep[kind&31][b]
				kind = step.kind
				atoms += int(step.add)
				atom0 = atoms
				bd |= step.bound
				q := jNext[int(state)+int(op.alpha)]
				state = q & 32767
				if q >= 32768 {
					s.longRawMatch(&mc, state, n)
				}
				n++
				if n == capBytes {
					break
				}
				b = src[n]
				op = &ops[b]
				if !op.fastIdent {
					break
				}
			}

			if n < capBytes && op.fastIdent {
				stepFS := fs
				keepFS := false
				if stepFS != 0 && formsFlat != nil {
					id := uint16((uint64(stepFS) * r.forms.magic) >> 32)
					if (row.fastMask0&^r.forms.selfMask[id][0])|(row.fastMask1&^r.forms.selfMask[id][1]) == 0 {
						keepFS = true
						stepFS = 0
					}
				}
				prevHi := uint32(kind - 1)
				var numIdent uint32
				if stepFS == 0 {
					for {
						hist.wide[b]++
						match |= wOut[base+int(op.code)]
						runTags |= op.tags
						base = prev + int(op.row)
						prev = int(op.s2)
						hi := uint32(b >> 6)
						atoms += int(hi ^ prevHi)
						numIdent |= (^prevHi) & hi
						prevHi = hi
						q := jNext[int(state)+int(op.alpha)]
						state = q & 32767
						if q >= 32768 {
							s.longRawMatch(&mc, state, n)
						}
						n++
						if n == capBytes {
							break
						}
						b = src[n]
						op = &ops[b]
						if !op.fastIdent {
							break
						}
					}
				} else {
					for {
						hist.wide[b]++
						match |= wOut[base+int(op.code)]
						runTags |= op.tags
						base = prev + int(op.row)
						prev = int(op.s2)
						if formsFlat != nil {
							stepFS = formsFlat[int(stepFS)+int(op.formsAlpha)]
						} else {
							stepFS = r.forms.next[stepFS][b]
						}
						hi := uint32(b >> 6)
						atoms += int(hi ^ prevHi)
						numIdent |= (^prevHi) & hi
						prevHi = hi
						q := jNext[int(state)+int(op.alpha)]
						state = q & 32767
						if q >= 32768 {
							s.longRawMatch(&mc, state, n)
						}
						n++
						if n == capBytes {
							break
						}
						b = src[n]
						op = &ops[b]
						if !op.fastIdent {
							break
						}
					}
					if !keepFS {
						fs = stepFS
					}
				}
				kind = byte(1 + prevHi)
				if atoms > atom0 {
					bd |= MorphBoundTypeChange
				}
				if numIdent != 0 {
					bd |= MorphBoundNumIdent
				}
			}

			runLen := n - mc.runStart
			tags |= runTags
			l.prevIdent = ^(^mc.startHist << uint(runLen))
			if mc.lastOutput != runLen-1 {
				mc.prior = v.Words
				l.right, l.suffix = 0, 0
			}
			if mc.prior&t.Interior != 0 {
				st.priorMarker = true
			}
			l.lastKind = kind
			if runLen == 1 {
				st.previous = prevBefore
			} else {
				st.previous = src[n-2]
			}
			l.last = src[n-1]
			v.Bytes = mc.runStartBytes + runLen
			v.Atoms += atoms
			v.Boundaries |= bd
			v.Surface.Trimmed = v.Bytes - st.leading
			if doSyntax {
				for k := mc.runStartBytes | 31; k < v.Bytes; k += 32 {
					if k >= 63 {
						st.window.consider(k + 1)
					}
					st.window.prev, st.window.cur = st.window.cur, 0
				}
			}
			if n == capBytes {
				break
			}
			continue
		}

		// 2. Fast interior quoted-string non-alnum loop (spaces, punctuation, '_' inside quotes;
		// yields back to fastIdent on >=2-byte alphanumeric runs).
		if quoteChar := l.quote; quoteChar != 0 && !st.infix && !l.escape && !st.line && !st.block && (st.utf8 == 0 || st.utf8 == 12) && b < 128 && b != quoteChar && b != escChar {
			runStart := n
			curBytes := v.Bytes
			prevBefore := l.last
			kind31 := l.lastKind & 31
			var atoms int
			var bd uint32
			wordsInterior := v.Words&t.Interior != 0
			for {
				hist.wide[b]++
				if op.code != 0 {
					hit := wOut[base+int(op.code)]
					match |= hit
					tags |= op.tags
					if at < 3 {
						at++
						if at == 3 {
							first = hit
						}
					}
					base = prev + int(op.row)
					prev = int(op.s2)
				} else {
					if op.follow {
						follow |= first
					}
					r.whole = false
					first, at, prev, base = 0, 0, 0, 0
				}
				if fs != 0 {
					if formsFlat != nil {
						fs = formsFlat[int(fs)+int(op.formsAlpha)]
					} else {
						fs = r.forms.next[fs][b]
					}
				}
				if l.right != 0 {
					if !op.ident {
						v.Bytes = curBytes
						l.accept(s, v, l.right, pos+n)
						wordsInterior = v.Words&t.Interior != 0
					}
					l.right = 0
				}
				d := shapeStep[kind31][b]
				kind31 = morphASCIIKind[b]
				atoms += int(d.add)
				bd |= d.bound
				if doSyntax {
					st.window.cur += syntaxWindowTable[b]
					if curBytes&31 == 31 {
						if curBytes >= 63 {
							st.window.consider(curBytes + 1)
						}
						st.window.prev, st.window.cur = st.window.cur, 0
					}
				}
				if !t.Trim[b] {
					v.Surface.Trimmed = curBytes + 1 - st.leading
				} else if v.Surface.Trimmed == 0 {
					st.leading++
				}
				if c := t.paren[b]; c != 0 {
					if c > 0 {
						st.dirtyParens = true
						st.levels[c-1]++
						v.Surface.Depth = max(st.levels[c-1], v.Surface.Depth)
					} else if st.levels[-c-1] != 0 {
						st.levels[-c-1]--
					}
				}
				if wordsInterior {
					st.priorMarker = true
				}
				q := jNext[int(state)+int(op.alpha)]
				state = q & 32767
				if q >= 32768 {
					seen := v.Words
					if islands {
						seen = 0
					}
					direct := l.wordState.matchOutputs(&s.plan.lex, curBytes, op.ident, seen, j.hits[state>>(j.shift&15)])
					curBytes++
					if direct != 0 {
						v.Bytes = curBytes
						l.accept(s, v, direct, pos+n+1)
						wordsInterior = v.Words&t.Interior != 0
					}
				} else {
					l.suffix = 0
					l.pushIdent(op.ident)
					curBytes++
				}
				n++
				if n == capBytes {
					break
				}
				b = src[n]
				if b >= 128 || b == quoteChar || b == escChar {
					break
				}
				op = &ops[b]
				if op.fastIdent && n+1 < capBytes && ops[src[n+1]].fastIdent {
					break
				}
			}
			runLen := n - runStart
			v.Bytes = curBytes
			v.Atoms += atoms
			v.Boundaries |= bd
			l.lastKind = kind31
			if runLen == 1 {
				st.previous = prevBefore
			} else {
				st.previous = src[n-2]
			}
			l.last = src[n-1]
			if n == capBytes {
				break
			}
			continue
		}

		// 3. Single-byte delayed step (inline laneOps for space, '_', initial digit, and benign punct).
		hist.wide[b]++
		if op.code != 0 {
			hit := wOut[base+int(op.code)]
			match |= hit
			tags |= op.tags
			if at < 3 {
				at++
				if at == 3 {
					first = hit
				}
			}
			base = prev + int(op.row)
			prev = int(op.s2)
		} else {
			if op.follow {
				follow |= first
			}
			r.whole = false
			first, at, prev, base = 0, 0, 0, 0
		}
		if fs != 0 {
			if formsFlat != nil {
				fs = formsFlat[int(fs)+int(op.formsAlpha)]
			} else {
				fs = r.forms.next[fs][b]
			}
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

		prevB := st.previous
		st.previous = l.last
		if doSyntax {
			st.window.push(v.Bytes, b)
		}
		if !t.Trim[b] {
			v.Surface.Trimmed = v.Bytes + 1 - st.leading
		} else if v.Surface.Trimmed == 0 {
			st.leading++
		}
		if t.CheckUTF8 && st.utf8 != 12 && (b >= 128 || st.utf8 != 0) {
			st.utf8 = stepUTF8State(st.utf8, b)
		}
		if c := t.paren[b]; c > 0 {
			st.dirtyParens = true
			st.levels[c-1]++
			v.Surface.Depth = max(st.levels[c-1], v.Surface.Depth)
		} else if c < 0 && st.levels[-c-1] != 0 {
			st.levels[-c-1]--
		}
		if v.Words&t.Interior != 0 {
			st.priorMarker = true
		}
		lop := &s.plan.laneOps[b]
		fastKind := lop.kind
		if fastKind == lanePlainArg {
			if l.expr.top == 0 {
				fastKind = lanePlainPunct
			} else {
				fastKind = laneSlow
			}
		}
		if fastKind == laneSlow && lop.lookaheadPunct && n+1 < capBytes && l.quote == 0 && !st.pending && !st.line && !st.block && !st.infix && (st.utf8 == 0 || st.utf8 == 12) && !l.escape && !l.expr.pending && !l.expr.number.active && s.plan.noTwoByteToken(b, src[n+1], l.last) {
			fastKind = lanePlainPunct
		}
		if fastKind != laneSlow && l.quote == 0 && !st.pending && !st.line && !st.block && !st.infix && (st.utf8 == 0 || st.utf8 == 12) && !l.escape && !l.expr.pending && !l.expr.number.active {
			st.maybeLine = false
			i := v.Bytes
			switch fastKind {
			case lanePlainAlpha:
				if !l.haveIdent && activeProj&projectStruct != 0 {
					if islands || activeProj&ProjectExpression != 0 {
						l.candidate = grammarHead{valid: true}
					}
					l.identStart, l.identRaw = i, pos+n
					l.haveIdent = true
				}
			case lanePlainDigit:
				if !l.haveIdent {
					if v.Expr.State != Unsubscribed {
						l.expr.number.start(GrammarSpan{pos + n, pos + n + 1, i, i + 1}, b, false)
						l.candidate.valid = false
					} else if activeProj&projectStruct != 0 {
						if islands || activeProj&ProjectExpression != 0 {
							l.candidate = grammarHead{valid: false}
						}
						l.identStart, l.identRaw = i, pos+n
						l.haveIdent = true
					}
				}
			case lanePlainSpace:
				if activeProj&projectStruct != 0 {
					if l.haveIdent && (v.Expr.State != Unsubscribed || islands) {
						l.endIdentifier(s, v, pos+n)
					}
					l.haveIdent = false
					if v.Expr.State != Unsubscribed {
						l.expr.addGap(s, v, lop.exprGap, false)
					}
					if (islands || activeProj&ProjectExpression != 0) && l.candidate.valid {
						if lop.islandGap != 0 {
							l.candidate.gaps |= lop.islandGap
						} else {
							l.candidate.valid = false
						}
					}
				}
			case lanePlainPunct:
				if activeProj&projectStruct != 0 {
					if l.haveIdent && (v.Expr.State != Unsubscribed || islands) {
						l.endIdentifier(s, v, pos+n)
					}
					l.haveIdent = false
					l.candidate.valid = false
					if v.Expr.State != Unsubscribed {
						if lop.hasExprOp {
							l.expr.operation(s, v, s.plan.expr.ops[b].opChoices, GrammarSpan{pos + n, pos + n + 1, i, i + 1})
						} else if l.expr.top != 0 {
							l.expr.boundary(s, v)
						} else {
							l.expr.value = exprOperand{}
							l.expr.gap = 0
						}
					}
				}
			}
		} else if l.quote == 0 || st.infix || l.escape || b == l.quote || b == escChar || st.line || st.block {
			was := l.quote != 0
			if l.surfaceTransition(t, v, b, prevB) {
				if v.Expr.State != Unsubscribed {
					l.expr.masked(s, v, l, b, pos+n+1, was)
				}
			} else if activeProj&projectStruct != 0 {
				l.structureSymbol(s, v, b, pos+n, pos+n+1)
			}
		}

		q := jNext[int(state)+int(op.alpha)]
		state = q & 32767
		if q >= 32768 {
			seen := v.Words
			if islands {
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
		if n == capBytes {
			break
		}
		b = src[n]
	}

	if n == 0 {
		return 0, b
	}
	r.state = fs
	r.run.prev, r.run.base = prev, base
	r.at, r.initial, r.run.span.Hits, r.followed, r.run.span.Tags = at, first, match, follow, tags
	hist.wide.aggregateSurface(t, v)
	hist.out.Width += n
	l.ac[0] = state
	s.field.RawEnd += n
	s.stats.RawBytes += n
	s.stats.MatcherSteps += n
	return n, b
}
