package ragel

// FormComponents specifies the optional name/value program. Prior facts
// exported by the key may activate projections of its own value. Exports
// never cross a pair boundary. Budgets are shared across the collection.
type FormComponents struct {
	Plan       *GrammarPlan
	Key, Value Role
}

// FormEvent commits one raw pair. Key is also populated for a bare field.
// A missing value is distinct from an explicitly empty one. If no component
// plan was requested, Key and Value are zero and Projected is false.
type FormEvent struct {
	FormPair
	FormDetails
	Key, Value FieldFacts
	Status     GrammarStatus
	Projected  bool
}

// FormReader does not retain input. One reader belongs to one collection.
// Its state and scratch space have fixed size, independent of field length.
type FormReader struct {
	p *FormPlan
	formScan
	index        FormIndex
	components   formComponents
	pending      FormPair
	active, done bool
	status       GrammarStatus
}

type formComponents struct {
	terminal           *TerminalActions
	joined             *FormJoin
	operand            *FormOperand
	stream             GrammarStream
	base               int
	keyRole, valueRole Role
	key, value         FieldFacts
}

// Reset starts at the supplied absolute wire offset. Passing a nil plan
// is invalid. A zero FormComponents selects framing only.
func (r *FormReader) Reset(p *FormPlan, start int, x FormComponents, observer func(GrammarEvent)) error {
	if p == nil {
		return errGrammarLifecycle
	}
	if start < 0 {
		return errGrammarOffset
	}
	r.p = p
	r.assignment = assignmentState{}
	r.pos = start
	r.origin = start
	r.edge = assignmentEdgeState{}
	r.active, r.done, r.status = false, false, 0
	r.components.joined = nil
	r.components.operand = nil
	r.components.terminal = nil
	r.components.stream.Reset(x.Plan, observer)
	r.components.keyRole, r.components.valueRole = x.Key, x.Value
	r.index.reset(true)
	return nil
}

// Index describes the last committed pair until Next is called again.
func (r *FormReader) Index() *FormIndex   { return &r.index }
func (r *FormReader) Stats() GrammarStats { return r.components.stream.Stats() }
func (r *FormReader) Status() GrammarStatus {
	if !r.active {
		return r.status
	}
	status := Partial
	if s := &r.components.stream; s.plan != nil {
		status |= s.Status() | r.components.key.Status
	}
	if r.index.open && !r.index.closed || r.index.afterJoin {
		status |= Pending
	}
	return status
}

// Next consumes through at most one raw '&'. Re-submit the unconsumed
// suffix with the same final flag. A final empty chunk commits an open
// pair. Offsets never wrap. On offset overflow no input is consumed.
func (r *FormReader) Next(chunk []byte, final bool, out *FormEvent) (used int, ok bool, err error) {
	if r.p == nil || out == nil {
		return 0, false, errGrammarLifecycle
	}
	if r.done {
		if len(chunk) > 0 {
			return 0, false, errGrammarLifecycle
		}
		return 0, false, nil
	}
	base := r.pos
	if len(chunk) > int(^uint(0)>>1)-base {
		return 0, false, errGrammarOffset
	}
	if !r.active && len(chunk) == 0 {
		r.done = final
		return 0, false, nil
	}

	var lex *formComponents
	if r.components.stream.plan != nil {
		lex = &r.components
	}
	resume := r.active
	if !r.active {
		if lex != nil {
			if err = lex.start(base); err != nil {
				return 0, false, err
			}
		}
		r.active = true
	}
	ok = r.read(r.p, chunk, final, &r.pending, &r.index, lex, resume)
	used = r.pos - base
	if lex != nil {
		n := used
		if ok && r.pos > r.end {
			n-- // delimiter
		}
		if r.pending.Equal >= base {
			n-- // first raw '=' in this chunk
		}
		lex.stream.stats.RawBytes += n
	}
	if !ok {
		return used, false, nil
	}
	r.active = false
	r.done = final && used == len(chunk)
	*out = FormEvent{FormPair: r.pending, FormDetails: r.details}
	if lex != nil {
		out.Key, out.Value, out.Projected = lex.key, lex.value, true
		out.Status = lex.key.Status | lex.value.Status
	}
	r.status = out.Status
	return used, true, nil
}

type formScan struct {
	spelling        spellingState
	valueState      uint16
	edge            assignmentEdgeState
	origin          int
	assignment      assignmentState
	start, end, pos int
	plus            [8]int
	count, extraAt  int
	details         FormDetails
	state, starts   uint64
	classes, last   byte
	object          objectStream
}

func (c *formScan) begin(p *FormPlan, out *FormPair, index *FormIndex) {
	c.count, c.extraAt = 0, 0
	c.details = FormDetails{}
	c.valueState = 0
	if p.padded {
		c.edge.AssignmentEdges = AssignmentEdges{}
		c.edge.hi = 0
	}
	if a := p.assignment; a != nil {
		x := &c.assignment
		x.facts.KeyTokens, x.facts.ValueTokens, x.facts.KeyClass = 0, 0, 0
		x.facts.KeyHash = 2166136261
		// A cursor keeps the same map for its lifetime. Reset clears
		// the assignment when a reader switches plans.
		if a.keyMap != nil {
			x.facts.MappedHash = 2166136261
		}
		x.facts.KeyTags, x.facts.ValueTags = 0, 0
		x.keyCandidates, x.deferred, x.ac = a.keys.ids, 0, 0
	}
	c.start = c.pos
	*out = FormPair{Start: c.start, Equal: -1}
	if p.spelling != nil {
		c.spelling = p.spelling.start()
	}
	if index != nil {
		index.reset(p.maxDepth == 0)
	}
	c.object.candidate, c.object.depth = 0, 0
}

func (c *formScan) notePlus(i int) {
	if c.count < len(c.plus) {
		c.plus[c.count] = i
		c.count++
	} else if c.extraAt == 0 {
		c.extraAt = i
	}
}

// Keep the component snapshot off the compact framing stack.
func (c *formComponents) commit(dest *FieldFacts) { *dest, _ = c.stream.End() }

// read is the shared transition engine for contiguous and fragmented input.
// Byte positions in c are absolute. Only the input slice is chunk-local.
func (c *formScan) read(p *FormPlan, raw []byte, final bool, out *FormPair, index *FormIndex, lex *formComponents, resume bool) bool {
	if !resume {
		if len(raw) == 0 {
			return false
		}
		c.begin(p, out, index)
	}
	base, i := c.pos, 0
	valTab := &p.value
	if out.Equal < 0 {
		names, a := p.names, p.assignment
		keyTab := &names.key
		starts, state, classes := names.starts|names.anchored, uint64(0), byte(0)
		if resume {
			starts, state, classes = c.starts, c.state, c.classes
		}
		track := index != nil && p.maxDepth != 0
		shape := out.Name.Shape
		var indexed bool
		if track && resume {
			indexed = index.open || index.afterJoin
		}
		if lex == nil && a != nil && !track && p.spelling == nil {
			x := &c.assignment
			keyHash, mappedHash := x.facts.KeyHash, x.facts.MappedHash
			keyTags, keyCandidates := x.facts.KeyTags, x.keyCandidates
			keyAccept, keyMap := a.keys.accept, a.keyMap
			anchored, hit, startsMask := names.anchored, names.hit, names.starts
			offset := base - c.start - c.edge.Leading
			for i < len(raw) {
				ch := raw[i]
				op := valTab[ch]
				if op&(formKeyBoundary|formActionPadding) != 0 {
					if op&formKeyBoundary != 0 {
						break
					}
					at := base + i
					if at == c.origin+c.edge.Leading {
						c.edge.Leading++
						c.edge.Tags |= uint16(op >> 16)
						offset--
						goto nameByte
					}
					c.notePadding(at, 0)
					// Complete the saved prefix with the pending key facts.
					if c.edge.lo == at {
						saved := &c.edge.saved
						saved.facts.KeyHash, saved.facts.MappedHash = keyHash, mappedHash
						saved.facts.KeyTags, saved.keyCandidates = keyTags, keyCandidates
					}
				}
				keyHash = (keyHash ^ uint32(byte(op>>formKeyFoldShift))) * 16777619
				if keyMap != nil {
					mappedHash = (mappedHash ^ uint32(keyMap[ch])) * 16777619
				}
				keyTags |= uint16(op >> 16)
				if keyCandidates != 0 {
					keyCandidates &= keyAccept[int(op>>formKeyRowShift)+offset+i]
				}
				if x.ac != 0 || x.deferred != 0 || op&formActionWord != 0 {
					x.facts.KeyTokens |= x.fragment(a, ch)
				}
			nameByte:
				sym := &keyTab[ch]
				classes |= sym.alphabet
				if op&formKeyQuestion != 0 && base+i == c.start {
					c.details.Introduced = true
				}
				if op&formActionPlus != 0 {
					c.details.KeyPlus = true
					c.notePlus(base + i)
					if !p.literalPlus {
						sym = &keyTab[' ']
					}
				}
				shape += sym.shape
				state = (state<<1&^anchored | starts) & sym.positions
				starts = startsMask
				if bits := state & hit; bits != 0 && out.Name.first == 0 {
					out.Name.first, out.Name.FirstShape = bits, shape
				}
				i++
			}
			x.facts.KeyHash, x.facts.MappedHash = keyHash, mappedHash
			x.facts.KeyTags, x.keyCandidates = keyTags, keyCandidates
			goto keyEnd
		}
		for i < len(raw) {
			ch := raw[i]
			op := valTab[ch]
			if op&formKeyBoundary != 0 {
				break
			}
			if p.spelling != nil {
				c.spelling.push(p.spelling, ch)
			}
			if lex != nil {
				lex.stream.acceptByte(ch)
				if j := lex.joined; j != nil {
					j.name(ch)
				}
			}
			if a != nil {
				at := base + i
				padding := op&formActionPadding != 0
				if padding && at == c.origin+c.edge.Leading {
					c.edge.Leading++
					c.edge.Tags |= uint16(op >> 16)
				} else {
					if padding {
						c.notePadding(at, 0)
					}
					x := &c.assignment
					folded := byte(op >> formKeyFoldShift)
					x.facts.KeyHash = (x.facts.KeyHash ^ uint32(folded)) * 16777619
					if a.keyMap != nil {
						x.facts.MappedHash = (x.facts.MappedHash ^ uint32(a.keyMap[ch])) * 16777619
					}
					x.facts.KeyTags |= uint16(op >> 16)
					if x.keyCandidates != 0 {
						pos := at - c.start - c.edge.Leading
						x.keyCandidates &= a.keys.accept[int(op>>formKeyRowShift)+pos]
					}
					if x.ac != 0 || x.deferred != 0 || op&formActionWord != 0 {
						x.facts.KeyTokens |= x.fragment(a, ch)
					}
				}
			}
			sym := &keyTab[ch]
			classes |= sym.alphabet
			if op&formKeyEvents != 0 || indexed {
				if op&formKeyQuestion != 0 && base+i == c.start {
					c.details.Introduced = true
				}
				if op&formActionPlus != 0 {
					c.details.KeyPlus = true
					c.notePlus(base + i)
					if !p.literalPlus {
						ch = ' '
						sym = &keyTab[' ']
					}
				}
				if track && (indexed || op&formKeyIndex != 0) {
					index.observe(ch, p, shape)
					indexed = (index.open || index.afterJoin) && !index.Invalid
				}
			}
			shape += sym.shape
			state = (state<<1&^names.anchored | starts) & sym.positions
			starts = names.starts
			if bits := state & names.hit; bits != 0 && out.Name.first == 0 {
				out.Name.first = bits
				out.Name.FirstShape = shape
			}
			i++
		}
	keyEnd:
		out.Name.Shape = shape
		if i == len(raw) && !final {
			c.starts, c.state, c.classes = starts, state, classes
			c.pos = base + i
			return false
		}
		if p.spelling != nil {
			out.Spelling = c.spelling.finish(p.spelling)
		}
		if a != nil {
			c.assignment.finishKey(a, base+i-c.start-c.edge.Leading, i < len(raw))
		}
		out.RawBase64Alphabet = classes == 7
		out.Name.Exact = state&names.exact != 0
		out.Name.Contains = out.Name.first != 0
		if !out.Name.Contains {
			out.Name.FirstShape = out.Name.Shape
		}
		if track && (index.open && !index.closed || index.afterJoin || base+i-out.Start > 255) {
			index.Invalid = true
		}
		if lex != nil {
			lex.commit(&lex.key)
		}
		if i < len(raw) && raw[i] == '=' {
			out.Equal = base + i
			if out.Spelling.Forms&p.valueWhen != 0 {
				c.valueState = 1
				c.details.ValueKnown = true
			}
			out.Observed = true
			i++
			if lex != nil {
				if j := lex.joined; j != nil {
					j.separator(out.Name, raw[i-1])
				}
				_ = lex.stream.Begin(lex.valueRole, lex.base+base+i)
				if t := lex.terminal; t != nil {
					t.begin(true, lex.base+base+i)
				}
				if o := lex.operand; o != nil && (!o.plan.exclusive || lex.joined == nil || !lex.joined.chosen) {
					o.start(&lex.stream)
				}
			}
		}
	}

	if out.Equal >= 0 {
		a, objs := p.assignment, p.objects
		first := out.Equal + 1
		flags, last := uint32(out.ValueFlags)|uint32(c.assignment.facts.ValueTags)<<16, c.last
		if lex == nil && final && base+i == first && c.valueState == 0 {
			if i == len(raw) || raw[i] == '&' {
				goto valueEnd
			}
			last = raw[i]
			if a == nil {
				// The finite prefix either selects a compiled object
				// continuation or excludes it for this entire value.
				if last == '%' && objs != nil {
					if n, plus, depth := objs.fieldEnd(raw[i:], '&'); n >= 0 {
						out.AssignmentDepth = depth
						out.Observed = false
						if plus {
							c.details.ValuePlus = true
							if c.extraAt == 0 {
								c.extraAt = first
							}
						}
						i += n
						goto complete
					}
				}
				if last == p.root && p.root != 0 {
					out.Rooted = true
					i++
				}
				goto tags
			}
			// finishKey cleared the fragment state. A plain first byte
			// contributes both tag lanes except for the translated root.
			if op := valTab[last]; last != '%' && op&formActionMask == 0 {
				if last == p.root && p.root != 0 {
					out.Rooted = true
					flags |= uint32(op) & 0xffff0000
				} else {
					flags |= uint32(op)
				}
				i++
				goto tags
			}
		}
		// Share the first byte, including the root and the object opener.
		// Without a lexer, assignment candidates continue separately below.
		for i < len(raw) && (lex != nil || base+i == first || c.valueState != 0 || a == nil && c.object.candidate != 0) {
			ch := raw[i]
			if ch == '&' {
				goto valueEnd
			}
			if c.valueState != 0 {
				c.valueState = p.valueClass.next[c.valueState][ch]
			}
			if lex != nil {
				if o := lex.operand; o != nil && o.open {
					o.advance(&lex.stream, ch)
				}
				lex.stream.acceptByte(ch)
				if t := lex.terminal; t != nil {
					t.step(ch, lex.stream.terminalActive)
				}
				if j := lex.joined; j != nil && j.chosen {
					j.stream.acceptByte(j.plan.trans[ch])
				}
			}
			op := valTab[ch]
			if op&formActionPadding != 0 {
				c.notePadding(base+i, uint16(flags>>16))
			}
			if a != nil && (c.assignment.ac != 0 || c.assignment.deferred != 0 || op&formActionWord != 0) {
				c.assignment.facts.ValueTokens |= c.assignment.fragment(a, ch)
			}
			at := base + i
			if ch == '+' {
				c.details.ValuePlus = true
				c.notePlus(at)
			}
			if objs != nil && (c.object.candidate != 0 || at == first && ch == '%') {
				if at == first {
					c.object = objectStream{}
				}
				c.object.step(objs, ch, at-first)
			}
			if at == first && ch == p.root && p.root != 0 {
				flags |= uint32(op) & 0xffff0000
				out.Rooted = true
			} else {
				flags |= uint32(op)
			}
			last = ch
			i++
		}
		if lex == nil && a != nil && objs != nil && c.object.candidate != 0 {
			x := &c.assignment
			live := x.ac != 0 || x.deferred != 0
			valTokens := x.facts.ValueTokens
			for i < len(raw) && c.object.candidate != 0 {
				ch := raw[i]
				if ch == '&' {
					break
				}
				op := valTab[ch]
				if op&formActionPadding != 0 {
					x.facts.ValueTokens = valTokens
					c.notePadding(base+i, uint16(flags>>16))
				}
				if live || op&formActionWord != 0 {
					valTokens |= x.fragment(a, ch)
					live = x.ac != 0 || x.deferred != 0
				}
				if op&formActionPlus != 0 {
					c.details.ValuePlus = true
					c.notePlus(base + i)
				}
				c.object.step(objs, ch, base+i-first)
				flags |= uint32(op)
				last = ch
				i++
			}
			x.facts.ValueTokens = valTokens
			if c.object.candidate != 0 {
				goto valueEnd
			}
		}
	tags:
		{
			live := c.assignment.ac != 0 || c.assignment.deferred != 0
			// Beyond the plus ledger, Copy translates the remaining suffix.
			// Only position tracking retires. Tags, padding and fragments
			// still see every plus, including one that starts a word.
			mask := formActionMask
			if c.extraAt != 0 && c.details.ValuePlus {
				mask &^= formActionPlus
			}
			// A live fragment requires ordered input. Otherwise the
			// two tag lanes reduce independently up to the first action.
			for i < len(raw) {
				r := raw[i:]
				op := valTab[r[0]]
				if !live && op&mask == 0 && len(r) >= 8 {
					q0, q1, q2, q3 := op, valTab[r[1]], valTab[r[2]], valTab[r[3]]
					q4, q5, q6, q7 := valTab[r[4]], valTab[r[5]], valTab[r[6]], valTab[r[7]]
					firstTwo := q0 | q1
					firstFour := firstTwo | (q2 | q3)
					group := firstFour | ((q4 | q5) | (q6 | q7))
					if group&mask == 0 {
						flags |= uint32(group)
						i += 8
						continue
					}
					// Commit a known action-free prefix directly. Never
					// use a tag beyond a pending separator or padding.
					if firstFour&mask == 0 {
						flags |= uint32(firstFour)
						i += 4
						op = q4
					} else if firstTwo&mask == 0 {
						flags |= uint32(firstTwo)
						i += 2
						op = q2
					} else {
						flags |= uint32(q0)
						i++
						op = q1
					}
				}
				if live || op&mask != 0 {
					if op&formActionEnd != 0 {
						goto valueEnd
					}
					// A triple starts only at the root and cannot consume
					// a delimiter, padding or a plus-ledger action.
					if !live && op&formActionWord != 0 && a.triples != nil && len(raw)-i >= 3 {
						b, d := raw[i+1], raw[i+2]
						group := op | valTab[b] | valTab[d]
						if group&(formActionMask&^formActionWord) == 0 {
							live = c.assignment.acceptTriple(a, b, d)
							flags |= uint32(group)
							i += 3
							continue
						}
					}
					if op&formActionPadding != 0 {
						c.notePadding(base+i, uint16(flags>>16))
					}
					if live || op&formActionWord != 0 {
						c.assignment.facts.ValueTokens |= c.assignment.fragment(a, raw[i])
						live = c.assignment.ac != 0 || c.assignment.deferred != 0
					}
					if op&mask&formActionPlus != 0 {
						c.details.ValuePlus = true
						c.notePlus(base + i)
						if c.extraAt != 0 {
							mask &^= formActionPlus
						}
					}
				}
				flags |= uint32(op)
				i++
			}
		}
	valueEnd:
		out.ValueFlags = uint16(flags)
		c.assignment.facts.ValueTags = uint16(flags >> 16)
		if i == len(raw) && !final {
			c.last = last
			c.pos = base + i
			return false
		}
		if a != nil && i < len(raw) {
			c.assignment.facts.ValueTokens |= c.assignment.deferred
		}
		n := base + i - first
		if c.valueState != 0 {
			c.details.ValueForms = p.valueClass.output[c.valueState]
		}
		c.details.PaddingOnly = n == 0 || n == 1 && last == '='
		if c.object.depth != 0 {
			// An encoded object prefix owns the hint even if a later byte
			// invalidates it. A partial prefix remains an ordinary value.
			out.Rooted, out.Observed, out.ValueFlags = false, false, 0
			out.AssignmentDepth = c.object.finish(objs, n)
		}
		if lex != nil {
			lex.commit(&lex.value)
			if t := lex.terminal; t != nil {
				t.close(&lex.value)
			}
			if o := lex.operand; o != nil && o.open {
				o.close(&lex.value)
			}
			if j := lex.joined; j != nil {
				j.finish()
			}
		}
	}
complete:
	out.Plus = c.count != 0 || c.extraAt != 0
	out.End, c.end = base+i, base+i
	if p.padded && final && i == len(raw) {
		c.finishPadding(p.assignment, out)
	}
	if i < len(raw) {
		i++
	}
	c.pos = base + i
	return true
}
