package ragel

// MachineField is a detached snapshot. A discontinuous field spans multiple
// physical fragments. Its raw interval is an envelope, not a contiguous value.
type MachineField struct {
	Scope Scope
	FieldFacts
	Ordinal       int
	Discontinuous bool
}

type MachineStats struct {
	EnvelopeBytes, EnvelopeFields int
	GrammarStats
	Consumed, Dropped int
}

// MachineCursor retains bounded state across feeds. It never borrows a chunk
// after Feed returns. A consumer may keep fields but cannot restart this
// cursor from inside the notification.
type MachineCursor struct {
	progress                                           MachineProgress
	held                                               provisionalPrefix
	extent                                             extentCursor
	envelope                                           envelopeCursor
	delim                                              delimiterCursor
	nesting                                            machineStack
	padding                                            pendingPadding
	flow                                               *flowRuntime
	plan                                               *MachinePlan
	sink                                               func(MachineField)
	stream                                             GrammarStream
	state, after, resume                               uint16
	base, pos, remaining, number                       int
	flags                                              uint64
	last                                               Class
	status                                             GrammarStatus
	dropped                                            int
	counted, haveNumber, badNumber, gap, done, running bool
}

func (c *MachineCursor) Reset(p *MachinePlan, base int, sink func(MachineField)) error {
	if c.running || p == nil || p.start == 0 {
		return errGrammarLifecycle
	}
	if base < 0 {
		return errGrammarOffset
	}
	c.plan, c.sink, c.state = p, sink, p.start
	c.after, c.resume = 0, 0
	c.nesting.depth, c.nesting.serial = 0, 0
	c.nesting.skipped, c.nesting.restore = 0, 0
	c.progress = MachineProgress{}
	c.delim.reset()
	c.envelope.reset()
	c.extent.reset()
	c.held.reset()
	c.padding.n = 0
	c.base, c.pos, c.remaining, c.number = base, base, 0, 0
	c.flags, c.last, c.status, c.dropped = 0, 0, 0, 0
	c.counted, c.haveNumber, c.badNumber, c.gap, c.done = false, false, false, false, false
	c.flow = nil
	c.stream.Reset(p.fields, nil)
	return nil
}

func (c *MachineCursor) Done() bool    { return c.done }
func (c *MachineCursor) Offset() int   { return c.pos }
func (c *MachineCursor) Flags() uint64 { return c.flags }
func (c *MachineCursor) Stats() MachineStats {
	return MachineStats{EnvelopeBytes: c.envelope.n, EnvelopeFields: c.envelope.commits, GrammarStats: c.stream.Stats(), Consumed: c.pos - c.base, Dropped: c.dropped}
}
func (c *MachineCursor) Status() GrammarStatus {
	s := c.status
	if !c.done {
		s |= Partial
		if c.stream.active {
			s |= c.stream.Status()
		}
	}
	return s
}

// Feed stops at the first completed record. The caller owns any suffix.
// No transition runs twice on a byte, including length and recovery edges.
func (c *MachineCursor) Feed(src []byte, final bool) (int, error) {
	if c.plan == nil || c.running || c.done {
		return 0, errGrammarLifecycle
	}
	if len(src) > int(^uint(0)>>1)-c.pos {
		return 0, errGrammarOffset
	}
	c.running = true
	defer func() { c.running = false }()
	return c.feed(src, final)
}

func (c *MachineCursor) feed(src []byte, final bool) (int, error) {
	used := 0
	for used < len(src) && !c.done {
		if c.extent.accepts(c) {
			n := len(src) - used
			if c.counted {
				n = min(n, c.remaining)
			}
			c.extent.capture(c, src[used:used+n])
			c.pos += n
			used += n
			if c.counted {
				c.remaining -= n
				if c.remaining == 0 {
					c.counted = false
					if c.after == 0 {
						c.end()
						c.done = true
					} else {
						c.resume, c.state = c.state, c.after
					}
				}
			}
			continue
		}
		b := src[used]
		row := &c.plan.rows[c.state]
		id := row.table[b]
		edge := &c.plan.edges[id]
		bounded := c.counted
		if c.envelope.open && c.resume == 0 {
			c.envelope.put(b, c.pos)
		} else if edge.take != 0 && c.flow != nil && c.flow.requiresSymbols(edge.take, c.stream.active) {
			// This symbol has an additional dependent reduction. Use the
			// ordinary fused take, never a span omitting the new consumer.
		} else if !c.stream.active && edge.take != 0 && edge.probe != nil && c.padding.n == 0 {
			if k := c.tryProbeEntry(edge, src[used:], b, bounded); k > 0 {
				used += k
				if bounded {
					c.remaining -= k
				}
				continue
			}
		} else if !c.stream.active && edge.lexLoopID != 0 && c.padding.n == 0 {
			if k := c.tryLexicalEntry(edge, src[used:], bounded); k > 0 {
				used += k
				if bounded {
					c.remaining -= k
				}
				continue
			}
		} else if edge.delim != 0 && edge.next == c.state && c.padding.n == 0 {
			if k := c.consumeDelimitedMiss(edge, row, id, src[used:], b, bounded); k > 0 {
				used += k
				if bounded {
					c.remaining -= k
				}
				continue
			}
		} else if edge.take != 0 && edge.next == c.state && c.padding.n == 0 {
			s := &c.stream
			if s.active && s.field.Role == edge.take && s.field.RawEnd == c.pos {
				// A pure take self-loop has no transition effects. Keep the
				// last bounded byte on the regular path to perform the end
				// action. A changed edge is dispatched with its original byte.
				f := c.flow
				if f != nil && f.group.List == nil && f.port.Properties == nil {
					f = nil
				}
				stop := len(src)
				if bounded && c.remaining <= stop-used {
					stop = used + c.remaining - 1
				}
				start := used
				var tail *listScan
				if edge.touchTail && f != nil && f.linkedTail != nil && !c.gap {
					x := &f.pair.pair
					if c.pos-f.start > x.event.Equal+1 && !x.forms && !x.object && x.literal == 0 && x.event.ValueID == 0 {
						tail = x
						f = nil
					}
				}
				if edge.width != 0 && s.field.Raw.Bytes == 1 && used < stop {
					k, nextByte := c.proveWidth(edge, row, id, src[used:stop], b, f)
					if k > 0 {
						used += k
						if used < len(src) {
							b = nextByte
							if used == stop {
								b = src[used]
							}
							if row.table[b] != id {
								edge = &c.plan.edges[row.table[b]]
								stop = used
							}
						} else {
							stop = used
						}
					}
				}
				if a := edge.span; a != nil && s.field.Derived.View != RawView && !s.derived.stopped && stop-used >= 2 && (!s.joined || isPostForkTrigger(s.field.Derived.View, b)) {
					if k, nextByte := s.postForkSpan(a, row, id, src[used:stop], b, c.pos, f, c.gap); k > 0 {
						used += k
						c.pos += k
						if used < len(src) {
							b = nextByte
							if used == stop {
								b = src[used]
							}
							if row.table[b] != id {
								edge = &c.plan.edges[row.table[b]]
								stop = used
							}
						} else {
							stop = used
						}
					}
				}
				if a := edge.span; a != nil && s.field.Raw.Bytes > int(edge.width) && stop-used >= 8 && (f == nil || f.linkedTail != nil && f.source.plainTail && !c.gap) {
					wp := a.wide
					if wp == nil {
						wp = a.joinedWide
					}
					if wp != nil && wp.ops[b].in {
						if n, next := s.longRaw(a, wp, src[used:stop], b, c.pos, f, c.gap); n != 0 {
							used += n
							c.pos += n
							if used < len(src) {
								b = next
								if used == stop {
									b = src[used]
								}
								edge = &c.plan.edges[row.table[b]]
							}
							stop = used
						}
					}
				}
				if edge.lexical && s.plan == c.plan.fields && used < stop {
					if k, nextByte := s.lexicalSpan(src[used:stop], row, id, edge.lexPadID, b, c.pos, f, c.gap); k > 0 {
						used += k
						c.pos += k
						if used < len(src) {
							b = nextByte
							if used == stop {
								b = src[used]
							}
							edge = &c.plan.edges[row.table[b]]
						}
						stop = used
					}
				}
				for used < stop {
					if a := edge.span; a != nil && s.field.Derived.View != RawView && !s.derived.stopped && stop-used >= 2 && (!s.joined || isPostForkTrigger(s.field.Derived.View, b)) {
						if k, nextByte := s.postForkSpan(a, row, id, src[used:stop], b, c.pos, f, c.gap); k > 0 {
							c.pos += k
							used += k
							if used == len(src) {
								break
							}
							b = nextByte
							if used == stop {
								b = src[used]
							}
							if next := row.table[b]; next != id {
								edge = &c.plan.edges[next]
								break
							}
							continue
						}
					}
					if a := edge.span; a != nil && s.field.Raw.Bytes > int(edge.width) && stop-used >= 8 &&
						(s.joined || s.field.Derived.View == RawView || s.derived.stopped) &&
						(f == nil || f.linkedTail != nil && f.source.plainTail && !c.gap) {
						wp := a.wide
						if wp == nil {
							wp = a.joinedWide
						}
						if wp != nil && wp.ops[b].in {
							if k, nextByte := s.longRaw(a, wp, src[used:stop], b, c.pos, f, c.gap); k != 0 {
								c.pos += k
								used += k
								if used == len(src) {
									break
								}
								b = nextByte
								if used == stop {
									b = src[used]
								}
								if next := row.table[b]; next != id {
									edge = &c.plan.edges[next]
									break
								}
								continue
							}
						}
					}
					if a := edge.span; a != nil && (s.raw.haveIdent || s.raw.quote != 0 || s.raw.expr.number.active && b-'0' <= 9) && a.sym[b] != 0 && used+1 < stop && a.sym[src[used+1]] != 0 {
						k, nextByte := s.symbolSpan(a, src[used:stop], b, c.pos, f, c.gap)
						if k != 0 {
							c.pos += k
							used += k
							if used == len(src) {
								break
							}
							b = nextByte
							if used == stop {
								b = src[used]
							}
							if next := row.table[b]; next != id {
								edge = &c.plan.edges[next]
								break
							}
							continue
						}
					}
					if !s.terminalActive && s.plan.surface != nil &&
						s.field.Active&(ProjectGroups|ProjectIslands) == 0 && s.field.Derived.View == RawView &&
						f == nil && !s.emitting() && s.guard == nil && s.sequence == nil && stop-used >= 8 {
						var k int
						var nextByte byte
						if s.plan.lex.ids == 0 {
							k, nextByte = s.surfaceOnlySpan(row, id, src[used:stop], b, c.pos)
						} else if s.plan.lex.combined != nil {
							k, nextByte = s.surfaceWordsSpan(row, id, src[used:stop], b, c.pos)
						}
						if k > 0 {
							c.pos += k
							used += k
							if used == len(src) {
								break
							}
							b = nextByte
							if used == stop {
								b = src[used]
							}
							if next := row.table[b]; next != id {
								edge = &c.plan.edges[next]
								break
							}
							continue
						}
					}
					if f != nil {
						f.put(b, c.pos, c.gap)
					}
					s.acceptByte(b)
					s.stats.RawBytes++
					c.pos++
					used++
					if used == len(src) {
						break
					}
					b = src[used]
					if next := row.table[b]; next != id {
						edge = &c.plan.edges[next]
						break
					}
				}
				if tail != nil && used > start {
					tail.event.End = c.pos - c.flow.start
					tail.right = false
				}
				if bounded {
					c.remaining -= used - start
				}
				if used == len(src) {
					break
				}
			}
		}
		c.state = edge.next
		if edge.take != 0 {
			s := &c.stream
			if s.active && s.field.Role == edge.take && s.field.RawEnd == c.pos && c.padding.n == 0 {
				if f := c.flow; f != nil && (f.group.List != nil || f.port.Properties != nil || f.field.series != nil) {
					f.put(b, c.pos, c.gap)
				}
				s.acceptByte(b)
				s.stats.RawBytes++
			} else {
				c.take(edge.take, b)
			}
		} else if edge.fastKind != edgeFastSlow {
			c.state = edge.fastNext
			c.flags = (c.flags &^ edge.fastForget) | edge.fastMark
			c.status |= edge.fastReport
			if edge.fastKind == edgeFastCommit {
				var cb byte
				if edge.fastLink {
					cb = b
				}
				c.commit(edge.fastRole, edge.fastLink, cb)
			}
			c.pos++
			used++
			if bounded && !c.done {
				c.remaining--
				if c.remaining == 0 {
					c.counted = false
					if c.after == 0 {
						c.end()
						c.done = true
					} else {
						c.resume, c.state = c.state, c.after
					}
					continue
				}
			}
			if !(c.envelope.open && c.resume == 0) && !c.done {
				nopLimit := len(src)
				if bounded {
					if rem := used + c.remaining - 1; rem < nopLimit {
						nopLimit = rem
					}
				}
				if used < nopLimit {
					startNop := used
					for used < nopLimit {
						ne := &c.plan.edges[c.plan.rows[c.state].table[src[used]]]
						if ne.fastKind != edgeFastNop {
							break
						}
						c.state = ne.fastNext
						c.flags = (c.flags &^ ne.fastForget) | ne.fastMark
						c.status |= ne.fastReport
						used++
					}
					if adv := used - startNop; adv != 0 {
						c.pos += adv
						if bounded {
							c.remaining -= adv
						}
					}
				}
			}
			continue
		} else if len(edge.ops) != 0 {
			c.run(edge.ops, b)
		}
		c.pos++
		used++
		if bounded && !c.done {
			c.remaining--
			if c.remaining == 0 {
				c.counted = false
				if c.after == 0 {
					c.end()
					c.done = true
				} else {
					c.resume, c.state = c.state, c.after
				}
			}
		}
	}
	if final && !c.done {
		if c.counted || c.resume != 0 {
			c.interrupted()
		} else {
			c.end()
		}
		c.done = true
	}
	return used, nil
}

func (c *MachineCursor) tryLexicalEntry(edge *machineEdge, rem []byte, bounded bool) int {
	maxScan := len(rem)
	if bounded {
		if c.remaining <= 1 {
			return 0
		}
		if c.remaining-1 < maxScan {
			maxScan = c.remaining - 1
		}
	}
	if maxScan < 1 {
		return 0
	}
	s := &c.stream
	if s.emitting() || s.sequence != nil || (int(edge.take) < len(c.plan.bindings) && c.plan.bindings[edge.take] != nil) {
		return 0
	}
	c.state = edge.next
	c.beginFraming(edge.take)
	f := c.flow
	if f != nil && f.group.List == nil && f.port.Properties == nil {
		f = nil
	}
	b0 := rem[0]
	loopID := edge.lexLoopID
	k, _ := s.lexicalSpan(rem[:maxScan], &c.plan.rows[c.state], loopID, c.plan.edges[loopID].lexPadID, b0, c.pos, f, c.gap)
	if k == 0 {
		if f != nil {
			f.put(b0, c.pos, c.gap)
		}
		s.acceptByte(b0)
		s.stats.RawBytes++
		k = 1
	}
	c.pos += k
	if k < maxScan && (!bounded || k+1 < c.remaining) {
		exitByte := rem[k]
		exitEdge := &c.plan.edges[c.plan.rows[c.state].table[exitByte]]
		if exitEdge.fastKind == edgeFastCommit && (exitEdge.fastRole == 0 || exitEdge.fastRole == edge.take) {
			c.state = exitEdge.fastNext
			c.flags = (c.flags &^ exitEdge.fastForget) | exitEdge.fastMark
			c.status |= exitEdge.fastReport
			var cb byte
			if exitEdge.fastLink {
				cb = exitByte
			}
			c.commit(exitEdge.fastRole, exitEdge.fastLink, cb)
			n := k + 1
			for n < maxScan {
				ne := &c.plan.edges[c.plan.rows[c.state].table[rem[n]]]
				if ne.fastKind != edgeFastNop {
					break
				}
				c.state = ne.fastNext
				c.flags = (c.flags &^ ne.fastForget) | ne.fastMark
				c.status |= ne.fastReport
				n++
			}
			c.pos += n - k
			return n
		}
	}
	return k
}

func (c *MachineCursor) end() {
	if c.extent.finish(c, false) {
		return
	}
	c.envelope.finish(c.plan.envelope.Role, 0)
	if c.delim.role != 0 {
		c.endDelimiter()
	}
	id := c.plan.rows[c.state].eof
	if id == 0 {
		c.interrupted()
		return
	}
	c.run(c.plan.edges[id].ops, 0)
	if c.nesting.depth != 0 || c.held.n != 0 {
		c.status |= Partial | c.plan.short
	}
	if c.stream.active {
		c.status |= Partial
	}
}

func (c *MachineCursor) interrupted() {
	if c.extent.finish(c, true) {
		return
	}
	c.envelope.finish(c.plan.envelope.Role, Partial|c.plan.short)
	if c.delim.role != 0 {
		c.flushDelimiter()
	}
	c.status |= Partial | c.plan.short
	if c.plan.short != 0 && c.stream.active {
		c.stream.field.Status |= Partial | c.plan.short
		c.emit(0)
	}
}

// Arbitrarily long homogeneous runs cost one slot. If a mixed suffix
// exceeds the lookahead budget, keep the observed bytes and explicitly
// invalidate the proof of a fully trimmed field.
type pendingPadding struct {
	runs [32]struct {
		value byte
		n     int
	}
	n int
}

func (c *MachineCursor) pad(role Role, b byte) {
	if !c.stream.active {
		c.begin(role)
	}
	if c.stream.field.Role != role {
		c.status |= Invalid | Recovered
		return
	}
	c.padding.push(b, &c.stream, c.flow, c.gap)
}
func (a *pendingPadding) push(b byte, s *GrammarStream, f *flowRuntime, gap bool) {
	a.pushTo(b, s, f, gap, nil, nil)
}
func (a *pendingPadding) pushTo(b byte, s *GrammarStream, f *flowRuntime, gap bool, t *TerminalActions, q *ListColumn) {
	if a.n > 0 && a.runs[a.n-1].value == b {
		a.runs[a.n-1].n++
		return
	}
	if a.n == len(a.runs) {
		s.field.Status |= Overflow
		a.drainTo(s, f, gap, t, q)
	}
	a.runs[a.n].value, a.runs[a.n].n = b, 1
	a.n++
}
func (a *pendingPadding) drain(s *GrammarStream, f *flowRuntime, gap bool) {
	a.drainTo(s, f, gap, nil, nil)
}
func (a *pendingPadding) drainTo(s *GrammarStream, f *flowRuntime, gap bool, t *TerminalActions, q *ListColumn) {
	for i := 0; i < a.n; i++ {
		x := &a.runs[i]
		for j := 0; j < x.n; j++ {
			if f != nil {
				f.put(x.value, s.field.RawEnd, gap)
			}
			if q != nil {
				q.advance(s, x.value)
			}
			s.acceptByte(x.value)
			if t != nil {
				t.step(x.value, s.terminalActive)
			}
		}
		s.stats.RawBytes += x.n
	}
	a.n = 0
}
func (c *MachineCursor) take(role Role, b byte) {
	s := &c.stream
	if !s.active {
		c.begin(role)
	} else if s.field.Role != role {
		c.status |= Invalid | Recovered
		c.emit(0)
		c.begin(role)
	}
	if c.padding.n != 0 {
		c.padding.drain(&c.stream, c.flow, c.gap)
	}
	if s.field.RawEnd != c.pos {
		c.gap = true
		s.field.RawEnd = c.pos
	}
	if c.flow != nil {
		c.flow.put(b, c.pos, c.gap)
	}
	s.acceptByte(b)
	s.stats.RawBytes++
}

func (c *MachineCursor) emit(role Role) { c.commit(role, false, 0) }
func (c *MachineCursor) commit(role Role, link bool, b byte) {
	c.commitAt(role, link, b, c.pos)
}
func (c *MachineCursor) commitAt(role Role, link bool, b byte, at int) {
	s := &c.stream
	if !s.active {
		if role == 0 {
			return
		}
		c.beginAt(role, at)
	} else if role != 0 && role != s.field.Role {
		c.status |= Invalid | Recovered
	}
	// The selector has already reduced the name. Submit the separator
	// to the list once. A selected key keeps its live stream and consumes
	// the separator as data as well. No key bytes are replayed.
	if flow := c.flow; link && flow != nil && flow.port.JoinMatched && !c.gap {
		flow.accept(b, at)
		e := &flow.pair.pair.event
		if e.NameMatch && e.Equal > e.Start && e.Equal == at-flow.start {
			flow.field.id.Joined = true
			s.field.Role = flow.port.Next
			if c.padding.n != 0 {
				c.padding.drain(s, nil, false)
			}
			s.acceptByte(b)
			s.stats.RawBytes++
			return
		}
	}
	c.padding.n = 0
	base := s.field.Status
	s.commitView()
	f := &s.field
	status := f.Status
	if int(f.Role) < len(c.plan.isolated) && c.plan.isolated[f.Role] && f.Derived.View != RawView {
		// An unbalanced local group inside a valid encoded literal belongs
		// to the sub-language. Do not lose its spelling-specific status.
		status = base | f.Derived.Transform | (f.Status &^ (Invalid | Recovered))
		f.Status = status
	}
	c.status |= status
	c.last = f.Raw.Classes
	if c.flow != nil {
		c.flow.field.keyEnd = -1
		if c.flow.port.ScopedBy != 0 {
			c.bindScopeKey(c.flow, c.gap)
		}
		c.status |= c.flow.commit(link, b, at, c.gap)
	}
	if s.stats.Fields > c.plan.limit {
		c.status |= Overflow
		c.dropped++
	} else if c.sink != nil {
		f.Scope = c.nesting.scope()
		f.Ordinal = s.stats.Fields - 1
		f.Discontinuous = c.gap
		c.sink(*f)
	}
	c.gap = false
}

func (c *MachineCursor) run(ops []instruction, b byte) {
	for i := range ops {
		o := &ops[i]
		if c.flags&o.require != o.require || c.flags&o.exclude != 0 || o.class != 0 && c.last&o.class == 0 {
			continue
		}
		switch o.kind {
		case opCountEvent:
			n := &c.progress.events[o.arg]
			if *n < int(^uint(0)>>1) {
				*n++
			} else {
				c.status |= Overflow
			}
		case opOpenExtent:
			c.extent.begin(c.pos+1, c.flags)
		case opEnvelope:
			c.envelope.begin(c.pos+1, &c.plan.envelope)
		case opRecover:
			// An explicit local recovery can close productions without
			// manufacturing a successful match or resetting the entire message.
			if c.stream.active {
				c.stream.rejectLocal()
				c.emit(0)
			}
			c.nesting.depth = 0
			c.nesting.skipped = 0
			if c.delim.local {
				c.nesting.depth = c.delim.floor
			}
			c.status |= Invalid | Recovered
		case opSaveToken:
			c.saveToken(b)
		case opSealToken:
			c.sealToken()
		case opDelimited:
			c.delimited(Role(o.arg), b)
		case opWithhold:
			c.withhold(b, false)
		case opDelay:
			c.withhold(b, true)
		case opResume:
			c.resolveTail(Role(o.arg), 0, 0)
		case opLinkHeld, opEndHeld:
			c.resolveLink(Role(o.arg), Role(o.arg>>16), o.kind == opEndHeld)
		case opSeparate:
			c.resolveTail(Role(o.arg), Role(o.arg>>16), int(o.arg>>32))
		case opPublish:
			c.publishPrefix(Role(o.arg))
		case opDropHeld:
			c.held.reset()
		case opPad:
			c.pad(Role(o.arg), b)
		case opTake:
			c.take(Role(o.arg), b)
		case opEmit:
			c.emit(Role(o.arg))
		case opLink:
			c.commit(Role(o.arg), true, b)
		case opProbe:
			c.last = 0
			if s := &c.stream; s.active {
				c.last = s.field.Raw.Classes | s.plan.lex.classify(s.raw.right|s.raw.suffix)
			}
		case opFlush:
			c.emit(0)
		case opMark:
			c.flags |= o.arg
		case opForget:
			c.flags &^= o.arg
		case opJump:
			c.state = o.to
		case opReportField:
			if c.flow != nil && c.stream.active {
				c.flow.field.id.Boundary |= GrammarStatus(o.arg)
			}
			c.status |= GrammarStatus(o.arg)
		case opReport:
			c.status |= GrammarStatus(o.arg)
		case opDigit:
			c.digit(int(o.arg), b)
		case opBound, opSegment:
			c.limit(o)
		case opEnter:
			c.enter(o)
		case opLeave:
			c.leave(o)
		case opStop:
			c.done = true
			return
		}
	}
}

func (c *MachineCursor) digit(base int, b byte) {
	if c.badNumber {
		return
	}
	d := int(b) - '0'
	if b >= 'a' && b <= 'f' {
		d = int(b) - 'a' + 10
	} else if b >= 'A' && b <= 'F' {
		d = int(b) - 'A' + 10
	} else if b > '9' {
		d = -1
	}
	if d < 0 || d >= base {
		c.status |= Invalid
		c.badNumber = true
		return
	}
	if c.number > (int(^uint(0)>>1)-d)/base {
		c.status |= Overflow | Invalid
		c.badNumber = true
		return
	}
	c.number = c.number*base + d
	c.haveNumber = true
}

func (c *MachineCursor) limit(o *instruction) {
	if c.counted || !c.haveNumber || c.badNumber {
		c.status |= Invalid | Partial
		c.done = true
		return
	}
	c.remaining, c.number, c.haveNumber = c.number, 0, false
	if c.resume != 0 {
		c.state, c.resume = c.resume, 0
	}
	if c.remaining > 0 {
		c.after, c.counted = o.to, true
		return
	}
	// Commit an empty last field at the logical boundary, leaving the
	// following physical byte to the enclosing state.
	c.pos++
	c.end()
	c.pos--
	if o.kind == opBound {
		c.done = true
	} else {
		c.state = o.zero
	}
}
