package ragel

// startString selects just one projection. A key's spelling is computed
// while the quote is open, but its member role commits only at a colon.
func (r *JSONContainerReader) startString(phase jsonPhase, direct bool) {
	r.phase, r.plainUTF, r.pendingUTF = phase, 0, 0
	spec := &r.p.spec
	r.key = r.state.WantsKey() || phase == jsonBare
	if phase == jsonQuotedBody {
		r.quotedState = 1
	}
	// In a damaged object an omitted comma can still be followed by a
	// complete member. Prepare its spelling before seeing the colon,
	// without granting it a valid transition or exporting its role.
	if spec.Records != JSONQuotedRecord && r.state.AfterValue() && r.event.Scope >= 0 && !r.event.Array {
		r.key = true
	}
	spelling := spec.TokenSpelling
	if r.key && spec.KeySpelling != nil {
		spelling = spec.KeySpelling
	}
	r.token.start(spelling)
	p, size, role := spec.Strings, spec.MaxStringBytes, r.p.components.String
	if r.key {
		p, size, role = spec.Keys, spec.MaxKeyBytes, r.p.components.Key
		r.memberHash = r.event.Path ^ jsonFNVOffset
	}
	r.beginField(role, r.pos)
	r.copied, r.deferredCopy = size != 0, false
	r.capacity = min(size, spec.Limits.DerivedBytes-r.summary.DerivedBytes)
	s := &r.str
	s.plan, s.wantMarks, s.done = p, spec.TextMarks, false
	s.word = textTransition{}
	if p.mapping != nil {
		r.spelling.start()
	}
	if r.key {
		s.key = jsonKeyProjection{recover: spec.RecoverKeys, hashing: spec.FoldedKeySeed != 0, hash: spec.FoldedKeySeed}
	}
	if direct && r.token.plan == nil && r.lex == nil && p.words == nil {
		// The contiguous readers replace all facts and marks before
		// any suspension or prefix handoff can expose partial state.
		s.facts.Start = r.pos
		return
	}
	// Destinations are installed only on the local copy in stringBytes.
	// Reset the observers that can survive a suspension or literal token.
	s.facts = JSONString{Start: r.pos, End: r.pos}
	s.decoder = jsonDecoder{}
	if !r.key {
		s.key = jsonKeyProjection{}
	}
	s.marks = JSONTextMarks{}
	s.history, s.quotePrefix = 0, false
	s.changed, s.alias = false, 0
	if p.words != nil && phase == jsonStringBody {
		s.word.q = 1
	}
	if n := p.names; n != nil {
		s.state, s.starts = 0, n.starts|n.anchored
	}
}

func (r *JSONContainerReader) continueString(b []byte, final bool, probe *jsonProbe) bool {
	if r.phase != jsonDecide {
		used := r.stringBytes(b, final, probe)
		r.pos += used
		if !r.str.done {
			return false
		}
		f := &r.str.facts
		if r.copied {
			r.summary.DerivedBytes += min(f.Bytes, r.capacity)
		}
		if !r.key && r.p.spec.BoundariesOnly {
			f.Tags = 0
		}
		if !f.Closed {
			if r.lex != nil {
				r.lex.rejectLocal()
			}
			r.broken(Invalid)
		}
		if f.Status&Invalid != 0 && !r.p.spec.Loose {
			r.invalid()
		}
		r.event.Status |= f.Status
		if r.str.plan.mapping != nil && r.spelling.Overflow {
			r.event.Status |= Overflow
		}
		r.event.End = r.pos
		if r.p.spec.Records == JSONQuotedRecord {
			return r.commitString(r.key)
		}
		r.phase = jsonDecide
		b = b[used:]
	}
	// Consume whitespace once. A physical newline can also be the
	// separator after a top-level string in a line-oriented stream.
	i := 0
	for i < len(b) && jsonSpace(b[i]) {
		if b[i] == '\r' || b[i] == '\n' {
			r.newline = true
		}
		i++
	}
	r.pos += i
	if i == len(b) && !final {
		return false
	}
	return r.commitString(i < len(b) && b[i] == ':')
}

func (r *JSONContainerReader) commitString(key bool) bool {
	expected := r.state.WantsKey()
	ok := true
	if key {
		r.event.Kind = JSONKey
		ok = r.state.Key()
		r.member = JSONSpan{r.str.facts.Start, r.str.facts.End}
	} else {
		if r.p.spec.KeySpelling != nil {
			// No colon. The speculative candidate is not a value fact.
			r.token.plan = nil
		}
		r.event.Kind = JSONStringValue
		ok = r.state.Value('v')
		r.member, r.expect = JSONSpan{}, false
	}
	if r.delimiters.active {
		r.delimiters.text(&r.event, expected, ok, r.str.facts.Closed)
	}
	if !ok && !r.p.spec.Loose {
		r.invalid()
	}
	r.endField(key && r.key && ok)
	return true
}

func (r *JSONContainerReader) stringBytes(b []byte, final bool, probe *jsonProbe) int {
	s := &r.str
	var dst []byte
	if r.copied {
		dst = r.buf[:r.capacity]
	}
	var path *uint64
	if r.key && r.p.spec.Paths {
		path = &r.memberHash
	}
	var v *JSONSpelling
	if s.plan.mapping != nil {
		v = &r.spelling
	}
	if r.token.plan == nil && r.phase == jsonStringBody && final && r.pos == s.facts.Start && r.lex == nil && s.word.q == 0 {
		// The fast contiguous reader carries its ASCII prefix state into
		// the very same decoder. No search for the end precedes this call.
		start := r.pos
		if r.key {
			s.plan.readKey(b, dst, v, path, s)
		} else {
			s.marks = s.plan.read(b, dst, r.p.spec.BoundariesOnly, v, &s.facts, s.wantMarks)
		}
		n := s.facts.End
		s.facts.Start, s.facts.End, s.done = start, start+n, true
		if s.facts.Closed {
			if r.copied && !s.facts.Escaped && !s.facts.RawNonASCII && s.facts.Status&Invalid == 0 {
				if n > r.capacity {
					s.facts.Status |= Overflow
				}
				if probe != nil && probe.deferCopy {
					r.deferredCopy = true
				} else {
					copy(dst, b[:n])
				}
			}
			n++
		}
		return n
	}
	var prefix int
	if r.token.plan == nil && r.phase == jsonStringBody && r.lex == nil {
		var handled bool
		prefix, handled = s.consumeRun(b, final, dst, v, path)
		if handled {
			return prefix
		}
		b = b[prefix:]
	}
	// Install the bounded destinations only for this call. There are no
	// internal self-references when a partially read cursor is moved.
	part := *s
	part.dest, part.spelling = dst, v
	var n int
	if r.phase == jsonStringBody {
		n = part.decodeField(b, final, r.lex, path, &r.token)
	} else {
		n = r.literalBytes(&part, b, final, path)
	}
	s.jsonStringProgress, s.decoder, s.done = part.jsonStringProgress, part.decoder, part.done
	return prefix + n
}

// Bare names are ASCII identifiers. Single-quoted strings are literal
// UTF-8, without a backslash dialect. A raw quote inside a literal is
// data, and an invalid continuation cannot reach the next token.
func (r *JSONContainerReader) literalBytes(s *JSONStringReader, b []byte, final bool, path *uint64) int {
	sink := jsonSink{text: &s.jsonStringState}
	i := 0
	quoted := r.phase == jsonQuotedBody || r.phase == jsonQuotedEnd
	var form *ASCIIClassifier
	if quoted {
		form = r.p.quotedForm(r.key)
	}
	for ; i < len(b); i++ {
		c := b[i]
		if quoted && (r.phase == jsonQuotedEnd || c == '\\' || c == '"' || c < 0x20) {
			break
		}
		if r.phase == jsonBare {
			if !jsonBareStart(c) && c-'0' > 9 {
				break
			}
		} else {
			if !quoted && c == '\'' {
				break
			}
			if c < 32 && s.wantMarks {
				s.marks.RawC0 |= uint32(1) << c
			}
			if c == '\\' || c < 0x20 {
				s.facts.Status |= Invalid
			}
			r.plainUTF = (r.plainUTF<<8 | uint32(c)) & 0xffffff
			if !quoted && (r.plainUTF == 0xe280a8 || r.plainUTF == 0xe280a9) {
				s.facts.Status |= Invalid
			}
			if c >= 128 || s.decoder.remaining != 0 {
				if quoted && s.decoder.remaining == 0 {
					r.pendingUTF = s.facts.End + i
				}
				s.decoder.rawUTF(sink, c)
				if quoted {
					if s.facts.Status&Invalid != 0 {
						break
					}
					if s.decoder.remaining == 0 {
						r.pendingUTF = 0
					}
				}
				if c >= 128 {
					s.facts.RawNonASCII = true
				}
				if c >= 0xc4 {
					s.facts.Wide = true
				}
			}
		}
		if r.token.plan != nil {
			r.token.step(c)
		}
		if path != nil {
			*path = (*path ^ uint64(c)) * jsonFNVPrime
		}
		if r.lex != nil {
			r.lex.acceptByte(c)
		}
		if form != nil && r.quotedState != 0 {
			r.quotedState = form.next[r.quotedState][c]
		}
		s.facts.Tags |= uint16(s.plan.raw[c])
		if r.phase == jsonSingleBody && s.key.recover && (c == '\\' || s.decoder.n != 0) {
			if s.decoder.n == 1 && s.facts.Bytes < len(s.dest) {
				s.key.changed = true
			}
			s.facts.Escaped = true
			s.decoder.step(sink, c, s.facts.End+i)
			continue
		}
		if c < 128 && s.spelling != nil {
			s.symbol(rune(c))
		}
		s.output(c)
	}
	s.facts.End += i
	if i == len(b) && !final {
		return i
	}
	if quoted && r.phase == jsonQuotedBody && i < len(b) && b[i] == '\\' {
		r.phase = jsonQuotedEnd
		i++
		if i == len(b) && !final {
			return i
		}
	}
	s.decoder.close(sink, s.facts.End)
	s.facts.Closed = r.phase == jsonBare || i < len(b)
	if quoted {
		s.facts.Closed = r.phase == jsonQuotedEnd && i < len(b) && b[i] == '"'
		if s.facts.Closed {
			i++
		}
	}
	if !s.facts.Closed {
		s.facts.Status |= Invalid
	}
	s.commit()
	s.finishSpelling(s.spelling)
	s.done = true
	if r.phase == jsonSingleBody && i < len(b) {
		i++
	}
	return i
}

// QuotedPrefixEnd is the end of the validated wire prefix for the last
// string in JSONQuotedRecord. When a UTF-8 sequence is interrupted the
// enclosing decoder must resume at its lead byte, including across chunks.
// Text().End still describes the consumed content, even on failure.
func (r *JSONContainerReader) QuotedPrefixEnd() int {
	if r.pendingUTF != 0 {
		return r.pendingUTF
	}
	return r.str.facts.End
}
