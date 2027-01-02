package ragel

import "bytes"

// MultipartReader has one physical line cursor. An optional second
// declared boundary shares it, including the fast path over opaque body
// runs. A view only starts its own field grammar when its boundary opens.
type MultipartReader struct {
	bindings            *LineBindingReader
	plan                *MultipartPlan
	primary             multipartLane
	alternate           *multipartLane
	pos, line, previous int
	cr, done            bool
	first               [1024]byte
	probe               [32]byte
	probeLen            int
}

// A tentative LF separator saves only committed metadata. The cursor
// continues the same field machine until an unambiguous end of headers
// or the next boundary. Neither interpretation needs to reread a body.
type multipartSeparator struct {
	body  int
	facts MultipartFacts
	part  MultipartPart
}

type multipartLane struct {
	lf                       multipartSeparator
	facts                    MultipartFacts
	part                     MultipartPart
	head                     multipartHeaderState
	boundary                 [MaxMultipartBoundary + 2]byte
	prefix                   [MaxMultipartBoundary + 4]byte
	length, delivered        int
	dashes                   uint8
	candidate, inHead, admit bool
}

// Reset copies only the bounded delimiter spellings (without "--").
// A nil or empty alternate disables that view. Missing or oversized
// primary boundaries are visible on the wire status, allowing local
// recovery if selected. A new message clears all field and view state.
func (r *MultipartReader) Reset(p *MultipartPlan, base int, boundary, alternate []byte) error {
	if p == nil {
		return errGrammarLifecycle
	}
	if base < 0 {
		return errGrammarOffset
	}
	if p.bindings != nil {
		if r.bindings == nil {
			r.bindings = new(LineBindingReader)
		}
		if err := r.bindings.Reset(p.bindings, base); err != nil {
			return err
		}
	} else if r.bindings != nil {
		r.bindings.erase()
	}
	r.plan = p
	r.pos, r.line, r.previous = base, base, base
	r.cr, r.done, r.probeLen = false, false, 0
	r.primary.reset(p, base, 0, boundary)
	if len(alternate) > 0 {
		if r.alternate == nil {
			r.alternate = new(multipartLane)
		}
		r.alternate.reset(p, base, 1, alternate)
	} else {
		r.alternate = nil
	}
	return nil
}

func (l *multipartLane) reset(p *MultipartPlan, base, view int, boundary []byte) {
	l.lf = multipartSeparator{}
	l.facts = MultipartFacts{Start: base, End: base}
	l.part = MultipartPart{MultipartScope: MultipartScope{View: view}}
	l.inHead, l.admit = false, false
	l.head = multipartHeaderState{unfolded: l.head.unfolded}
	l.candidate, l.dashes, l.length = false, 0, 0
	if len(boundary) == 0 || len(boundary) > p.maxBoundary {
		l.facts.Status = Invalid
		if len(boundary) > p.maxBoundary {
			l.facts.Status |= Overflow
		}
		return
	}
	l.boundary[0], l.boundary[1] = '-', '-'
	l.length = 2 + copy(l.boundary[2:], boundary)
	l.candidate = true
}

// Facts returns a snapshot for the primary view.
func (r *MultipartReader) Facts() MultipartFacts { return r.snapshot(&r.primary) }
func (r *MultipartReader) Status() GrammarStatus { return r.Facts().Status }
func (r *MultipartReader) Done() bool            { return r.done }

// Alternate returns the independent status of the optional second view.
func (r *MultipartReader) Alternate() (MultipartFacts, bool) {
	if r.alternate == nil {
		return MultipartFacts{}, false
	}
	return r.snapshot(r.alternate), true
}

func (r *MultipartReader) snapshot(l *multipartLane) MultipartFacts {
	f := l.facts
	if l.lf.body != 0 {
		f = l.lf.facts
		f.Status |= Pending
	}
	f.End = r.pos
	if r.plan != nil && !r.done && !f.Closed {
		f.Status |= Partial
		if r.cr || l.candidate && r.line < r.pos || l.head.open || l.inHead || r.probeLen != 0 && l == &r.primary {
			f.Status |= Pending
		}
	}
	return f
}

// Bindings returns the optional physical line summary for this message.
// A disabled subscription cannot return the preceding message's facts.
func (r *MultipartReader) Bindings() (LineBindingFacts, bool) {
	if r.plan == nil || r.plan.bindings == nil {
		return LineBindingFacts{}, false
	}
	return r.bindings.Facts(), true
}

// Feed consumes an arbitrary fragment including any epilogue. Use the
// same sink throughout a message. An empty final fragment is permitted.
// Offsets are checked before any event or state change.
func (r *MultipartReader) Feed(src []byte, final bool, sink MultipartSink) error {
	if r.plan == nil || r.done {
		return errGrammarLifecycle
	}
	if len(src) > int(^uint(0)>>1)-r.pos {
		return errGrammarOffset
	}
	bound := r.plan.bindings != nil
	for len(src) > 0 {
		if r.primary.facts.Closed && (r.alternate == nil || r.alternate.facts.Closed) {
			if bound {
				if err := r.bindings.Feed(src, false, sink.Binding); err != nil {
					return err
				}
			}
			r.pos += len(src)
			break
		}
		// Only a physical line beginning can start a boundary. After a
		// mismatch, skip the rest of an opaque line once for both views.
		if !bound && !r.primary.busy() && (r.alternate == nil || !r.alternate.busy()) &&
			(!r.plan.recoverOpening || r.line != r.primary.facts.Start && r.probeLen == 0) {
			n := bytes.IndexByte(src, '\n')
			if n < 0 {
				n = len(src)
			}
			if n > 0 {
				r.cr = src[n-1] == '\r'
				r.pos += n
				src = src[n:]
				if len(src) == 0 {
					break
				}
			}
		}
		c := src[0]
		if bound {
			r.bindings.push(c, sink.Binding)
		}
		src = src[1:]
		pos := r.pos
		r.pos++
		if c == '\n' {
			if r.cr {
				pos--
			}
			r.endLine(pos, r.pos, &sink)
			r.cr = false
			continue
		}
		if r.cr {
			r.byteAt(pos-1, '\r', &sink)
		}
		r.cr = c == '\r'
		if !r.cr {
			r.byteAt(pos, c, &sink)
		}
	}
	if final {
		if r.cr {
			r.byteAt(r.pos-1, '\r', &sink)
			r.cr = false
		}
		if r.line < r.pos {
			r.endLine(r.pos, r.pos, &sink)
		}
		if bound {
			r.bindings.finish(sink.Binding)
		}
		r.primary.finish(r.pos, &sink)
		if r.alternate != nil {
			r.alternate.finish(r.pos, &sink)
		}
		r.done = true
	} else if sink.Data != nil {
		end := r.pos
		if r.cr {
			end--
		}
		r.primary.flush(end, r.previous, &sink)
		if r.alternate != nil {
			r.alternate.flush(end, r.previous, &sink)
		}
	}
	return nil
}

func (l *multipartLane) busy() bool {
	return !l.facts.Closed && (l.inHead || l.candidate)
}

func (r *MultipartReader) byteAt(pos int, c byte, sink *MultipartSink) {
	l := &r.primary
	if r.plan.recoverOpening && !l.facts.Opened {
		if i := pos - l.facts.Start; r.line == l.facts.Start && i < len(r.first) {
			r.first[i] = c
		} else if r.probeLen != 0 {
			r.openingHeader(pos, c, sink)
			if l.facts.Opened {
				if r.alternate != nil {
					r.alternate.byteAt(r.plan, r.line, pos, c, sink)
				}
				return
			}
		}
	}
	l.byteAt(r.plan, r.line, pos, c, sink)
	if r.alternate != nil {
		r.alternate.byteAt(r.plan, r.line, pos, c, sink)
	}
}

func (r *MultipartReader) endLine(end, next int, sink *MultipartSink) {
	l := &r.primary
	l.endLine(r.plan, r.previous, r.line, end, next, sink)
	if r.alternate != nil {
		r.alternate.endLine(r.plan, r.previous, r.line, end, next, sink)
	}
	r.probeLen = 0
	if r.plan.recoverOpening && !l.facts.Opened && r.line == l.facts.Start && next-r.line < len(r.first) {
		first := bytes.TrimRight(r.first[:end-r.line], "\r \t")
		switch {
		case l.length != 0 && len(first) > l.length && bytes.HasSuffix(first, l.boundary[:l.length]):
			r.probeLen = -1 // Keep the declared delimiter.
		case len(first) >= 3 && len(first) <= r.plan.maxBoundary+2 && first[0] == '-' && first[1] == '-':
			r.probeLen = len(first)
		}
	}
	r.previous, r.line = end, next
}

// A bounded lookahead accepts a real, unpadded declared field name.
// Seed the first header from that same match without reparsing its key.
func (r *MultipartReader) openingHeader(pos int, c byte, sink *MultipartSink) {
	i := pos - r.line
	l := &r.primary
	if i >= len(r.probe) || pos-l.facts.Start >= len(r.first) {
		r.probeLen = 0
		return
	}
	r.probe[i] = c
	if c != ':' {
		return
	}
	n := r.probeLen
	r.probeLen = 0
	id, _ := r.plan.headers.Prefix(r.probe[:i+1])
	if id == 0 {
		return
	}
	if n > 0 {
		l.length = copy(l.boundary[:], r.first[:n])
	}
	l.facts.Status |= Invalid | Recovered
	l.facts.RecoveredOpening = true
	l.open(r.plan, l.facts.Start, r.line, sink)
	l.candidate = false
	if !l.admit {
		return
	}
	h := &l.head
	h.start(r.line)
	h.PropertyIdentity = r.plan.headers.fields[id].PropertyIdentity
	h.Valid, h.Delimiter, h.NameEnd = true, pos, pos
	h.ValueStart, h.ValueEnd, h.logicalEnd = pos+1, pos+1, pos+1
	h.selectField(r.plan)
}

// A boundary is anchored at a physical line start. Once a candidate
// fails, no later substring of the same line can revive it.
func (l *multipartLane) matches(i int, c byte) bool {
	if i < l.length {
		return c == l.boundary[i]
	}
	if i == l.length && c == '-' {
		l.dashes = 1
		return true
	}
	if l.dashes == 1 {
		if c != '-' {
			return false
		}
		l.dashes = 2
		return true
	}
	return (c == ' ' || c == '\t')
}

func (l *multipartLane) byteAt(p *MultipartPlan, line, pos int, c byte, sink *MultipartSink) {
	if l.facts.Closed {
		return
	}
	if l.candidate {
		i := pos - line
		if l.matches(i, c) {
			if l.inHead && i < len(l.prefix) {
				l.prefix[i] = c
			}
			return
		}
		l.candidate = false
		if l.inHead {
			l.releasePrefix(p, line, i, sink)
		}
	}
	if l.inHead {
		l.headerByte(p, line, pos, c, sink)
	}
}

func (l *multipartLane) releasePrefix(p *MultipartPlan, line, n int, sink *MultipartSink) {
	for i, c := range l.prefix[:min(n, len(l.prefix))] {
		l.headerByte(p, line, line+i, c, sink)
	}
	if n > len(l.prefix) {
		// Only trailing padding can exceed the lookahead. It cannot
		// change a name into a valid token or a body into a delimiter.
		l.head.Status |= Overflow | Invalid | Recovered
		l.head.bad = true
		l.head.logicalEnd = line + n
	}
}

func (l *multipartLane) endLine(p *MultipartPlan, previous, line, end, next int, sink *MultipartSink) {
	if l.facts.Closed {
		return
	}
	last := l.dashes == 2
	match := l.candidate && end-line >= l.length && l.dashes != 1 && (next > end || last)
	if match {
		if l.facts.Opened {
			l.closePart(max(previous, l.part.Start), line, next, last, false, sink)
		}
		if last {
			if !l.facts.Opened {
				l.facts.Opened, l.facts.First = true, line
			}
			l.facts.Closed, l.facts.CloseEnd = true, next
		} else {
			l.open(p, line, next, sink)
		}
	} else if l.inHead {
		if l.candidate {
			l.releasePrefix(p, line, end-line, sink)
		}
		if line == end {
			l.blankLine(p, previous, line, next, sink)
		} else if l.head.open {
			l.head.endLine(p, l.part.MultipartScope, sink, end, next)
		}
	}
	l.candidate, l.dashes = l.length != 0, 0
}

func (l *multipartLane) blankLine(p *MultipartPlan, previous, line, next int, sink *MultipartSink) {
	l.commitHeader(sink)
	if p.recordSeparators {
		if line == l.part.Start {
			return
		}
		if next-line == 1 && l.lf.body == 0 {
			l.lf = multipartSeparator{body: next, part: l.part, facts: l.facts}
		}
		if next-line != 2 || line-previous != 2 {
			l.part.RecoveredSeparator = true
			l.part.Status |= Invalid | Recovered
			return
		}
	}
	l.part.HasBody, l.part.BodyStart, l.delivered = true, next, next
	l.inHead = false
}

func (l *multipartLane) open(p *MultipartPlan, line, next int, sink *MultipartSink) {
	if !l.facts.Opened {
		l.facts.Opened, l.facts.First = true, line
	}
	l.part = MultipartPart{MultipartScope: MultipartScope{View: l.part.View, Part: l.facts.Parts}, Start: next, BodyStart: next, HasBody: p.headers == nil}
	l.admit = l.facts.Parts < p.maxParts && (sink.Admit == nil || sink.Admit(l.part.MultipartScope))
	l.inHead = l.admit && p.headers != nil
	l.head.open = false
	l.delivered = next
}

func (l *multipartLane) headerByte(p *MultipartPlan, line, pos int, c byte, sink *MultipartSink) {
	h := &l.head
	if line == pos {
		if h.open && (c == ' ' || c == '\t') {
			if !h.folded {
				h.firstEnd = h.logicalEnd
			}
			h.folded, h.continuation = true, true
			h.Status |= Invalid | Recovered
			h.contStart, h.contEnd = pos, pos
		} else {
			l.commitHeader(sink)
			if l.part.Headers >= p.maxHeaders {
				l.facts.HeadersLimited = true
				l.facts.Status |= Overflow
				l.part.Status |= Overflow
				return
			}
			h.start(pos)
			if l.lf.body != 0 {
				h.Status |= Pending
			}
		}
	}
	if !h.open {
		return
	}
	if h.continuation {
		h.addContinuation(p, pos, c)
		return
	}
	h.put(p, l.part.MultipartScope, sink, c, pos+1)
}

func (l *multipartLane) commitHeader(sink *MultipartSink) {
	if !l.head.open {
		return
	}
	status := l.head.commit(l.part.MultipartScope, sink) &^ Pending
	l.part.Status |= status
	l.facts.Status |= status
	l.part.Headers++
	l.facts.Headers++
}

func (l *multipartLane) flush(end, previous int, sink *MultipartSink) {
	if l.candidate {
		end = previous
	}
	l.data(end, sink)
}

func (l *multipartLane) data(end int, sink *MultipartSink) {
	if !l.admit || l.facts.Closed || !l.part.HasBody || l.delivered >= end {
		return
	}
	if sink.Data != nil {
		start := l.part.BodyStart
		sink.Data(l.part.MultipartScope, GrammarSpan{RawStart: l.delivered, RawEnd: end, Start: l.delivered - start, End: end - start})
	}
	l.delivered = end
}

func (l *multipartLane) closePart(end, line, next int, last, truncated bool, sink *MultipartSink) {
	if saved := &l.lf; saved.body != 0 {
		if !l.part.HasBody || l.part.BodyStart > end {
			// Complete a tentative parent before the part rejects its
			// pending events. A parameter may already have been delivered.
			l.commitHeader(sink)
			l.part, l.facts = saved.part, saved.facts
			l.part.HasBody, l.part.BodyStart, l.delivered = true, saved.body, saved.body
		} else {
			l.part.AcceptPending = true
		}
		saved.body = 0
	}
	l.facts.Parts++
	if !l.admit {
		l.facts.Status |= Overflow
		l.facts.PartsLimited = true
		return
	}
	l.commitHeader(sink)
	part := &l.part
	part.End, part.BoundaryStart, part.Next = end, line, next
	part.Closed, part.Truncated = last, truncated
	if !part.HasBody || part.BodyStart > end {
		part.BodyStart, part.HasBody = end, false
		part.Status |= Invalid
		if !truncated {
			part.Status |= Recovered
		}
	}
	if truncated {
		part.Status |= Partial | Invalid
	}
	l.data(end, sink)
	l.facts.Status |= part.Status
	if sink.Part != nil {
		sink.Part(*part)
	}
}

func (l *multipartLane) finish(end int, sink *MultipartSink) {
	if l.facts.Closed {
		return
	}
	l.facts.Status |= Partial | Invalid
	if l.facts.Opened && l.part.Start < end {
		l.closePart(end, end, end, false, true, sink)
	}
}
