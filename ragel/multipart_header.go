package ragel

// A logical header can outlive a physical line. The first line is
// projected directly. A possible continuation cannot be committed until
// its trimmed length fits the fold budget. Only this bounded suffix is
// held for that decision. Large, unfolded values remain span-only.
type multipartHeaderState struct {
	nestedProperty
	field                        multipartFieldPlan
	params                       MIMEReader
	media, mediaTail             MediaReader
	token                        [32]byte
	open, started, mediaPad      bool
	logicalEnd, wireEnd, next    int
	folded, continuation         bool
	firstEnd, contStart, contEnd int
	fold, cont                   [MaxMultipartFold]byte
	unfolded                     *[MaxMultipartFold]byte
	origin                       [MaxMultipartFold + 1]int
}

func (h *multipartHeaderState) start(pos int) {
	h.nestedProperty.begin(pos)
	h.open = true
	h.field = multipartFieldPlan{}
	h.logicalEnd, h.wireEnd, h.next = pos, pos, pos
	h.started, h.folded, h.continuation, h.mediaPad = false, false, false, false
	h.firstEnd = 0
}

func (h *multipartHeaderState) selectField(p *MultipartPlan) {
	if h.Valid && h.ID != 0 {
		h.field = p.fields[h.ID]
	}
}

func (h *multipartHeaderState) raw(pos int) int {
	if !h.folded || pos <= h.firstEnd {
		return pos
	}
	return h.origin[pos-h.Start]
}

func (h *multipartHeaderState) source(start, end int) (GrammarSpan, []byte) {
	s := GrammarSpan{RawStart: h.raw(start), RawEnd: h.raw(end), Start: start - h.Start, End: end - h.Start}
	if h.folded && end > h.firstEnd {
		// A callback can outlive its caller from the compiler's perspective.
		// Expose only the requested folded bytes, never the whole parser.
		if h.unfolded == nil {
			h.unfolded = new([MaxMultipartFold]byte)
		}
		view := h.unfolded[s.Start:s.End:s.End]
		copy(view, h.fold[s.Start:s.End])
		return s, view
	}
	return s, nil
}

func (h *multipartHeaderState) emitParameter(scope MultipartScope, sink *MultipartSink, e MIMEParameter) {
	if sink.Parameter == nil {
		return
	}
	e.Status |= h.Status & Pending
	value, b := h.source(e.ValueStart, e.ValueEnd)
	e.Start, e.End = h.raw(e.Start), h.raw(e.End)
	e.NameStart, e.NameEnd = h.raw(e.NameStart), h.raw(e.NameEnd)
	e.Equal = h.raw(e.Equal)
	e.ValueStart, e.ValueEnd = value.RawStart, value.RawEnd
	sink.Parameter(MultipartParameter{MultipartScope: scope, MIMEParameter: e, HeaderStart: h.Start, HeaderID: h.ID, Value: value, Unfolded: b})
}

func (h *multipartHeaderState) startValue(pos int) {
	h.started = true
	if h.field.params != nil {
		_ = h.params.Reset(h.field.params, pos)
	}
	if h.field.media != nil {
		_ = h.media.Reset(h.field.media, pos, nil)
	}
}

func (h *multipartHeaderState) put(p *MultipartPlan, scope MultipartScope, sink *MultipartSink, c byte, wireNext int) {
	pos := h.logicalEnd
	h.logicalEnd++
	if h.folded {
		h.origin[pos-h.Start+1] = wireNext
	}
	space := p.headers.trim[c]
	value := h.Delimiter >= 0
	h.nestedProperty.put(p.headers, pos, c, space)
	if !value {
		if h.Delimiter >= 0 {
			h.selectField(p)
		}
		return
	}
	if i := pos - h.Start; i < p.maxFold {
		h.fold[i] = c
	}
	if !h.started {
		if space {
			return
		}
		h.startValue(pos)
	}
	if h.field.params != nil {
		var e MIMEParameter
		if h.params.step(c, &e) {
			h.emitParameter(scope, sink, e)
		}
	}
	if h.field.media != nil {
		// MediaWhole is anchored on the trimmed field. A run of OWS
		// may turn out to be internal, so checkpoint just its start.
		if space && !h.mediaPad {
			h.mediaTail = h.media
		}
		h.mediaPad = space
		h.media.consume([]byte{c}, nil)
	}
	if h.field.tokens != nil {
		if i := pos - h.ValueStart; i < len(h.token)-1 {
			h.token[i] = c
		}
	}
}

func (h *multipartHeaderState) addContinuation(p *MultipartPlan, pos int, c byte) {
	if h.contStart == pos && p.headers.trim[c] {
		h.contStart, h.contEnd = pos+1, pos+1
		return
	}
	if i := pos - h.contStart; i < len(h.cont) {
		h.cont[i] = c
	}
	if !p.headers.trim[c] {
		h.contEnd = pos + 1
	}
}

func (h *multipartHeaderState) endLine(p *MultipartPlan, scope MultipartScope, sink *MultipartSink, end, next int) {
	h.wireEnd, h.next = end, next
	if !h.continuation {
		return
	}
	h.continuation = false
	n := h.contEnd - h.contStart
	if n >= p.maxFold || h.logicalEnd-h.Start >= p.maxFold-n {
		h.Status |= Overflow
		return
	}
	h.put(p, scope, sink, ' ', h.contStart)
	for i, c := range h.cont[:n] {
		h.put(p, scope, sink, c, h.contStart+i+1)
	}
}

func (h *multipartHeaderState) commit(scope MultipartScope, sink *MultipartSink) GrammarStatus {
	h.open = false
	ev := MultipartHeader{MultipartScope: scope, PropertyEvent: h.nestedProperty.finish(h.logicalEnd, h.next), Folded: h.folded}
	ev.End = h.wireEnd
	ev.Terminated = h.next > h.wireEnd
	if !ev.Terminated {
		ev.Status |= Partial
	}
	if h.folded {
		ev.NameStart, ev.NameEnd = h.raw(ev.NameStart), h.raw(ev.NameEnd)
		if ev.Delimiter >= 0 {
			ev.Delimiter = h.raw(ev.Delimiter)
		}
	}
	ev.Value, ev.Unfolded = h.source(ev.ValueStart, ev.ValueEnd)
	ev.ValueStart, ev.ValueEnd = ev.Value.RawStart, ev.Value.RawEnd
	if !h.started {
		h.startValue(h.ValueStart)
	}
	if h.field.params != nil {
		// The header owns outer OWS even for an unfinished value.
		r := &h.params
		r.facts.End = h.ValueEnd
		r.param.ValueStart = min(r.param.ValueStart, h.ValueEnd)
		r.param.ValueEnd = min(r.param.ValueEnd, h.ValueEnd)
		var e MIMEParameter
		if r.finish(&e) {
			h.emitParameter(scope, sink, e)
		}
		ev.Parameters = r.Facts()
		f := &ev.Parameters
		f.Start, f.End = h.raw(f.Start), h.raw(f.End)
		f.EssenceStart, f.EssenceEnd = h.raw(f.EssenceStart), h.raw(f.EssenceEnd)
		ev.Status |= f.Status
	}
	if h.field.media != nil {
		if h.mediaPad {
			h.media = h.mediaTail
		}
		h.media.finish(&ev.Media)
		f := &ev.Media
		f.Start, f.End = h.raw(f.Start), h.raw(f.End)
		f.EssenceStart, f.EssenceEnd = h.raw(f.EssenceStart), h.raw(f.EssenceEnd)
		f.SubtypeStart = h.raw(f.SubtypeStart)
	}
	if h.field.tokens != nil {
		if n := h.ValueEnd - h.ValueStart; n > 0 && n < len(h.token) {
			h.token[n] = 0
			ev.Token, _ = h.field.tokens.Prefix(h.token[:n+1])
		}
	}
	if sink.Header != nil {
		sink.Header(ev)
	}
	return ev.Status
}
