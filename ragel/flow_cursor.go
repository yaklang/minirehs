package ragel

// FlowCursor belongs to one message at a time. It never retains a source
// slice. Call Reset for the next request, response or standalone field.
type FlowCursor struct {
	cookies       cookieFlow
	http          flowHTTPStream
	plan          *FlowPlan
	sink          FlowSink
	kind          FlowKind
	f             flowField
	stats         FlowStats
	status        GrammarStatus
	pos           int
	pair          flowPair
	unbound       httpAtoms
	done, feeding bool
}

func (r *FlowCursor) Reset(p *FlowPlan, kind FlowKind, base int, sink FlowSink) error {
	if r.feeding || p == nil || p.grammar == nil || kind >= flowKinds {
		return errGrammarLifecycle
	}
	if (kind == FlowRequest && p.request.Plan == nil) || (kind == FlowResponse && p.response.Plan == nil) {
		return errGrammarLifecycle
	}
	if base < 0 {
		return errGrammarOffset
	}
	r.plan, r.kind, r.pos, r.sink = p, kind, base, sink
	r.stats, r.status, r.done = FlowStats{}, 0, false
	r.f.reset(p.grammar)
	cookieSpec := p.cookies
	if kind != FlowRequest && kind != FlowCookie {
		cookieSpec = FlowCookies{}
	}
	r.cookies.reset(cookieSpec)
	r.pair = flowPair{}
	r.unbound = httpAtoms{}
	switch kind {
	case FlowRequest, FlowResponse:
		return r.resetHTTP(base)
	case FlowPayload:
		r.open(FlowContent, 0, base)
	case FlowCookie:
		r.pair.reset(FlowCookieName, FlowCookieValue, ';', true)
	case FlowQuery:
		r.pair.reset(FlowQueryName, FlowQueryValue, '&', false)
	case FlowForm:
		r.pair.reset(FlowFormName, FlowFormValue, '&', false)
	}
	return nil
}

// ObserveGrammar selects lexical and structural witnesses before the
// first byte. An identity prefix emits one physical witness. A consumer
// can bind its method once when allocating a worker.
func (r *FlowCursor) ObserveGrammar(fn func(GrammarEvent)) error {
	if r.plan == nil || r.feeding || r.done || r.stats.WireBytes != 0 {
		return errGrammarLifecycle
	}
	r.f.stream.observe = fn
	return nil
}

func (r *FlowCursor) Stats() FlowStats {
	a, g := r.stats, &r.f.stream.stats
	a.Events, a.Dropped, a.Recoveries = g.Events, g.Dropped, g.Recoveries
	return a
}

func (r *FlowCursor) Status() GrammarStatus {
	state := r.status
	if r.kind == FlowRequest || r.kind == FlowResponse {
		state |= r.http.reader.Status()
	}
	if !r.done {
		state |= Partial
		if r.f.stream.active {
			state |= r.f.stream.Status()
		}
		if r.pair.pending != 0 {
			state |= Pending
		}
	}
	return state
}

func (r *FlowCursor) open(part FlowPart, parent, at int) {
	if r.stats.Fields >= r.plan.maxFields {
		r.status |= Overflow
		return
	}
	r.f.open(r.plan, part, r.stats.Fields, parent, at)
	r.f.id.Input = r.kind
	if r.kind == FlowRequest || r.kind == FlowResponse {
		r.f.id.Header = r.http.key
		if part == FlowHeaderValue && r.http.dir.Values != nil {
			r.f.raw.exact = r.http.dir.Values.byID[r.http.key.ID]
		}
	}
}

func (r *FlowCursor) close(status GrammarStatus) {
	if r.f.stream.active {
		r.f.stream.field.Status |= status
		r.status |= r.f.close(r.sink, &r.stats)
	}
}

// Feed accepts arbitrary chunk boundaries. A failed field never pauses
// unrelated fields. Lifecycle and offset errors consume no input.
func (r *FlowCursor) Feed(src []byte, final bool) (int, error) {
	if r.plan == nil || r.done || r.feeding {
		return 0, errGrammarLifecycle
	}
	if len(src) > startUnset-r.pos {
		return 0, errGrammarOffset
	}
	r.feeding = true
	if r.kind == FlowRequest || r.kind == FlowResponse {
		n, err := r.feedHTTP(src, final)
		r.feeding = false
		return n, err
	}
	pos := r.pos
	if r.kind == FlowPayload {
		for i, c := range src {
			r.f.put(c, pos+i)
		}
		if final {
			r.close(0)
		}
	} else {
		for i, c := range src {
			r.pair.step(r, c, pos+i)
		}
		if final {
			r.pair.end(r)
		}
	}
	r.pos += len(src)
	r.stats.WireBytes += len(src)
	r.done = final
	if final && r.cookies.names.space != nil {
		r.cookies.release()
	}
	r.feeding = false
	return len(src), nil
}

// A pending separator run stores only framing bytes. It is not part of a
// lexical projection until a later non-space establishes it as content.
// Equal bytes share a run regardless of length. If all runs are occupied,
// flush the earlier ones once, keep lexing forward, and flag an ambiguous
// final trim if the pending whitespace really was the trailing delimiter.
type flowPair struct {
	key, value                       FlowPart
	separator                        byte
	trim, active, inValue, uncertain bool
	cookie, after                    bool
	parent                           int
	pending, start                   int
	spaces                           [8]byte
	runs                             [8]int
}

func (p *flowPair) reset(key, value FlowPart, separator byte, trim bool) {
	p.key, p.value, p.separator, p.trim = key, value, separator, trim
	p.active, p.inValue, p.uncertain = false, false, false
	p.pending, p.parent = 0, 0
	p.after, p.cookie = false, false
}

func (p *flowPair) space(r *FlowCursor, b byte, pos int) {
	if p.pending != 0 && p.spaces[p.pending-1] == b {
		p.runs[p.pending-1]++
		return
	}
	if p.pending == len(p.runs) {
		p.flush(r)
		p.uncertain = true
	}
	if p.pending == 0 {
		p.start = pos
	}
	p.spaces[p.pending], p.runs[p.pending] = b, 1
	p.pending++
}

func (p *flowPair) flush(r *FlowCursor) {
	at := p.start
	for i := 0; i < p.pending; i++ {
		for count := p.runs[i]; count > 0; count-- {
			if p.cookie {
				r.cookies.accept(p.spaces[i], at)
			}
			r.f.put(p.spaces[i], at)
			at++
		}
	}
	p.pending = 0
}

func (p *flowPair) step(r *FlowCursor, b byte, pos int) {
	if b == p.separator {
		p.finishPart(r, true)
		p.after = true
		return
	}
	if !p.active {
		if p.trim && cookieSpace(b) {
			return
		}
		p.active = true
		r.f.stream.prior, r.f.stream.uncertain = 0, 0
		p.parent = r.stats.Fields
		r.open(p.key, p.parent, pos)
		p.cookie = p.key == FlowCookieName && r.cookies.reader.grammar != nil
		if p.cookie {
			r.cookies.begin(pos, p.after, r.plan.cookies.ExtraForms)
		}
	}
	if !r.f.stream.active {
		r.unbound.put(b)
		r.stats.UnboundBytes++
		return
	}
	if p.trim && cookieSpace(b) {
		p.space(r, b, pos)
		return
	}
	if p.pending != 0 {
		p.flush(r)
		p.uncertain = false
	}
	if p.cookie {
		r.cookies.accept(b, pos)
	}
	if b == '=' && !p.inValue {
		r.close(0)
		p.inValue = true
		r.open(p.value, p.parent, pos+1)
		return
	}
	r.f.put(b, pos)
}

func (p *flowPair) end(r *FlowCursor) { p.finishPart(r, false) }
func (p *flowPair) finishPart(r *FlowCursor, separator bool) {
	if !p.active {
		return
	}
	var status GrammarStatus
	if p.uncertain {
		status = Overflow | Recovered
	}
	if p.cookie && r.f.stream.active {
		r.f.cookie = r.cookies.end(p.pending != 0 && (separator || r.kind == FlowCookie))
		status |= r.f.cookie.Status
	}
	r.f.id.Bare = !p.inValue
	if p.key == FlowSetCookieName {
		p.key, p.value = FlowAttributeName, FlowAttributeValue
	}
	r.close(status)
	p.active, p.inValue, p.uncertain = false, false, false
	p.pending = 0
}

// Done is true at the current transport boundary. A caller may reset
// the reader and pass the unconsumed suffix to the next message.
func (r *FlowCursor) Done() bool { return r.done }
