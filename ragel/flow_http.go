package ragel

import "errors"

// FlowHTTP names the framing plan and committed body productions for a
// direction. A zero fact ID leaves that production unsubscribed. The
// frame options do not accept a second value callback.
type FlowHTTP struct {
	Plan                     *HTTPPlan
	Values                   *HeaderValues
	Form                     FactID
	MaxHeaders, MaxBodyBytes int
	CaptureBody              bool
}

func (d FlowHTTP) validate(response bool) error {
	if d.Plan == nil {
		if d != (FlowHTTP{}) {
			return errors.New("ragel: HTTP subscription without framing plan")
		}
		return nil
	}
	if d.Plan.start == nil || d.Plan.headers == nil || d.Plan.response != response ||
		d.MaxHeaders < 0 || d.MaxBodyBytes < 0 || d.CaptureBody && response {
		return errors.New("ragel: invalid HTTP flow direction")
	}
	if d.Values != nil && d.Values.parent != d.Plan.headers {
		return errors.New("ragel: dictionary bound to another header plan")
	}
	if d.Form != 0 {
		if p := d.Plan.body; p != nil {
			for _, rule := range p.rules {
				if rule.bit == idBit(uint64(d.Form)) {
					return nil
				}
			}
		}
		return errors.New("ragel: unbound form production")
	}
	return nil
}

type flowHTTPStream struct {
	reader                                             HTTPReader
	dir                                                *FlowHTTP
	first                                              StartLine
	key                                                HeaderIdentity
	colon, query, cookies, value, entity, form, opaque bool
	header, cr                                         int
}

// Envelope returns committed control facts of the current message.
// A partial head cannot be used to activate an entity grammar.
func (r *FlowCursor) Envelope() (StartLine, HTTPHead, bool) {
	if (r.kind != FlowRequest && r.kind != FlowResponse) || r.http.reader.head.Framing == HTTPUndecided {
		return StartLine{}, HTTPHead{}, false
	}
	return r.http.first, r.http.reader.Head(), true
}

func (r *FlowCursor) resetHTTP(base int) error {
	h := &r.http
	dir := &r.plan.request
	if r.kind == FlowResponse {
		dir = &r.plan.response
	}
	h.dir = dir
	h.first = StartLine{}
	h.key = HeaderIdentity{}
	h.colon, h.query, h.cookies, h.value, h.entity, h.form, h.opaque = false, false, false, false, false, false, false
	h.header, h.cr = 0, 0
	err := h.reader.Reset(dir.Plan, base, HTTPReadOptions{MaxFields: dir.MaxHeaders, MaxBodyBytes: dir.MaxBodyBytes, CaptureBody: dir.CaptureBody})
	if err != nil {
		return err
	}
	h.reader.bindFeed(r)
	h.reader.feed.fields = true
	return nil
}

func (r *FlowCursor) fieldByte(part FlowPart, parent, pos int, c byte) {
	if !r.f.stream.active {
		r.open(part, parent, pos)
	}
	if r.f.stream.active {
		r.f.put(c, pos)
	} else {
		r.unbound.put(c)
		r.stats.UnboundBytes++
	}
}

func (r *FlowCursor) finishStart() {
	if r.http.query {
		r.pair.end(r)
		r.http.query = false
	} else {
		r.close(0)
	}
}

// StartReader owns separator recognition. Use its live pre-transition
// columns, including the alternate SP/HTAB record on malformed targets.
func (r *FlowCursor) startByte(pos int, c byte) {
	h := &r.http
	if c == '\r' {
		h.cr++
		return
	}
	if c == '\n' {
		h.cr = 0
		return
	}
	s := &h.reader.start
	cols := &s.event.Record
	if s.response {
		cols = &s.event.Primary
	}
	var part FlowPart
	switch {
	case cols.HeadEnd == startUnset:
		part = FlowMethod
		if s.response {
			part = FlowProtocol
		}
	case cols.End == startUnset:
		part = FlowTarget
		if s.response {
			part = FlowStatusCode
		}
	default:
		part = FlowProtocol
		if s.response {
			part = FlowReason
		}
	}
	for h.cr > 0 {
		if h.query {
			r.pair.step(r, '\r', pos-h.cr)
		} else {
			r.fieldByte(part, 0, pos-h.cr, '\r')
		}
		h.cr--
	}
	if c == ' ' || !s.response && c == '\t' {
		if cols.End == startUnset || !r.f.stream.active {
			r.finishStart()
			return
		}
	}
	if h.query {
		r.pair.step(r, c, pos)
		return
	}
	if part == FlowTarget && c == '?' {
		r.close(0)
		h.query = true
		r.pair.reset(FlowQueryName, FlowQueryValue, '&', false)
		return
	}
	r.fieldByte(part, 0, pos, c)
}

// The header machine has classified the colon before this method runs.
// A physical key, a value, a Cookie pair and a response attribute receive
// independent commits. Trailing OWS never leaks into a subsequent value.
func (r *FlowCursor) headerByte(pos int, c byte, e *HeaderEvent) {
	h := &r.http
	if h.reader.headers >= h.reader.options.MaxFields {
		r.unbound.put(c)
		r.stats.UnboundBytes++
		return
	}
	if c == '\n' {
		return
	}
	if e.Delimiter == pos {
		for h.cr > 0 {
			r.fieldByte(FlowHeaderName, h.header, pos-h.cr, '\r')
			h.cr--
		}
		h.colon = true
		h.key = e.HeaderIdentity
		if !r.f.stream.active {
			r.open(FlowHeaderName, h.header, pos)
		}
		r.f.id.Header = h.key
		r.close(0)
		p := h.dir.Plan
		switch {
		case p.cookie != 0 && e.Role == p.cookie:
			h.cookies = true
			r.pair.reset(FlowCookieName, FlowCookieValue, ';', true)
		case p.actions[e.ID].kind == HTTPSetCookie:
			h.cookies = true
			r.pair.reset(FlowSetCookieName, FlowSetCookieValue, ';', true)
		default:
			r.pair = flowPair{}
		}
		return
	}
	if !h.colon {
		if c == '\r' {
			h.cr++
			return
		}
		for h.cr > 0 {
			r.fieldByte(FlowHeaderName, h.header, pos-h.cr, '\r')
			h.cr--
		}
		r.fieldByte(FlowHeaderName, h.header, pos, c)
		return
	}
	if h.cookies {
		r.pair.step(r, c, pos)
		return
	}
	if cookieSpace(c) {
		if h.value && r.f.stream.active {
			r.pair.space(r, c, pos)
		}
		return
	}
	if r.pair.pending != 0 {
		r.pair.flush(r)
		r.pair.uncertain = false
	}
	h.value = true
	r.fieldByte(FlowHeaderValue, h.header, pos, c)
}

func (r *FlowCursor) endHeader(e *HeaderEvent, status GrammarStatus) {
	h := &r.http
	switch {
	case h.cookies:
		r.pair.end(r)
	case h.colon:
		if !h.value {
			r.open(FlowHeaderValue, h.header, e.ValueEnd)
		}
		if r.pair.uncertain {
			status |= Overflow | Recovered
		}
		r.close(status)
	case r.f.stream.active:
		r.close(status | Invalid | Recovered)
	}
	r.pair = flowPair{}
	r.f.stream.prior, r.f.stream.uncertain = 0, 0
	h.key = HeaderIdentity{}
	h.header++
	h.colon, h.value, h.cookies, h.cr = false, false, false, 0
}

func (r *FlowCursor) selectBody() {
	h := &r.http
	head := h.reader.Head()
	r.f.stream.media = head.Media
	r.f.stream.prior, r.f.stream.uncertain = 0, 0
	if id := h.dir.Form; id != 0 {
		h.form, _ = head.Body.Get(id)
		if h.form {
			r.pair.reset(FlowFormName, FlowFormValue, '&', false)
		}
	}
}

func (r *FlowCursor) endEntity() {
	h := &r.http
	if h.form {
		r.pair.end(r)
	} else {
		r.close(0)
	}
	h.entity = false
}

func (r *FlowCursor) entityBytes(src []byte, pos int, opaque bool) {
	h := &r.http
	if opaque && !h.opaque {
		if h.entity {
			r.endEntity()
		}
		h.opaque, h.form = true, false
	}
	h.entity = true
	if h.form {
		for i, c := range src {
			r.pair.step(r, c, pos+i)
		}
		return
	}
	part := FlowBody
	if opaque {
		part = FlowOpaque
	}
	for i, c := range src {
		r.fieldByte(part, 0, pos+i, c)
	}
}

// A fixed body or chunk event describes a not-yet-read entity interval.
// Only the framing cursor handles chunk controls. The lexical cursor
// continues at the next absolute payload offset.
func (r *FlowCursor) feedHTTP(src []byte, final bool) (int, error) {
	h := &r.http
	i := 0
	for !h.reader.Done() && (i < len(src) || final) {
		var event HTTPEvent
		base := r.pos
		n, ok, err := h.reader.Next(src[i:], final, &event)
		if err != nil {
			return i, err
		}
		input := src[i : i+n]
		r.pos += n
		i += n
		r.stats.WireBytes += n
		if ok {
			r.status |= event.Status
			switch event.Kind {
			case HTTPStart:
				r.finishStart()
				h.first = event.Start
				r.f.stream.prior, r.f.stream.uncertain = 0, 0
			case HTTPHeader:
				r.endHeader(&event.Header, event.Status)
			case HTTPHeadersEnd:
				r.endHeader(&event.Header, event.Status)
				r.selectBody()
			case HTTPEntity, HTTPOpaque:
				d := event.Data
				r.entityBytes(input[d.RawStart-base:d.RawEnd-base], d.RawStart, event.Kind == HTTPOpaque)
			}
		}
		if n == 0 && !ok {
			break
		}
	}
	if h.reader.Done() {
		if h.entity {
			r.endEntity()
		} else if r.f.stream.active {
			r.close(Partial | Invalid)
		}
		r.done = true
		if r.cookies.names.space != nil {
			r.cookies.release()
		}
	}
	return i, nil
}

// HeaderValues binds anchored value dictionaries to the committed
// header identity. Request and response bindings are independent.
// No name comparison is needed while consuming a field.
type HeaderValues struct {
	parent *HeaderPlan
	byID   []*ExactWords
}

func (p *HeaderPlan) CompileValues(keys map[string]*ExactWords) (*HeaderValues, error) {
	if p == nil || len(p.fields) == 0 {
		return nil, errors.New("ragel: missing header plan")
	}
	v := &HeaderValues{parent: p, byID: make([]*ExactWords, len(p.fields))}
	for name, words := range keys {
		id := p.Identify([]byte(name)).ID
		if id == 0 || words == nil || len(words.out) < 2 || v.byID[id] != nil {
			return nil, errors.New("ragel: unknown, invalid or duplicate header dictionary")
		}
		v.byID[id] = words
	}
	return v, nil
}
