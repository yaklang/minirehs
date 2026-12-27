package ragel

// HTTPValueSink receives the contiguous fragments of a physical header
// value. Leading and trailing OWS are wire bytes. CR/LF terminators are
// excluded. The committed HeaderEvent gives the final trimmed interval.
// The callback must neither retain nor mutate the fragment or re-enter
// this reader. A final fragment may be empty.
type HTTPValueSink func(HeaderIdentity, int, []byte, bool)

// HTTPReadOptions applies to one message. A response to HEAD or a
// successful CONNECT cannot assume there is an entity after the head.
// CaptureBody allows a request without length or coding to carry an
// out-of-band entity delimited by final. It is off for pipelined input.
// MaxFields and MaxBodyBytes default to 256 and 8 MiB respectively.
type HTTPReadOptions struct {
	ResponseTo              string
	CaptureBody             bool
	MaxFields, MaxBodyBytes int
	Value                   HTTPValueSink
}

type HTTPEventKind uint8

const (
	HTTPStart HTTPEventKind = iota + 1
	HTTPHeader
	HTTPHeadersEnd
	HTTPSize
	HTTPEntity
	HTTPTrailer
	HTTPOpaque
)

// HTTPEvent is a value snapshot. StartLine and HeaderEvent retain their
// individual coordinate conventions. For HTTPEntity, Data addresses the
// wire fragment and its transfer-decoded entity interval; a chunk header
// or trailer never contributes to that interval. HTTPOpaque uses an
// independent coordinate space after a lost framing boundary. Raw is
// the baseline vocabulary-free projection of the physical control line.
type HTTPEvent struct {
	Kind    HTTPEventKind
	Start   StartLine
	Header  HeaderEvent
	Control HTTPControl
	Size    ChunkLine
	Data    GrammarSpan
	Raw     ViewFacts
	Status  GrammarStatus
}

type httpAtoms struct {
	raw  ViewFacts
	kind byte
}

func (a *httpAtoms) put(c byte) {
	a.kind = observeGrammarByte(&a.raw, c, a.raw.Bytes, grammarIdent(c), a.kind)
	a.raw.Bytes++
}
func (a *httpAtoms) take() ViewFacts { v := a.raw; *a = httpAtoms{}; return v }

type httpStep uint8

const (
	httpStart httpStep = iota + 1
	httpHeaders
	httpFixed
	httpChunks
	httpUntilEnd
	httpUnknown
	httpDone
)

// HTTPReader follows a single request or response through the physical
// head and the transfer coding. It holds no caller-owned input. An
// undecidable boundary is never used to start a guessed second message.
// In that case only an explicit final terminates the remaining raw view.
type HTTPReader struct {
	feed                                        httpFeedBinding
	plan                                        *HTTPPlan
	options                                     HTTPReadOptions
	head                                        HTTPHead
	start                                       StartReader
	fields                                      HTTPHeaderReader
	chunks                                      ChunkReader
	syntax, opaque                              httpAtoms
	step                                        httpStep
	pos, valuesFrom, headers, remaining, entity int
	status                                      GrammarStatus
}

func (r *HTTPReader) Reset(p *HTTPPlan, base int, o HTTPReadOptions) error {
	if p == nil || p.headers == nil || p.start == nil || o.MaxFields < 0 || o.MaxBodyBytes < 0 {
		return errGrammarLifecycle
	}
	if base < 0 {
		return errGrammarOffset
	}
	if o.MaxFields == 0 {
		o.MaxFields = 256
	}
	if o.MaxBodyBytes == 0 {
		o.MaxBodyBytes = 8 << 20
	}
	*r = HTTPReader{plan: p, options: o, pos: base, step: httpStart, valuesFrom: -1}
	return r.start.Reset(p.start, base, p.response)
}
func (r *HTTPReader) Done() bool        { return r.step == httpDone }
func (r *HTTPReader) Offset() int       { return r.pos }
func (r *HTTPReader) Head() HTTPHead    { return r.head }
func (r *HTTPReader) EntityBytes() int  { return r.entity }
func (r *HTTPReader) Opaque() ViewFacts { return r.opaque.raw }
func (r *HTTPReader) Status() GrammarStatus {
	s := r.status | r.head.Status
	switch r.step {
	case httpStart:
		s |= r.start.Status()
	case httpHeaders:
		s |= r.fields.Status()
	case httpChunks:
		s |= r.chunks.Status()
	case httpFixed, httpUnknown, httpUntilEnd:
		s |= Partial
	}
	return s
}

func (r *HTTPReader) selectEntity() {
	h := &r.head
	if r.plan.response && (r.options.ResponseTo == "HEAD" ||
		r.options.ResponseTo == "CONNECT" && h.Code >= 200 && h.Code < 300) {
		h.Framing = HTTPNoBody
	}
	switch h.Framing {
	case HTTPNoBody:
		r.step = httpDone
		if !r.plan.response && r.options.CaptureBody {
			r.step, h.Framing = httpUntilEnd, HTTPCloseDelimited
		}
	case HTTPFixed:
		r.remaining = h.Declared
		r.step = httpFixed
		if r.remaining == 0 {
			r.step = httpDone
		}
	case HTTPChunked:
		_ = r.chunks.Reset(r.plan.chunks, r.pos, r.options.MaxBodyBytes)
		r.step = httpChunks
	case HTTPCloseDelimited:
		r.step = httpUntilEnd
	default:
		r.step = httpUnknown
	}
}

// Deferred CRs need no unbounded lookbehind. If the following byte was
// not LF they were literal value bytes. Their positions committed before
// the current fragment. No source chunk is saved.
var headerCRs = func() (b [64]byte) {
	for i := range b {
		b[i] = '\r'
	}
	return
}()

func (r *HTTPReader) value(e *HeaderEvent, src []byte, base int, final bool) {
	sink := r.options.Value
	if sink == nil || e.Delimiter < 0 || r.headers >= r.options.MaxFields {
		return
	}
	if r.valuesFrom < 0 {
		r.valuesFrom = e.Delimiter + 1
	}
	pos := r.valuesFrom
	for pos < base && pos < e.End {
		n := min(len(headerCRs), min(base, e.End)-pos)
		sink(e.HeaderIdentity, pos, headerCRs[:n:n], false)
		pos += n
	}
	if pos < e.End {
		sink(e.HeaderIdentity, pos, src[pos-base:e.End-base:e.End-base], final)
		pos = e.End
	} else if final {
		sink(e.HeaderIdentity, pos, nil, true)
	}
	if final {
		pos = -1
	}
	r.valuesFrom = pos
}

// Next consumes at most one committed event. Use used even on a call
// without an event. Continue on the unconsumed suffix with the same
// final flag. A complete frame stops before the next message. Data
// intervals are always contained in the current call's consumed prefix.
// Structural errors appear in Status. Errors returned by this method
// indicate misuse of the cursor or overflow of the absolute position.
func (r *HTTPReader) Next(src []byte, final bool, out *HTTPEvent) (used int, ok bool, err error) {
	if r.plan == nil || r.Done() || out == nil {
		return 0, false, errGrammarLifecycle
	}
	if len(src) > startUnset-r.pos {
		return 0, false, errGrammarOffset
	}
	*out = HTTPEvent{}
	switch r.step {
	case httpStart:
		syntax := &r.syntax
		if r.feed.fields {
			syntax = nil
		}
		used, ok, err = r.start.next(src, final, &out.Start, syntax, r.feed.sink)
		r.pos += used
		if ok {
			e := &out.Start
			out.Kind, out.Raw, out.Status = HTTPStart, r.syntax.take(), e.Status
			r.head.begin(r.plan, e, -1)
			if !e.Terminated {
				r.step = httpDone
				r.status |= Invalid | Partial
				break
			}
			r.step = httpHeaders
			_ = r.fields.Reset(r.plan, r.pos, -1)
			r.fields.baseline = !r.feed.fields
		}
	case httpHeaders:
		base := r.pos
		used, ok, err = r.fields.next(src, final, &out.Header, &out.Control, r.feed)
		r.pos += used
		if ok {
			e := &out.Header
			r.value(e, src, base, true)
			r.head.observeEvent(e, &out.Control)
			out.Raw = r.fields.raw.take()
			out.Kind, out.Status = HTTPHeader, e.Status|out.Control.Status
			if e.Empty() && e.Terminated {
				out.Kind = HTTPHeadersEnd
				r.selectEntity()
			} else {
				r.headers++
				if r.headers > r.options.MaxFields {
					r.status |= Overflow
					ok = false
				}
				if r.fields.Done() {
					r.status |= Invalid | Partial
					r.step = httpDone
				}
			}
		} else if r.fields.Done() {
			r.status |= Partial | Invalid
			r.step = httpDone
		} else {
			r.value(&r.fields.line.field.HeaderEvent, src, base, false)
		}
	case httpChunks:
		var e ChunkEvent
		used, ok, err = r.chunks.next(src, final, &e, &r.syntax, nil)
		r.pos += used
		if ok {
			out.Status = e.Status
			switch e.Kind {
			case ChunkSize:
				out.Kind, out.Size, out.Raw = HTTPSize, e.Line, r.syntax.take()
			case ChunkTrailer:
				out.Kind, out.Header, out.Raw = HTTPTrailer, e.Trailer, r.syntax.take()
			case ChunkData:
				out.Kind, out.Data = HTTPEntity, e.Data
				r.entity = e.Data.End
			}
		}
		if r.chunks.Done() {
			f := r.chunks.Facts()
			r.status |= f.Status
			if !f.Complete && !f.Truncated {
				r.step = httpUnknown
				r.status |= Invalid | Recovered
			} else {
				r.step = httpDone
			}
		}
	case httpFixed, httpUntilEnd, httpUnknown:
		used = len(src)
		if r.step == httpFixed {
			used = min(used, r.remaining)
			r.remaining -= used
		}
		if r.step == httpUnknown {
			before := r.opaque.raw.Bytes
			if r.feed.fields {
				r.opaque.raw.Bytes += used
			} else {
				for _, b := range src[:used] {
					r.opaque.put(b)
				}
			}
			n := min(used, max(0, r.options.MaxBodyBytes-before))
			if n < used {
				r.status |= Overflow
			}
			if n != 0 {
				out.Kind, out.Status, ok = HTTPOpaque, Invalid|Recovered, true
				out.Data = GrammarSpan{r.pos, r.pos + n, before, before + n}
			}
		} else {
			n := min(used, r.options.MaxBodyBytes-r.entity)
			if n < used {
				r.status |= Overflow
			}
			if n != 0 {
				out.Kind, ok = HTTPEntity, true
				out.Data = GrammarSpan{r.pos, r.pos + n, r.entity, r.entity + n}
				r.entity += n
			}
		}
		r.pos += used
		if r.step == httpFixed && r.remaining == 0 {
			r.step = httpDone
		}
	}
	if err == nil && final && used == len(src) && !r.Done() {
		switch r.step {
		case httpStart, httpHeaders, httpFixed:
			r.status |= Partial | Invalid
		case httpChunks:
			r.status |= r.chunks.Status() | Partial | Invalid
		}
		r.step = httpDone
	}
	return
}
