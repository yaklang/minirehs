package ragel

// HeaderEvent is a committed physical line, with absolute half-open
// source intervals. End excludes the line ending, Next includes it.
// Delimiter is -1 when there was no colon. An empty line ends the block.
// The ID and role refer to the trimmed name even on a malformed line.
type HeaderEvent struct {
	HeaderIdentity
	ValueTags                     uint16
	Start, End, Next              int
	NameStart, NameEnd, Delimiter int
	ValueStart, ValueEnd          int
	Valid, HasNUL, Terminated     bool
	Status                        GrammarStatus
}

func (e *HeaderEvent) Empty() bool { return e.Start == e.End }

// HeaderReader frames one header block. It keeps only a bounded name,
// offsets and flags, never a chunk or field value. The caller retains
// the suffix after an empty line for its selected body grammar.
type HeaderReader struct {
	plan   *HeaderPlan
	field  bodyHeader
	pos    int
	done   bool
	status GrammarStatus
}

func (r *HeaderReader) Reset(p *HeaderPlan, offset int) error {
	if p == nil {
		return errGrammarLifecycle
	}
	if offset < 0 {
		return errGrammarOffset
	}
	*r = HeaderReader{plan: p, pos: offset}
	r.begin()
	return nil
}

func (r *HeaderReader) begin() {
	r.field.begin(r.pos)
	r.field.End = r.pos

}

func (r *HeaderReader) Status() GrammarStatus {
	s := r.status
	if r.plan != nil && !r.done {
		s |= Partial
		if r.field.Start != r.pos {
			s |= Pending
		}
	}
	return s
}

// Next commits at most one line. Advance by used even if ok is false.
// A final unterminated line is observable as Partial. A final block
// without a blank line remains Partial even with a complete last field.
func (r *HeaderReader) Next(chunk []byte, final bool, out *HeaderEvent) (used int, ok bool, err error) {
	return r.next(chunk, final, out, nil, httpFeedBinding{})
}

func (r *HeaderReader) next(chunk []byte, final bool, out *HeaderEvent, http *HTTPHeaderReader, feed httpFeedBinding) (used int, ok bool, err error) {
	if r.plan == nil || r.done || out == nil {
		return 0, false, errGrammarLifecycle
	}
	if len(chunk) > int(^uint(0)>>1)-r.pos {
		return 0, false, errGrammarOffset
	}
	e := &r.field.HeaderEvent
	for _, b := range chunk {
		pos := r.pos
		r.pos++
		used++
		if http != nil && http.columns != nil && b != '\n' {
			if e.Delimiter >= 0 && http.columns.action != nil {
				http.columns.step(b)
			}
		}
		if http != nil && http.baseline {
			http.raw.put(b)
		}
		if b == '\n' {
			e.Terminated = true
		} else {
			if b != '\r' {
				e.End = r.pos
			}
			if http != nil && e.Delimiter >= 0 && (http.control.Kind != HTTPPlain || http.control.ExactKnown) {
				e.HasNUL = e.HasNUL || b == 0
				e.ValueTags |= uint16(r.plan.value[b]) & e.ValueMask
				http.value.put(&http.control, b, pos)
			} else {
				r.field.put(r.plan, pos, b, cookieSpace(b))
				if http != nil && e.Delimiter == pos && http.columns != nil {
					http.columns.begin(http.plan, e.ID)
				}
				if http != nil && e.Delimiter == pos && http.plan.observesValue(e.ID) {
					http.value.begin(http.plan, e.ID, r.pos, http.limit, &http.control)
				}
			}
		}
		// One delivery point for names, dispatched values and line ends.
		// The first colon has already committed the name's identity.
		if feed.sink != nil {
			feed.sink.headerByte(pos, b, feed.event)
		}
		if e.Terminated {
			break
		}
	}
	if !e.Terminated {
		if !final {
			return used, false, nil
		}
		r.done = true
		r.status |= Partial
		if r.pos == e.Start {
			return used, false, nil
		}
		e.Status |= Partial
	}
	if http != nil && (http.control.Kind != HTTPPlain || http.control.ExactKnown) {
		e.ValueStart, e.ValueEnd = http.value.finish(&http.control, e.End)
		r.status |= http.control.Status
	}
	if e.Delimiter < 0 {
		e.NameStart, e.NameEnd = e.Start, e.Start
		e.ValueStart, e.ValueEnd = e.End, e.End
	} else if e.ValueStart > e.End {
		// An empty value may include the CRs of the line ending.
		e.ValueStart, e.ValueEnd = e.End, e.End
	}
	if e.Empty() {
		r.done = true
	} else {
		if !e.Valid || e.HasNUL {
			e.Status |= Invalid | Recovered
		}
		if final && used == len(chunk) {
			r.status |= Partial
			r.done = true
		}
	}
	e.Next = r.pos
	r.status |= e.Status
	*out = *e
	r.begin()
	return used, true, nil
}

// HTTPHeaderReader commits a field and its control projection together.
// A partial event does not become a declaration for a later field.
type HTTPHeaderReader struct {
	columns  *HeaderColumns
	baseline bool
	raw      httpAtoms
	plan     *HTTPPlan
	line     HeaderReader
	limit    int
	value    httpValue
	control  HTTPControl
}

func (r *HTTPHeaderReader) Reset(p *HTTPPlan, offset, lengthLimit int) error {
	if p == nil {
		return errGrammarLifecycle
	}
	if err := r.line.Reset(p.headers, offset); err != nil {
		return err
	}
	r.plan, r.limit, r.control = p, lengthLimit, HTTPControl{}
	r.columns = nil
	r.baseline, r.raw = false, httpAtoms{}
	return nil
}

func (r *HTTPHeaderReader) Status() GrammarStatus { return r.line.Status() }
func (r *HTTPHeaderReader) Done() bool            { return r.line.done }

func (r *HTTPHeaderReader) Next(chunk []byte, final bool, out *HeaderEvent, control *HTTPControl) (used int, ok bool, err error) {
	return r.next(chunk, final, out, control, httpFeedBinding{})
}

func (r *HTTPHeaderReader) next(chunk []byte, final bool, out *HeaderEvent, control *HTTPControl, feed httpFeedBinding) (used int, ok bool, err error) {
	if control == nil {
		return 0, false, errGrammarLifecycle
	}
	if r.columns != nil && r.line.pos == r.line.field.Start {
		r.columns.clear()
	}
	used, ok, err = r.line.next(chunk, final, out, r, feed)
	if ok && r.columns != nil && r.columns.action != nil {
		r.columns.finish(out.ValueStart, out.ValueEnd, out.Status)
	}
	if ok {
		*control, r.control = r.control, HTTPControl{}
	}
	return
}
