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
	plan            *HeaderPlan
	event           HeaderEvent
	key             [31]byte
	pos             int
	malformed, done bool
	status          GrammarStatus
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
	r.malformed = false
	r.event = HeaderEvent{Start: r.pos, End: r.pos, NameStart: r.pos, NameEnd: r.pos, Delimiter: -1}
}

func (r *HeaderReader) Status() GrammarStatus {
	s := r.status
	if r.plan != nil && !r.done {
		s |= Partial
		if r.event.Start != r.pos {
			s |= Pending
		}
	}
	return s
}

// Next commits at most one line. Advance by used even if ok is false.
// A final unterminated line is observable as Partial. A final block
// without a blank line remains Partial even with a complete last field.
func (r *HeaderReader) Next(chunk []byte, final bool, out *HeaderEvent) (used int, ok bool, err error) {
	if r.plan == nil || r.done || out == nil {
		return 0, false, errGrammarLifecycle
	}
	if len(chunk) > int(^uint(0)>>1)-r.pos {
		return 0, false, errGrammarOffset
	}
	e := &r.event
	for _, b := range chunk {
		pos := r.pos
		r.pos++
		used++
		if b == '\n' {
			e.Terminated = true
			break
		}
		if b != '\r' {
			e.End = r.pos
		}
		e.HasNUL = e.HasNUL || b == 0
		if e.Delimiter < 0 {
			if b == ':' {
				e.Delimiter = pos
				e.Valid = pos > e.Start && !r.malformed
				if n := e.NameEnd - e.NameStart; n > 0 && n <= len(r.key) {
					e.HeaderIdentity = r.plan.identify(r.key[:n])
				}
				e.ValueStart, e.ValueEnd = r.pos, r.pos
				continue
			}
			r.malformed = r.malformed || r.plan.tokens.fold[b] == 0
			if cookieSpace(b) && e.NameStart == pos {
				e.NameStart, e.NameEnd = r.pos, r.pos
				continue
			}
			if i := pos - e.NameStart; i < len(r.key) {
				r.key[i] = b
			}
			if !cookieSpace(b) {
				e.NameEnd = r.pos
			}
		} else if !cookieSpace(b) {
			e.ValueTags |= uint16(r.plan.value[b]) & e.ValueMask
			e.ValueEnd = r.pos
		} else if pos == e.ValueStart {
			e.ValueStart, e.ValueEnd = r.pos, r.pos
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
