package ragel

// bodyHeader is the field part of a body grammar. Its parent owns line
// breaks (strict CRLF in trailers, possible folding in MIME). It shares
// the token alphabet, name dispatch, marks and events with HeaderReader.
// In particular it doesn't have to buffer a line to call Split afterwards.
type bodyHeader struct {
	HeaderEvent
	name [31]byte
	bad  bool
}

func (h *bodyHeader) begin(start int) {
	h.HeaderEvent = HeaderEvent{Start: start, Delimiter: -1, NameStart: start, NameEnd: start}
	h.bad = false
}

// space is the parent's trimming alphabet. The raw token must be valid
// independently of any whitespace trimmed for best-effort identification.
func (h *bodyHeader) put(plan *HeaderPlan, pos int, c byte, space bool) {
	h.HasNUL = h.HasNUL || c == 0
	if h.Delimiter >= 0 {
		if !space {
			h.ValueEnd = pos + 1
			h.ValueTags |= uint16(plan.value[c]) & h.ValueMask
		} else if h.ValueStart == pos {
			h.ValueStart, h.ValueEnd = pos+1, pos+1
		}
		return
	}
	if c == ':' {
		h.Delimiter = pos
		h.Valid = pos > h.Start && !h.bad
		h.ValueStart, h.ValueEnd = pos+1, pos+1
		if n := h.NameEnd - h.NameStart; n > 0 && n <= len(h.name) {
			h.HeaderIdentity = plan.identify(h.name[:n])
		}
		return
	}
	h.bad = h.bad || plan.tokens.fold[c] == 0
	if space && h.NameStart == pos {
		h.NameStart, h.NameEnd = pos+1, pos+1
		return
	}
	if i := pos - h.NameStart; i < len(h.name) {
		h.name[i] = c
	}
	if !space {
		h.NameEnd = pos + 1
	}
}

func (h *bodyHeader) finish(end, next int) HeaderEvent {
	e := h.HeaderEvent
	e.End, e.Next, e.Terminated = end, next, next > end
	if e.Delimiter < 0 {
		e.NameStart, e.NameEnd = e.Start, e.Start
		e.ValueStart, e.ValueEnd = end, end
	}
	if !e.Empty() && (!e.Valid || e.HasNUL) {
		e.Status |= Invalid | Recovered
	}
	if !e.Terminated {
		e.Status |= Partial
	}
	return e
}
