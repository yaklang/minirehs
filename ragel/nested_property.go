package ragel

// nestedProperty is the field part of a body grammar. Its parent owns line
// breaks (strict CRLF in trailers, possible folding in MIME). It shares
// the token alphabet, name dispatch, marks and events with PropertyReader.
// In particular it doesn't have to buffer a line to call Split afterwards.
type nestedProperty struct {
	PropertyEvent
	name [31]byte
	bad  bool
	key  propertyKeyState
}

func (h *nestedProperty) begin(start int) {
	h.PropertyEvent = PropertyEvent{Start: start, PropertyLine: PropertyLine{Delimiter: -1, NameStart: start, NameEnd: start}}
	h.bad = false
	h.key.reset()
}

// space is the parent's trimming alphabet. The raw token must be valid
// independently of any whitespace trimmed for best-effort identification.
func (h *nestedProperty) put(plan *PropertyPlan, pos int, c byte, space bool) {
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
	h.key.step(plan, &h.PropertyLine, c, pos, space)
	h.bad = h.key.bad
	if h.Delimiter < 0 && pos >= h.NameStart && pos-h.NameStart < len(h.name) {
		h.name[pos-h.NameStart] = c
	}
}

func (h *nestedProperty) finish(end, next int) PropertyEvent {
	e := h.PropertyEvent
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
