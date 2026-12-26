package ragel

// JSONNumberForm describes a source spelling. Exponent is a magnitude,
// independent of sign or the decimal point. A leading plus followed by a
// digit and the complete special forms are separate lexical observations.
// No field policy or magnitude threshold is applied here.
type JSONNumberForm struct {
	Exponent                                     int
	Negative, NegativeExponent, ExponentOverflow bool
	PlusDigit, Hexadecimal, NonFinite            bool
}

// InspectJSONNumberForm is for a standalone or unclassified atom only.
// Complete decimals in a container consume the existing numeric projection.
func InspectJSONNumberForm(raw []byte) (f JSONNumberForm) {
	if len(raw) == 0 {
		return f
	}
	signed := raw[0] == '+' || raw[0] == '-'
	f.Negative = raw[0] == '-'
	switch string(raw) {
	case "Infinity", "+Infinity", "-Infinity", "NaN":
		f.NonFinite = true
		return f
	}
	if signed {
		raw = raw[1:]
		if len(raw) == 0 {
			return f
		}
		f.PlusDigit = !f.Negative && raw[0]-'0' <= 9
	}
	if raw[0]-'0' > 9 {
		return f
	}
	if !signed && len(raw) > 2 && raw[0] == '0' && raw[1]|32 == 'x' {
		f.Hexadecimal = true
		for _, c := range raw[2:] {
			if unhexByte(c) < 0 {
				f.Hexadecimal = false
				break
			}
		}
		if f.Hexadecimal {
			return f
		}
	}
	var e jsonExplicitPower
	for _, c := range raw[1:] {
		e.step(c)
	}
	return e.apply(f)
}

// jsonExplicitPower observes the first explicit exponent without retaining
// the coefficient. A malformed suffix has no projected numeric form.
type jsonExplicitPower struct {
	magnitude          int
	phase              byte
	negative, overflow bool
}

const (
	exponentNone byte = iota
	exponentStart
	exponentSign
	exponentDigits
	exponentInvalid
)

func (e *jsonExplicitPower) step(c byte) {
	switch e.phase {
	case exponentNone:
		if c|32 == 'e' {
			e.phase = exponentStart
		}
		return
	case exponentInvalid:
		return
	case exponentStart:
		if c == '+' || c == '-' {
			e.phase, e.negative = exponentSign, c == '-'
			return
		}
	}
	d := int(c - '0')
	if d > 9 {
		e.phase = exponentInvalid
		return
	}
	e.phase = exponentDigits
	if e.magnitude > (int(^uint(0)>>1)-d)/10 {
		e.overflow = true
	} else if !e.overflow {
		e.magnitude = e.magnitude*10 + d
	}
}

func (e *jsonExplicitPower) apply(f JSONNumberForm) JSONNumberForm {
	switch e.phase {
	case exponentInvalid, exponentSign:
		return JSONNumberForm{}
	case exponentDigits:
		f.Exponent, f.NegativeExponent, f.ExponentOverflow = e.magnitude, e.negative, e.overflow
	}
	return f
}

// JSONMemberToken is a lexical observation, not a validated member.
// Content and Name use absolute raw offsets excluding the quotes.
// A zero Name means there is no name in this lexical position.
type JSONMemberToken struct {
	Content, Name JSONSpan
	Kind          JSONEventKind
	Marks         JSONTextMarks
	Number        JSONNumberForm
	NameEscaped   bool
}

// JSONMemberView observes a permissive object spelling. After an opening
// brace or comma the first string is a possible name. Only the first token
// after a colon can be a value. Commas and object closes end name scope.
// Use a separate zero value per contiguous cursor. Like JSONLayout, the
// view consumes committed events in order and never retains source slices.
type JSONMemberView struct {
	name    JSONSpan
	pos     int
	want    byte
	escaped bool
	// MarkedTextOnly emits a string only if it has text marks. Unmarked
	// names still own their values, and scalars are always eligible.
	// Record has no inline marks, so it omits all strings in this mode.
	MarkedTextOnly bool
}

// Next consumes one observation in e. Drain each committed event until
// false. A fragment can own several tokens if it contains alternative
// syntax. A malformed atom can extend into a subsequent event. pos only
// advances, allowing the view to rejoin the primary grammar at a boundary.
func (v *JSONMemberView) Next(c *JSONCursor, e JSONEvent, out *JSONMemberToken) bool {
	if c == nil || out == nil || e.Kind == JSONPrefix || e.Start < 0 || e.End > len(c.data) || e.End <= e.Start || e.End <= v.pos {
		return false
	}
	v.pos = max(v.pos, e.Start)
	if v.pos == e.Start {
		switch e.Kind {
		case JSONOpen, JSONClose, JSONColon, JSONComma:
			v.punct(e.First)
			v.pos = e.End
			return false
		case JSONKey, JSONStringValue:
			if e.First == '"' {
				v.pos = e.End
				if !c.str.facts.Closed {
					return false
				}
				return v.stringToken(out, JSONSpan{e.Start + 1, e.End - 1}, c.str.marks, c.str.facts.Escaped)
			}
		case JSONScalarValue:
			if e.Status&Invalid == 0 && (e.End == len(c.data) || jsonAtomEnd(c.data[e.End])) {
				v.pos = e.End
				if v.want != ':' {
					return false
				}
				var form JSONNumberForm
				if e.First-'0' <= 9 || e.First == '-' {
					form.Negative = e.First == '-'
					mag, neg, exact := c.Exponent()
					form.Exponent, form.NegativeExponent, form.ExponentOverflow = mag, neg, !exact
				}
				return v.atom(out, JSONSpan{e.Start, e.End}, form)
			}
		}
	}
	return v.fragment(c, e.End, out)
}

func (v *JSONMemberView) punct(c byte) {
	switch c {
	case '{', ',':
		v.want = 'k'
		v.name, v.escaped = JSONSpan{}, false
	case '}', '[', ']':
		v.want = 0
		v.name, v.escaped = JSONSpan{}, false
	case ':':
		v.want = ':'
	}
}

func (v *JSONMemberView) stringToken(out *JSONMemberToken, s JSONSpan, m JSONTextMarks, esc bool) bool {
	want := v.want
	v.want = 0
	if want == 'k' {
		v.name, v.escaped = s, esc
	}
	if v.MarkedTextOnly && m == (JSONTextMarks{}) {
		return false
	}
	switch want {
	case 'k':
		*out = JSONMemberToken{Content: s, Kind: JSONKey, Marks: m}
	case ':':
		*out = JSONMemberToken{Content: s, Name: v.name, NameEscaped: v.escaped, Kind: JSONStringValue, Marks: m}
	default:
		return false
	}
	return true
}

func (v *JSONMemberView) atom(out *JSONMemberToken, s JSONSpan, form JSONNumberForm) bool {
	v.want = 0
	*out = JSONMemberToken{Content: s, Name: v.name, NameEscaped: v.escaped, Kind: JSONScalarValue, Number: form}
	return true
}

func jsonAtomEnd(c byte) bool {
	return c == ',' || c == '}' || c == ']' || jsonSpace(c) || c == '\v' || c == '\f'
}

// Only an unclassified run or a different lexical boundary reaches this
// path. A correctly framed string is always taken from Next above.
func (v *JSONMemberView) fragment(c *JSONCursor, end int, out *JSONMemberToken) bool {
	b := c.data
	for v.pos < end {
		start := v.pos
		ch := b[start]
		v.pos++
		switch ch {
		case ' ', '\r', '\n', '\t':
		case '{', '}', '[', ']', ',', ':':
			v.punct(ch)
		case '"':
			var f JSONString
			m := c.p.spec.Strings.read(b[v.pos:], nil, true, nil, &f, c.p.spec.TextMarks)
			v.pos += f.End
			if !f.Closed {
				return false
			}
			v.pos++
			if v.stringToken(out, JSONSpan{start + 1, v.pos - 1}, m, f.Escaped) {
				return true
			}
		default:
			if v.want != ':' {
				continue
			}
			if jsonAtomEnd(ch) {
				v.want = 0
				continue
			}
			for v.pos < len(b) && !jsonAtomEnd(b[v.pos]) {
				v.pos++
			}
			return v.atom(out, JSONSpan{start, v.pos}, InspectJSONNumberForm(b[start:v.pos]))
		}
	}
	return false
}
