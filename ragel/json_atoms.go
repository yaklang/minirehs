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
	for i := 1; i+1 < len(raw); i++ {
		if raw[i]|32 != 'e' {
			continue
		}
		raw = raw[i+1:]
		if raw[0] == '-' || raw[0] == '+' {
			f.NegativeExponent = raw[0] == '-'
			raw = raw[1:]
		}
		if len(raw) == 0 {
			return JSONNumberForm{}
		}
		for _, c := range raw {
			if c-'0' > 9 {
				return JSONNumberForm{}
			}
			d := int(c - '0')
			if f.Exponent > (int(^uint(0)>>1)-d)/10 {
				f.ExponentOverflow = true
			} else if !f.ExponentOverflow {
				f.Exponent = f.Exponent*10 + d
			}
		}
		break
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
				if !c.Text().Closed {
					return false
				}
				return v.stringToken(out, JSONSpan{e.Start + 1, e.End - 1}, c.TextMarks(), c.Text().Escaped)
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
	switch want {
	case 'k':
		v.name, v.escaped = s, esc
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
