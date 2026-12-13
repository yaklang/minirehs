package ragel

// JSONState is the token ordering part of a JSON scanner. Zero starts
// a new record. The caller owns the stack and checks the delimiter
// type, the lexical validity of each string/number and the depth at EOF.
// On a bad transition the state still advances, allowing local recovery.
// Each method returns whether the transition was allowed.
type JSONState byte

func (p JSONState) WantsKey() bool   { return p == '{' || p == 'o' }
func (p JSONState) AfterValue() bool { return p == 'v' }

// Value consumes an opening brace/bracket or 'v' for a scalar value.
func (p *JSONState) Value(kind byte) bool {
	ok := *p == 0 || *p == '[' || *p == ':' || *p == 'a'
	*p = JSONState(kind)
	return ok && (kind == '{' || kind == '[' || kind == 'v')
}
func (p *JSONState) Key() bool {
	ok := p.WantsKey()
	*p = 'k'
	return ok
}
func (p *JSONState) Colon() bool {
	ok := *p == 'k'
	*p = ':'
	return ok
}
func (p *JSONState) Comma(depth int, array bool) bool {
	ok := depth > 0 && p.AfterValue()
	*p = 'o'
	if array {
		*p = 'a'
	}
	return ok
}
func (p *JSONState) Close(c byte) bool {
	ok := p.AfterValue() || c == '}' && *p == '{' || c == ']' && *p == '['
	*p = 'v'
	return ok && (c == '}' || c == ']')
}

// JSONSyntax summarizes the local container and token structure. It is
// not a protocol validator. UTF-8 and Unicode scalar validity, duplicate
// keys, field admission and the transport envelope belong to the caller.
type JSONSyntax struct {
	Status                                                                                       SyntaxStatus
	Depth                                                                                        uint8
	Objects, Arrays, Keys, Pairs, Strings, Scalars, Numbers, Escapes, UnicodeEscapes, Recoveries uint16
	KeyBytes, StringBytes                                                                        uint32
	KeyPositions                                                                                 SyntaxPositions
}
type jsonLevel struct {
	start, key uint32
	delim      byte
}
type jsonParser struct {
	state                                       JSONState
	start, escape, content, numberAt, numberEnd uint32
	depth, number                               byte
	begun, quoted, escaped, embedded, seen      bool
	startPairs, startErrors                     uint16
}

const (
	jsonNegative byte = iota + 1
	jsonInteger
	jsonDecimal
	jsonFraction
	jsonExponent
	jsonSign
	jsonDigits
)

func (p *jsonParser) emit(s *SyntaxState, r SyntaxRole, a, b uint32) {
	if a < b {
		s.event(SyntaxJSON, r, a, b, p.depth)
	}
}
func (p *jsonParser) bad(s *SyntaxState, from, to uint32) {
	v := &s.out.JSON
	v.Recoveries++
	v.Status |= SyntaxError
	p.emit(s, RoleRecovery, from, to)
}
func (p *jsonParser) pair(s *SyntaxState, end uint32) {
	if p.depth == 0 {
		return
	}
	top := &s.containers[p.depth-1]
	if top.delim == '{' && top.key != 0 {
		s.out.JSON.Pairs++
		p.emit(s, RolePair, top.key-1, end)
		top.key = 0
	}
}

func (p *jsonParser) value(s *SyntaxState, from, to uint32) {
	if !p.state.Value('v') {
		p.bad(s, from, to)
	}
	p.emit(s, RoleValue, from, to)
	p.pair(s, to)
}

func (p *jsonParser) stringToken(s *SyntaxState, t syntaxToken) {
	v := &s.out.JSON
	c := t.key
	if p.escaped {
		p.escaped = false
		b := byte(c)
		if c&lexWord != 0 {
			b = byte(t.hint)
		}
		end := t.from + 1
		ok := t.from == p.escape+1
		switch b {
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
		case 'u':
			end = t.from + 5
			ok = ok && end <= t.to && t.hint&hintBadHex == 0
			if ok {
				v.UnicodeEscapes++
			}
		default:
			ok = false
		}
		if ok {
			v.Escapes++
			p.emit(s, RoleEscape, p.escape, end)
			p.content = end
			return
		}
		p.bad(s, p.escape, t.to)
		p.content = t.from
		if t.from == p.escape+1 {
			return
		}
	}
	switch {
	case c == '\\':
		p.emit(s, RoleStringContent, p.content, t.from)
		p.escaped = true
		p.escape = t.from
	case c == '"':
		p.quoted = false
		p.emit(s, RoleStringContent, p.content, t.from)
		p.emit(s, RoleDelimiter, t.from, t.to)
		if p.state.WantsKey() && p.depth > 0 {
			p.state.Key()
			v.Keys++
			v.KeyBytes += t.from - p.start - 1
			v.KeyPositions.add(p.start, t.to)
			s.containers[p.depth-1].key = p.start + 1
			p.emit(s, RoleKey, p.start, t.to)
		} else {
			v.Strings++
			v.StringBytes += t.from - p.start - 1
			p.value(s, p.start, t.to)
		}
	case c < 32:
		p.bad(s, t.from, t.to)
	}
}

// A number can occupy multiple tokens (sign, decimal point, exponent
// sign). A trailing e in a mixed word does not imply a complete number.
func (p *jsonParser) numberToken(s *SyntaxState, t syntaxToken) bool {
	if p.number != 0 && t.from != p.numberEnd {
		return false
	}
	c := t.key
	switch p.number {
	case 0:
		p.numberAt = t.from
		if c == '-' {
			p.number, p.numberEnd = jsonNegative, t.to
			return true
		}
	case jsonInteger:
		if c != '.' {
			return false
		}
		p.number, p.numberEnd = jsonDecimal, t.to
		return true
	case jsonExponent:
		if c == '-' || c == '+' {
			p.number, p.numberEnd = jsonSign, t.to
			return true
		}
		return false
	case jsonSign:
		if !t.number() {
			return false
		}
		p.number, p.numberEnd = jsonDigits, t.to
		return true
	case jsonNegative, jsonDecimal:
	default:
		return false
	}
	if !t.number() && t.hint&hintExponent == 0 {
		return false
	}
	if p.number != jsonDecimal && t.hint&hintLeadingZero != 0 {
		p.bad(s, t.from, t.to)
	}
	switch {
	case t.hint&hintNeedsDigits != 0:
		p.number = jsonExponent
	case t.hint&hintExponent != 0:
		p.number = jsonDigits
	case p.number == jsonDecimal:
		p.number = jsonFraction
	default:
		p.number = jsonInteger
	}
	p.numberEnd = t.to
	return true
}

func (p *jsonParser) closeNumber(s *SyntaxState) {
	if p.number == jsonInteger || p.number == jsonFraction || p.number == jsonDigits {
		s.out.JSON.Numbers++
		s.out.JSON.Scalars++
		p.value(s, p.numberAt, p.numberEnd)
	} else {
		p.bad(s, p.numberAt, p.numberEnd)
		s.out.JSON.Status |= SyntaxPartial
	}
	p.number = 0
}
func (p *jsonParser) candidate(s *SyntaxState, t syntaxToken) {
	if !p.begun {
		if p.seen || t.key == '\r' || t.key == '\n' {
			return
		}
		p.seen = true
		if t.key != '{' && t.key != '[' && s.opts.Languages != SyntaxJSON {
			return
		}
		p.begun = true
	}
	p.step(s, t)
}

func (p *jsonParser) step(s *SyntaxState, t syntaxToken) {
	v := &s.out.JSON
	if v.Status&SyntaxDepthLimit != 0 {
		return
	}
	if p.quoted {
		p.stringToken(s, t)
		return
	}
	if p.number != 0 {
		if p.numberToken(s, t) {
			return
		}
		p.closeNumber(s)
	}
	c := t.key
	switch c {
	case '\r', '\n':
		return
	case '"':
		p.start, p.content, p.quoted = t.from, t.to, true
		p.emit(s, RoleDelimiter, t.from, t.to)
	case '{', '[':
		if int(p.depth) >= s.opts.MaxDepth {
			v.Status |= SyntaxDepthLimit | SyntaxPartial
			return
		}
		if !p.state.Value(byte(c)) {
			p.bad(s, t.from, t.to)
		}
		p.emit(s, RoleDelimiter, t.from, t.to)
		s.containers[p.depth] = jsonLevel{start: t.from, delim: byte(c)}
		p.depth++
		v.Depth = max(v.Depth, p.depth)
	case '}', ']':
		if p.depth == 0 {
			p.bad(s, t.from, t.to)
			return
		}
		frame := s.containers[p.depth-1]
		if !p.state.Close(byte(c)) || frame.delim == '{' && c != '}' || frame.delim == '[' && c != ']' {
			p.bad(s, t.from, t.to)
		}
		p.depth--
		p.emit(s, RoleDelimiter, t.from, t.to)
		if frame.delim == '{' {
			v.Objects++
			p.emit(s, RoleObject, frame.start, t.to)
		} else {
			v.Arrays++
			p.emit(s, RoleArray, frame.start, t.to)
		}
		p.pair(s, t.to)
	case ':':
		if !p.state.Colon() {
			p.bad(s, t.from, t.to)
		}
		p.emit(s, RoleDelimiter, t.from, t.to)
	case ',':
		if !p.state.Comma(int(p.depth), p.depth > 0 && s.containers[p.depth-1].delim == '[') {
			p.bad(s, t.from, t.to)
		}
		p.emit(s, RoleDelimiter, t.from, t.to)
	case wordKey("true"), wordKey("false"), wordKey("null"):
		v.Scalars++
		p.value(s, t.from, t.to)
	default:
		if !p.numberToken(s, t) {
			p.bad(s, t.from, t.to)
		}
	}
}

func (p *jsonParser) finish(s *SyntaxState, complete bool) {
	if !p.begun {
		return
	}
	v := &s.out.JSON
	if complete && p.number != 0 {
		p.closeNumber(s)
	}
	closed := p.depth == 0 && p.state.AfterValue() && !p.quoted && complete
	if !closed {
		v.Status |= SyntaxPartial
	}
	if closed && v.Recoveries == p.startErrors {
		v.Status |= SyntaxComplete
	}
	strong := v.Pairs > p.startPairs || (closed && v.Recoveries == p.startErrors && (v.Arrays != 0 || v.Objects != 0))
	if strong || p.embedded && closed && v.Recoveries == p.startErrors {
		s.out.Languages |= SyntaxJSON
	} else {
		v.Status |= SyntaxAmbiguous
	}
}
