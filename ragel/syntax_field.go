package ragel

import "unicode/utf8"

// FieldEncoding requests a context-specific decoding path on a raw
// syntax track. Percent escapes preserve case. Form encoding additionally
// maps literal plus to space. JSON expects the contents of a JSON string,
// without its surrounding quotes. No scheme is inferred from the bytes.
type FieldEncoding uint8

const (
	FieldIdentity FieldEncoding = iota
	FieldPercent
	FieldForm
	FieldJSONString
	// FieldPercentBase64 expects the entire field to be a standard,
	// padded Base64 value after percent decoding. No URL-safe alphabet,
	// whitespace folding or heuristic substring selection is applied.
	FieldPercentBase64
)

const MaxSyntaxEdits = 64

// FieldSyntax is borrowed until the next scan. The prefix before the first
// escape is shared with the raw state. A malformed escape stops only this
// optional layer, leaving the raw and generic normalized tracks available.
type FieldSyntax struct {
	Summary  *SyntaxSummary
	Encoding FieldEncoding
	// ErrorAt is the zero-based input start of an invalid or unfinished
	// escape, the EOF offset for a short Base64 quartet, or -1.
	ErrorAt    int
	Changes    uint32 // explicit escape substitutions before any Base64 step
	Mapped     uint32 // number of prefix bytes with known raw coordinates
	MapLimited bool
	count      uint8
	edits      [MaxSyntaxEdits]syntaxEdit
}

type syntaxEdit struct {
	start, count uint32
	in, out      uint8
}

// RawRange projects a nonempty half-open interval back into this field's
// source bytes. A portion of a UTF-8 scalar produced by an escape covers
// the entire escape (including both surrogates for a pair).
func (p *FieldSyntax) RawRange(start, end uint32) (from, to uint32, ok bool) {
	if p == nil || p.Summary == nil || start >= end || end > p.Mapped {
		return 0, 0, false
	}
	last := end - 1
	if p.Encoding == FieldPercentBase64 {
		// Each decoded byte uses two adjacent sextets. Do not attribute
		// the result to the entire quartet or to its padding.
		start += start / 3
		last += last/3 + 1
	}
	return p.offset(start, false), p.offset(last, true), true
}

func (p *FieldSyntax) offset(i uint32, last bool) uint32 {
	var delta uint32
	for _, e := range p.edits[:p.count] {
		if i < e.start {
			break
		}
		a, b := uint32(e.in), uint32(e.out)
		if k := (i - e.start) / b; k < e.count {
			if last {
				k++
			}
			return e.start + delta + k*a
		}
		delta += e.count * (a - b)
	}
	if last {
		i++
	}
	return i + delta
}

func (p *FieldSyntax) edit(pos uint32, in, out uint8) {
	p.Changes++
	if in == out || p.MapLimited {
		return
	}
	if p.count != 0 {
		x := &p.edits[p.count-1]
		if x.in == in && x.out == out && x.start+x.count*uint32(out) == pos {
			x.count++
			return
		}
	}
	if int(p.count) == len(p.edits) {
		p.MapLimited = true
		p.Mapped = pos
		return
	}
	p.edits[p.count] = syntaxEdit{pos, 1, in, out}
	p.count++
}

type syntaxFieldState struct {
	dst     SyntaxState
	view    FieldSyntax
	decoder fieldLexer // independent incremental input
}

// fieldLexer is pointer-free and has the same layout in stream_fast.h.
// 'state' is shared across native batches and Go action boundaries.
type fieldLexer struct {
	lex         syntaxLexer
	pos, from   uint32
	value, high uint16
	mode        FieldEncoding
	state       uint8
	bits, pad   uint8
	units       uint32
}

const (
	fieldPrefix uint8 = iota
	fieldText
	fieldEscape
	fieldHex1
	fieldHex2
	fieldHex3
	fieldHex4
	fieldLowSlash
	fieldLowU
	fieldFailed
)

// FieldSyntax returns nil if the layer was disabled or has not finished.
func (s *SyntaxState) FieldSyntax() *FieldSyntax {
	if s == nil || !s.done || s.opts.Field == FieldIdentity || s.field == nil {
		return nil
	}
	return &s.field.view
}

func (sc *Scratch) FieldSyntax() *FieldSyntax {
	if sc == nil || sc.rawTrack.lexer.limit == 0 {
		return nil
	}
	return sc.rawTrack.grammar.FieldSyntax()
}

func (s *SyntaxState) prepareField() {
	if s.opts.Field == FieldIdentity {
		return
	}
	if s.field == nil {
		s.field = new(syntaxFieldState)
	}
	p := s.field
	p.decoder = fieldLexer{mode: s.opts.Field}
	p.view.Summary = nil
	p.view.Encoding = s.opts.Field
	p.view.ErrorAt = -1
	p.view.count, p.view.Changes, p.view.Mapped, p.view.MapLimited = 0, 0, 0, false
}

func (s *SyntaxState) forkField() {
	// Only once per transformed field. The raw observer is never called a
	// second time for the derived stream. All stacks are value types.
	d := &s.field.dst
	*d = *s
	d.observe, d.field = nil, nil
	d.opts.Field = FieldIdentity
}

func (s *SyntaxState) finishField(l *fieldLexer, partial bool) {
	v := &s.field.view
	if l.state == fieldPrefix {
		v.Summary = &s.out
		v.Mapped = uint32(min(s.out.Bytes, uint64(s.opts.MaxBytes)))
		return
	}
	if l.state != fieldText {
		if !partial || l.state == fieldFailed {
			v.ErrorAt = int(l.from)
		}
		partial = true
	}
	if l.mode == FieldPercentBase64 && !partial && l.units&3 != 0 {
		v.ErrorAt = int(s.out.Bytes)
		partial = true
	}
	if !v.MapLimited {
		v.Mapped = l.pos
	} else if l.mode == FieldPercentBase64 {
		v.Mapped = min(l.pos, v.Mapped*3/4)
	}
	v.Summary = s.field.dst.finish(&l.lex, uint64(l.pos), partial)
}

// Push the projected byte(s) directly to the second lexer. No field
// buffer, lookahead or replay of the prefix is required.
func (l *fieldLexer) push(b byte, i uint32, raw *syntaxLexer, s *SyntaxState) {
	if l.state == fieldFailed {
		return
	}
	json := l.mode == FieldJSONString
	if l.state == fieldPrefix {
		if json {
			if b != '\\' && b != '"' && b >= 0x20 {
				return
			}
		} else if l.mode != FieldPercentBase64 && b != '%' && (l.mode != FieldForm || b != '+') {
			return
		}
		s.forkField()
		l.lex, l.pos, l.state = *raw, i, fieldText
	}
	d := &s.field.dst
	switch l.state {
	case fieldText:
		l.from = i
		if json {
			if b == '\\' {
				l.from, l.state = i, fieldEscape
				return
			}
			if b == '"' || b < 0x20 {
				l.from, l.state = i, fieldFailed
				return
			}
		} else if b == '%' {
			l.from, l.state, l.value = i, fieldHex3, 0
			return
		} else if b == '+' && l.mode == FieldForm {
			s.field.view.edit(l.pos, 1, 1)
			b = ' '
		}
	case fieldLowSlash:
		if b != '\\' {
			l.state = fieldFailed
		} else {
			l.state = fieldLowU
		}
		return
	case fieldLowU:
		if b != 'u' {
			l.state = fieldFailed
		} else {
			l.state, l.value = fieldHex1, 0
		}
		return
	case fieldEscape:
		switch b {
		case 'u':
			l.state, l.value = fieldHex1, 0
			return
		case '\\', '/', '"':
		case 'b':
			b = '\b'
		case 'f':
			b = '\f'
		case 'n':
			b = '\n'
		case 'r':
			b = '\r'
		case 't':
			b = '\t'
		default:
			l.state = fieldFailed
			return
		}
		s.field.view.edit(l.pos, 2, 1)
		l.state = fieldText
	default:
		x := unhexByte(b)
		if x < 0 {
			l.state = fieldFailed
			return
		}
		l.value = l.value<<4 | uint16(x)
		if l.state != fieldHex4 {
			l.state++
			return
		}
		l.state = fieldText
		if json {
			u := rune(l.value)
			switch {
			case l.high != 0:
				if u < 0xdc00 || u > 0xdfff {
					l.state = fieldFailed
					return
				}
				u = 0x10000 + ((rune(l.high) - 0xd800) << 10) + (u - 0xdc00)
				l.high = 0
			case u >= 0xd800 && u <= 0xdbff:
				l.high, l.state = l.value, fieldLowSlash
				return
			case u >= 0xdc00 && u <= 0xdfff:
				l.state = fieldFailed
				return
			}
			var buf [utf8.UTFMax]byte
			n := utf8.EncodeRune(buf[:], u)
			s.field.view.edit(l.pos, uint8(i-l.from+1), uint8(n))
			for _, c := range buf[:n] {
				l.lex.push(c, l.pos, d)
				l.pos++
			}
			return
		}
		at := l.pos
		if l.mode == FieldPercentBase64 {
			at = l.units
		}
		s.field.view.edit(at, 3, 1)
		b = byte(l.value)
	}
	if l.mode == FieldPercentBase64 {
		var ok bool
		b, ok = l.sextet(b)
		if !ok {
			return
		}
	}
	l.lex.push(b, l.pos, d)
	l.pos++
}

// sextet carries only the unused low bits into the following byte.
func (l *fieldLexer) sextet(c byte) (byte, bool) {
	k := l.units & 3
	if c == '=' {
		if (k < 2 || l.bits != 0) || l.pad == 2 {
			l.state = fieldFailed
		} else {
			l.pad = uint8(k - 1)
			l.units++
		}
		return 0, false
	}
	var v byte
	switch {
	case l.pad != 0:
		l.state = fieldFailed
		return 0, false
	case c-'A' < 26:
		v = c - 'A'
	case c-'a' < 26:
		v = c - 'a' + 26
	case c-'0' < 10:
		v = c - '0' + 52
	case c == '+':
		v = 62
	case c == '/':
		v = 63
	default:
		l.state = fieldFailed
		return 0, false
	}
	l.units++
	out := l.bits | v>>(6-2*k)
	l.bits = v << (2 + 2*k)
	return out, k != 0
}
