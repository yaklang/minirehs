package ragel

import "unicode/utf8"

// RequestValue is one case-preserving form layer. Each byte has a
// source position and spelling. Text and compatibility views consume the
// same octets without reparsing triplets. Storage belongs to the caller.
type RequestValue struct {
	RawStart, RawEnd int
	RawMask          [4]uint64
	Equal            int  // first decoded '=' relative to the decoded value, -1 if absent
	Identifier       bool // the preceding token matches [A-Za-z][A-Za-z0-9_]*
	Status           GrammarStatus
	view             PercentProjection
	origin           []uint16
}

const (
	requestEscape uint16 = 1 << 15
	requestPlus   uint16 = 1 << 14
	requestOffset        = requestPlus - 1
)

// Text is conclusive for a strict consumer with the same plus and NUL
// spelling. A failed or incomplete projection never admits a prefix.
func (v *RequestValue) Text(p *PercentPlan) ([]byte, [4]uint64, bool) {
	b, m, ok, known := v.view.Read(p)
	return b, m, ok && known && v.Status&Overflow == 0
}

func (v *RequestValue) Changed() bool {
	return v.view.ok && (v.view.trace.literalPlus || len(v.view.data) != v.RawEnd-v.RawStart)
}

// Span maps a derived half-open interval to this layer's input.
func (v *RequestValue) Span(start, end int) (GrammarSpan, bool) {
	if !v.view.ok || start < 0 || end < start || end > len(v.origin) {
		return GrammarSpan{}, false
	}
	pos := func(i int) int {
		if i == len(v.origin) {
			return v.RawEnd
		}
		return v.RawStart + int(v.origin[i]&requestOffset)
	}
	return GrammarSpan{Start: start, End: end, RawStart: pos(start), RawEnd: pos(end)}, true
}

type requestValueState struct {
	RequestValue
	data      []byte
	positions []uint16
	digit     byte
	pending   int
	transient bool
	// A malformed escape can emit a pending pair and one current byte.
	// This queue is drained after every transition, including EOF.
	emitCount, escapedWidth uint8
	emission                [3]byte
	omitOffsets             bool // optional only for text consumers that defer no source lookups
}

func (s *requestValueState) begin(p *PercentPlan, base int, data []byte, positions []uint16) {
	*s = requestValueState{data: data, positions: positions, RequestValue: RequestValue{RawStart: base, RawEnd: base, Equal: -1,
		view: PercentProjection{plan: p, data: data[:0]}, origin: positions[:0]}}
}

func (s *requestValueState) emit(c byte, at int, kind uint16) {
	v := &s.view
	n := len(v.data)
	if !s.transient && (n >= len(s.data) || !s.omitOffsets && (n >= len(s.positions) || at > int(requestOffset))) {
		s.Status |= Overflow
		return
	}
	if kind == requestEscape {
		switch c {
		case 0:
			v.trace.escapedNUL = true
		case '+':
			v.trace.escapedPlus = true
		}
		c = byte(v.plan.escaped[c])
	} else {
		if c == '+' {
			v.trace.literalPlus = true
			kind = requestPlus
		}
		if c == 0 {
			v.trace.rawNUL = true
		}
		if c != '%' {
			c = byte(v.plan.literal[c])
		}
	}
	if s.transient {
		if s.emitCount >= 3 {
			s.Status |= Overflow
			return
		}
		if kind == requestEscape {
			s.escapedWidth |= 1 << s.emitCount
		}
		s.emission[s.emitCount] = c
		s.emitCount++
		v.mask[c>>6] |= 1 << (c & 63)
		if v.words != nil {
			v.words.Push(c)
		}
		return
	}
	if s.Equal < 0 {
		switch {
		case c == '=':
			s.Equal = n
		case n == 0:
			s.Identifier = isAlphaASCII(c)
		case c != '_' && !isAlphaASCII(c) && (c < '0' || c > '9'):
			s.Identifier = false
		}
	}
	v.mask[c>>6] |= 1 << (c & 63)
	v.data = append(v.data, c)
	if v.words != nil {
		v.words.Push(c)
	}
	if !s.omitOffsets {
		s.origin = append(s.origin, uint16(at)|kind)
	}
}

func (s *requestValueState) flush(at int) {
	if s.pending == 0 {
		return
	}
	s.Status |= Invalid | Recovered
	s.view.trace.malformed = true
	s.emit('%', at-s.pending, 0)
	if s.pending == 2 {
		s.emit(s.digit, at-1, 0)
	}
	s.pending = 0
}

func (s *requestValueState) put(c byte) {
	at := s.RawEnd - s.RawStart
	s.RawEnd++
	s.RawMask[c>>6] |= 1 << (c & 63)
	if s.Status&Overflow != 0 {
		return
	}
	if s.pending != 0 {
		if d := syntaxBytes[c].hex; d < 16 {
			if s.pending == 1 {
				s.digit = c
				s.pending = 2
				return
			}
			s.emit(syntaxBytes[s.digit].hex<<4|d, at-2, requestEscape)
			s.pending = 0
			return
		}
		s.flush(at)
	}
	if s.view.plan.literal[c] == percentEscape {
		s.pending = 1
	} else {
		s.emit(c, at, 0)
	}
}

func (s *requestValueState) finish() RequestValue {
	s.flush(s.RawEnd - s.RawStart)
	v := &s.view
	v.ok = s.Status&Overflow == 0
	v.valid = v.ok && (v.mask[2]|v.mask[3] == 0 || utf8.Valid(v.data))
	if !v.ok {
		v.data, s.origin = nil, nil
	}
	return s.RequestValue
}

// WithoutNUL projects a compact literal-plus ASCII spelling or a strict
// form spelling using the selected output alphabet. Raw and escaped NUL
// admission are independent. No NUL means this view was not requested.
func (v *RequestValue) WithoutNUL(dst []byte, p *PercentPlan, allowRaw bool) ([]byte, bool) {
	t := &v.view.trace
	if p == nil || !v.view.ok || !t.rawNUL && !t.escapedNUL || t.rawNUL && !allowRaw ||
		t.malformed && !p.options.AllowMalformed {
		return nil, false
	}
	n := 0
	for i, c := range v.view.data {
		if c == 0 {
			continue
		}
		if v.origin[i]&requestPlus != 0 && !p.options.PlusAsSpace {
			c = '+'
		} else if c == '+' && v.origin[i]&requestEscape != 0 && p.options.EscapedPlusAsSpace {
			c = ' '
		}
		if p.options.Reject[c>>6]&(1<<(c&63)) != 0 || n == len(dst) {
			return nil, false
		}
		dst[n] = c
		n++
	}
	return dst[:n], !p.options.RequireUTF8 || utf8.Valid(dst[:n])
}

// UnicodeASCII accepts literal %u00HH spellings in this layer only.
// A percent or digit produced by another triplet cannot complete one.
func (v *RequestValue) UnicodeASCII(dst []byte) ([]byte, bool) {
	if !v.view.ok || !v.view.trace.malformed {
		return nil, false
	}
	b := v.view.data
	n, changed := 0, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		check := v.origin[i]&requestEscape != 0
		if !check && c == '%' && len(b)-i >= 6 && (b[i+1]|32) == 'u' && b[i+2] == '0' && b[i+3] == '0' &&
			v.origin[i+5]&requestEscape == 0 && int(v.origin[i+5]&requestOffset)-int(v.origin[i]&requestOffset) == 5 {
			if u, ok := escapeOctet(b[i+4:]); ok {
				c = byte(u)
				i += 5
				changed, check = true, true
			}
		}
		if n == len(dst) || check && (c < 0x20 || c >= 0x7f) {
			return nil, false
		}
		dst[n] = c
		n++
	}
	return dst[:n], changed
}

// LegacyASCII projects a printable ASCII spelling from an already
// decoded byte sequence with noncanonical two- or three-byte units.
func (v *RequestValue) LegacyASCII(dst []byte) ([]byte, bool) {
	if !v.view.ok || v.view.trace.malformed || v.view.valid || len(v.view.data) > len(dst) {
		return nil, false
	}
	b := v.view.data
	n := 0
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case c < 0x80:
		case c&0xfe == 0xc0 && len(b)-i >= 2 && b[i+1]&0xc0 == 0x80:
			c = (c&1)<<6 | b[i+1]&0x3f
			i++
		case c == 0xe0 && len(b)-i >= 3 && b[i+1]&0xfe == 0x80 && b[i+2]&0xc0 == 0x80:
			c = (b[i+1]&1)<<6 | b[i+2]&0x3f
			i += 2
		default:
			return nil, false
		}
		if c < 0x20 || c >= 0x7f || n == len(dst) {
			return nil, false
		}
		dst[n] = c
		n++
	}
	return dst[:n], n < len(b)
}
