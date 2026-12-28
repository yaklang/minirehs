package ragel

import (
	"bytes"
	"unicode/utf8"
)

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
	// FieldDoublePercent applies exactly two strict percent decoders.
	// Plus remains literal. A nested triplet takes one source edit.
	FieldDoublePercent
	// FieldHTMLReferences expects every ampersand to start a terminated
	// reference. It accepts amp, lt, gt, quot, apos and decimal or hex
	// Unicode scalars with at most eight digits. NUL and the C1 range
	// require HTML error recovery and stop the field. No entity lookup
	// or recursive substitution is performed.
	FieldHTMLReferences
)

// MaxSyntaxEdits is the default limit on edit runs, independent of input
// length. Adjacent substitutions and substitutions with a constant gap
// of unchanged bytes share the same entry.
const MaxSyntaxEdits = 64

// MaxFieldEditRuns is the largest per-decoder budget for MaxFieldEdits.
const MaxFieldEditRuns = 1024

// FieldSyntax is borrowed until the next scan. The prefix before the first
// escape is shared with the raw state. A malformed escape stops only this
// optional layer, leaving the raw and generic normalized tracks available.
type FieldSyntax struct {
	Summary  *SyntaxSummary
	Encoding FieldEncoding
	// ErrorAt is the zero-based input start of an invalid or unfinished
	// escape, the EOF offset for a short Base64 quartet, or -1.
	ErrorAt      int
	Changes      uint32 // source substitutions after composing escapes, before any Base64 step
	Mapped       uint32 // number of prefix bytes with known raw coordinates
	MapLimited   bool
	count, limit uint16
	edits        [MaxSyntaxEdits]syntaxEdit
	extra        *fieldEditPages
}

type syntaxEdit struct {
	start, count uint32
	in, out      uint8
	gap          uint16
}

// EditRuns returns the number of source mapping runs stored so far.
// A run can represent many substitutions. Check MapLimited separately
// to tell whether the decoder needed additional runs.
func (p *FieldSyntax) EditRuns() int { return int(p.count) }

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
	runs := p.edits[:]
	if p.count <= MaxSyntaxEdits {
		runs = runs[:p.count]
	} else {
		runs, delta = p.mappingPage(i)
	}
	for _, e := range runs {
		if i < e.start {
			break
		}
		a, b, gap := uint32(e.in), uint32(e.out), uint32(e.gap)
		stride := b + gap
		d := i - e.start
		// There is no implicit gap after the last edit. A new run
		// can start immediately after its final substitution.
		if d >= e.count*stride-gap {
			delta += e.count * (a - b)
			continue
		}
		k := d / stride
		if d-k*stride < b {
			offset := e.start + delta + k*(a+gap)
			if last {
				offset += a
			}
			return offset
		}
		// An unchanged byte between the k-th and (k+1)-st edits.
		delta += (k + 1) * (a - b)
		break
	}
	if last {
		i++
	}
	return i + delta
}

func (p *FieldSyntax) hasEditOverlap(start, end uint32) bool {
	if p == nil || p.count == 0 || start >= end {
		return false
	}
	if p.MapLimited {
		return true
	}
	runs := p.edits[:]
	if p.count <= MaxSyntaxEdits {
		runs = runs[:p.count]
	} else {
		runs, _ = p.mappingPage(end - 1)
	}
	for i := len(runs) - 1; i >= 0; i-- {
		e := runs[i]
		b, gap := uint32(e.out), uint32(e.gap)
		stride := b + gap
		stop := e.start + e.count*stride - gap
		if stop <= start {
			break
		}
		if e.start >= end {
			continue
		}
		if gap == 0 {
			return true
		}
		k := uint32(0)
		if start > e.start {
			k = (start - e.start) / stride
		}
		for ; k < e.count; k++ {
			es := e.start + k*stride
			if es >= end {
				break
			}
			if es+b > start {
				return true
			}
		}
	}
	return false
}

func (p *FieldSyntax) edit(pos uint32, in, out uint8) {
	p.Changes++
	if in == out || p.MapLimited {
		return
	}
	if p.count != 0 {
		j := int(p.count) - 1
		var x *syntaxEdit
		if j < MaxSyntaxEdits {
			x = &p.edits[j]
		} else {
			x = &p.extra[j/MaxSyntaxEdits-1].runs[j%MaxSyntaxEdits]
		}
		if x.in == in && x.out == out {
			if x.count == 1 {
				gap := pos - x.start - uint32(out)
				if gap <= 1<<16-1 {
					x.gap = uint16(gap)
					x.count++
					return
				}
			} else if x.start+x.count*(uint32(out)+uint32(x.gap)) == pos {
				x.count++
				return
			}
		}
	}
	if p.count == p.limit {
		p.MapLimited = true
		p.Mapped = pos
		return
	}
	e := syntaxEdit{start: pos, count: 1, in: in, out: out}
	if p.count < MaxSyntaxEdits {
		p.edits[p.count] = e
	} else {
		p.appendMapped(e)
	}
	p.count++
}

type syntaxFieldState struct {
	dst     *SyntaxState // second grammar only when the raw view is retained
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
	only        uint8
	profile     uint8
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
	fieldReference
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
		s.editOwner = nil
		return
	}
	if s.field == nil {
		s.field = new(syntaxFieldState)
	}
	p := s.field
	s.editOwner = &p.view
	if !s.fieldOnly && p.dst == nil {
		p.dst = new(SyntaxState)
	}
	if !s.fieldOnly {
		p.dst.prepareObservers(s.opts)
		p.dst.editOwner = &p.view
	}
	p.resetDecoder(s.opts.Field, s.opts.MaxFieldEdits)
}

func (p *syntaxFieldState) resetDecoder(mode FieldEncoding, limit int) {
	p.decoder = fieldLexer{mode: mode}
	// The edit log is private. Each new entry is fully initialized
	// before count advances, and RawRange only reads the live prefix.
	v := &p.view
	if limit == 0 {
		limit = MaxSyntaxEdits
	}
	v.limit = uint16(limit)
	v.Summary, v.Encoding, v.ErrorAt = nil, mode, -1
	v.count, v.Changes, v.Mapped, v.MapLimited = 0, 0, 0, false
}

// A single-view plan hands the existing parser and unfinished token
// to the field decoder at its first change. A dual-view plan continues
// both parsers from the common prefix.
func (s *SyntaxState) fieldTarget() *SyntaxState {
	if s.fieldOnly {
		return s
	}
	return s.field.dst
}

func (s *SyntaxState) forkField() {
	// Only once per transformed field. The raw observer is never called a
	// second time for the derived stream. All stacks are value types.
	if s.fieldOnly {
		return
	}
	s.forkInto(s.field.dst)
}

func (s *SyntaxState) forkInto(d *SyntaxState) {
	// Until the first token commits, the only prefix state is in the
	// lexer, which the decoder copies separately. Reset just the live
	// observers instead of copying all parser stacks. This always
	// applies to Base64, which starts with the first input byte.
	if s.out.Tokens == 0 {
		tokRaw, tokLen := s.tokRaw, s.tokLen
		decCursor, openLen, openBuf := s.decCursor, s.openLen, s.openBuf
		d.opts, d.observe, d.reduce, d.lexReduce = s.opts, nil, s.reduce, s.lexReduce
		d.opts.Field, d.opts.FieldAlternatives = FieldIdentity, 0
		d.opts.SuffixStart = 0
		d.opts.FieldProfile, d.opts.FieldGrams = false, false
		d.Reset()
		d.tokRaw, d.tokLen = tokRaw, tokLen
		d.decCursor, d.openLen, d.openBuf = decCursor, openLen, openBuf
		if s.field != nil {
			d.editOwner = &s.field.view
		}
		return
	}
	d.opts, d.reduce, d.lexReduce = s.opts, s.reduce, s.lexReduce
	d.syntaxProgress = s.syntaxProgress
	if s.field != nil {
		d.editOwner = &s.field.view
	}
	copy(d.containers[:], s.containers[:s.json.depth])
	copy(d.elements[:], s.elements[:s.markup.depth])
	copy(d.scriptStack[:], s.scriptStack[:s.js.depth])
	copy(d.styleStack[:], s.styleStack[:s.css.depth])
	copy(d.sqlStack[:], s.sqlStack[:s.sql.depth])
	if s.opts.ResourceRelations {
		*d.resources = *s.resources
	}
	if s.opts.JavaScriptRelations {
		*d.scriptRelations = *s.scriptRelations
		if branch := d.scriptBranch; branch != nil {
			if s.scriptBranch != nil && s.scriptBranch.active {
				*branch = *s.scriptBranch
			} else {
				branch.active = false
			}
		}
	}
	if s.opts.MarkupRelations {
		*d.markupRelations = *s.markupRelations
	}
	if s.opts.Footprint {
		*d.footprint = *s.footprint
	}
	if s.opts.Sequence {
		*d.sequence = *s.sequence
	}
	if s.opts.HTMLAttributes {
		*d.htmlAttributes = *s.htmlAttributes
	}
	if s.opts.XMLContent {
		*d.xmlContent = *s.xmlContent
	}
	if s.opts.SQLRelations {
		*d.relations = *s.relations
	}
	if s.opts.InnerLanguages != 0 {
		// The prefix may end inside a string. Keep both child stacks
		// independent after the first decoding change.
		*d.inner = *s.inner
	}
	d.observe, d.field = nil, nil
	d.alternatives, d.opts.FieldAlternatives = nil, 0
	d.opts.SuffixStart = 0
	d.profile, d.opts.FieldProfile = nil, false
	d.opts.FieldGrams = false
	d.opts.Field = FieldIdentity
}

func (s *SyntaxState) finishField(l *fieldLexer, partial bool) {
	v := &s.field.view
	if l.state == fieldPrefix {
		v.Summary = &s.out
		v.Mapped = uint32(min(s.out.Bytes, uint64(s.opts.MaxBytes)))
		resolveFieldSpans(s, v)
		return
	}
	if l.state != fieldText || l.mode == FieldDoublePercent && l.bits != 0 {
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
	d := s.fieldTarget()
	v.Summary = d.finish(&l.lex, uint64(l.pos), partial)
	resolveFieldSpans(d, v)
}

func resolveFieldSpans(d *SyntaxState, v *FieldSyntax) {
	if d == nil || v == nil {
		return
	}
	if d.opts.HTMLAttributes && d.htmlAttributes != nil {
		d.htmlAttributes.resolveRaw(v)
	}
	if d.opts.ResourceRelations && d.resources != nil {
		d.resources.resolveRaw(v)
	}
}

// startsField reports when a decoder needs its own parser. This includes
// the first possibly malformed escape or non-string JSON byte.
func startsField(mode FieldEncoding, b byte) bool {
	switch mode {
	case FieldJSONString:
		return b == '\\' || b == '"' || b < 0x20
	case FieldHTMLReferences:
		return b == '&'
	default:
		return mode == FieldPercentBase64 || b == '%' || mode == FieldForm && b == '+'
	}
}

// Push the projected byte(s) directly to the second lexer. No field
// buffer, lookahead or replay of the prefix is required.
func (l *fieldLexer) push(b byte, i uint32, raw *syntaxLexer, s *SyntaxState) {
	if l.state == fieldFailed {
		return
	}
	json := l.mode == FieldJSONString
	if l.state == fieldPrefix {
		if !startsField(l.mode, b) {
			return
		}
		s.forkField()
		l.lex, l.pos, l.state = *raw, i, fieldText
	}
	if l.mode == FieldHTMLReferences {
		if l.state == fieldReference {
			if u := l.reference(b); u >= 0 {
				l.emitRune(s, i, u)
			}
			return
		}
		if b == '&' {
			l.from, l.state, l.units, l.bits, l.pad = i, fieldReference, 0, 0, 0
			return
		}
		l.emitByte(s, b)
		return
	}
	switch l.state {
	case fieldText:
		if l.mode != FieldDoublePercent || l.bits == 0 {
			l.from = i
		}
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
			l.state, l.value = fieldHex3, 0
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
			l.emitRune(s, i, u)
			return
		}
		if l.mode == FieldPercentBase64 {
			s.field.view.edit(l.units, 3, 1)
		} else if l.mode != FieldDoublePercent {
			s.field.view.edit(l.pos, 3, 1)
		}
		b = byte(l.value)
	}
	if l.mode == FieldDoublePercent {
		// Keep the first raw offset while the inner decoder is waiting.
		// Each of its three input bytes can itself be an outer escape.
		if l.bits != 0 {
			x := unhexByte(b)
			if x < 0 {
				l.state = fieldFailed
				return
			}
			if l.bits == 1 {
				l.bits, l.pad = 2, byte(x)<<4
				return
			}
			l.bits, b = 0, l.pad|byte(x)
		} else if b == '%' {
			l.bits = 1
			return
		}
		if i != l.from {
			s.field.view.edit(l.pos, uint8(i-l.from+1), 1)
		}
	} else if l.mode == FieldPercentBase64 {
		var ok bool
		b, ok = l.sextet(b)
		if !ok {
			return
		}
	}
	l.emitByte(s, b)
}

func (l *fieldLexer) emitByte(s *SyntaxState, b byte) {
	if s.opts.FieldProfile {
		s.profile.push(b)
	}
	l.lex.push(b, l.pos, s.fieldTarget())
	l.pos++
}

func (l *fieldLexer) emitRune(s *SyntaxState, i uint32, u rune) {
	var buf [utf8.UTFMax]byte
	n := utf8.EncodeRune(buf[:], u)
	s.field.view.edit(l.pos, uint8(i-l.from+1), uint8(n))
	for _, c := range buf[:n] {
		l.emitByte(s, c)
	}
}

// Reuse the Base64 carry and counter for the mutually exclusive reference
// decoder. bits holds the radix (0 for a name, 1 just after '#'), pad
// counts digits and units accumulates either a scalar or a short name.
func (l *fieldLexer) reference(b byte) rune {
	if b == ';' {
		l.state = fieldText
		u := rune(l.units)
		if l.bits == 0 {
			switch l.units {
			case 'a'<<16 | 'm'<<8 | 'p':
				return '&'
			case 'l'<<8 | 't':
				return '<'
			case 'g'<<8 | 't':
				return '>'
			case 'q'<<24 | 'u'<<16 | 'o'<<8 | 't':
				return '"'
			case 'a'<<24 | 'p'<<16 | 'o'<<8 | 's':
				return '\''
			}
		} else if u != 0 && utf8.ValidRune(u) && (u < 0x80 || u > 0x9f) {
			return u
		}
		l.state = fieldFailed
		return -1
	}
	if l.bits == 0 {
		if b == '#' && l.pad == 0 {
			l.bits = 1
		} else if b >= 'a' && b <= 'z' && l.pad < 4 {
			l.units = l.units<<8 | uint32(b)
			l.pad++
		} else {
			l.state = fieldFailed
		}
		return -1
	}
	if l.bits == 1 {
		if b == 'x' || b == 'X' {
			l.bits = 16
			return -1
		}
		l.bits = 10
	}
	x := unhexByte(b)
	if x < 0 || byte(x) >= l.bits || l.pad >= 8 {
		l.state = fieldFailed
		return -1
	}
	l.pad++
	l.units = l.units*uint32(l.bits) + uint32(x)
	if l.units > utf8.MaxRune {
		l.state = fieldFailed
	}
	return -1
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

// consumeFieldSpan feeds a single-view, profile-free reducer on
// committed bytes. A complete triplet can start a field with an open
// token. A split or invalid one stays on the ordinary decoder.
func (tr *trackRuntime) consumeFieldSpan(data []byte, start uint32) {
	s, l := tr.grammar, &tr.fieldLex
	if l.only == 0 && (l.mode == FieldIdentity || (l.mode == FieldPercent && l.state == fieldPrefix && bytes.IndexByte(data, '%') < 0)) {
		lex := tr.lexer
		for j, b := range data {
			lex.push(b, start+uint32(j), s)
		}
		tr.lexer = lex
		return
	}
	for j := 0; j < len(data); j++ {
		b, at := data[j], start+uint32(j)
		if l.mode == FieldPercent && (l.state == fieldPrefix || l.state == fieldText) {
			if b == '%' {
				if len(data)-j < 3 || !isHexByte(data[j+1]) || !isHexByte(data[j+2]) {
					l.push(b, at, &tr.lexer, s)
					continue
				}
				if l.state == fieldPrefix {
					l.lex, l.pos, l.state = tr.lexer, at, fieldText
				}
				b = byte(unhexByte(data[j+1])<<4 | unhexByte(data[j+2]))
				l.value = uint16(b)
				s.field.view.edit(l.pos, 3, 1)
				j += 2
			} else if l.state == fieldPrefix {
				tr.lexer.push(b, at, s)
				continue
			}
			l.from = at
			l.lex.push(b, l.pos, s)
			l.pos++
			continue
		}
		if l.state == fieldFailed && l.only != 0 {
			return
		}
		if l.mode != FieldIdentity {
			l.push(b, at, &tr.lexer, s)
		}
		if l.only == 0 || l.state == fieldPrefix {
			tr.lexer.push(b, at, s)
		}
	}
}
