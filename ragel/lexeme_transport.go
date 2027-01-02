package ragel

// ASCIIHexValue returns the scanner's nibble value, or -1 for a delimiter.
func ASCIIHexValue(b byte) int {
	h := syntaxBytes[b].hex
	if h >= 16 {
		return -1
	}
	return int(h)
}

// LexemeSymbols combines the existing symbol lookahead with a field
// projection. A peek never publishes an event. Only consumed, one-octet
// form escapes are reusable by a separate decoder.
type LexemeSymbols struct {
	cursor SymbolCursor
	field  *LexemeField
	keys   *JSONKeyReader
}

// Symbols reads the same direct source as this field. Decoded input cannot
// become a second layer of the raw projection.
func (f *LexemeField) Symbols(p *SymbolPlan) LexemeSymbols {
	if !f.live() || f.mapping != nil || p == nil {
		return LexemeSymbols{}
	}
	return LexemeSymbols{cursor: p.Read(f.src), field: f}
}

func (s *LexemeSymbols) Peek() Symbol { return s.cursor.Peek() }

func (s *LexemeSymbols) Next() Symbol {
	v := s.cursor.Next()
	f := s.field
	if k := s.keys; k != nil && !k.done() && v.End > v.Start {
		// Punctuation and literal bytes are shared. The key grammar needs the
		// original wire spelling of a transformed unit, never its replacement.
		if v.Source == SymbolRaw && v.End == v.Start+1 && v.Class == ActivationASCII {
			k.push(v.Byte)
		} else {
			k.Feed(f.src[v.Start:v.End])
		}
	}
	if !f.live() || f.buf == nil {
		return v
	}
	switch v.Source {
	case SymbolPercent:
		// A malformed high octet may have been mapped to an arbitrary
		// replacement. A Unicode scalar is not a single transport byte.
		if v.End-v.Start != 3 || syntaxBytes[f.src[v.Start+1]].hex >= 8 {
			return v
		}
	case SymbolPlus:
	default:
		return v
	}
	f.put(lexemeSpan{start: f.base + v.Start, end: f.base + v.End, kind: spanForm, raw: uint64(v.Byte)})
	return v
}

// BindFormUnits lets a form consumer reuse individual committed
// transitions even if the complete normalized spelling has lost case.
// This does not authorize borrowing the whole view. FormByte checks
// each span against the original input and restores the case of a
// percent-escaped ASCII letter from its source class.
func (f *LexemeField) BindFormUnits() bool {
	if !f.live() || f.mapping == nil || !lexemeForm.foldAligned(f.mapping) {
		return false
	}
	f.form = f.src
	return true
}

var lexemeForm = CompilePercentPlan(PercentOptions{PlusAsSpace: true})

// WithForm binds a complete, immutable, single-field input. Incremental
// chunks cannot assume the same origins or decoder output coordinates.
// Returning the cursor by value keeps its borrowed input local to the caller.
func (c LexemeCursor) WithForm(src []byte, f FormSpelling) (LexemeCursor, bool) {
	if !f.Valid() || !f.origin.Owns(src) {
		c.form = attachedForm{}
		return c, false
	}
	c.form = attachedForm{src, f}
	return c, true
}

// FormByte returns a single literal form escape at a known introducer.
// Width is zero for incomplete or invalid input. A consumer crossing a
// physical cut must resume its incremental decoder instead of looking
// ahead into the following chunk. A nil cursor has no earlier producer.
func (c *LexemeCursor) FormByte(b []byte, at, view int) (value byte, width int) {
	if len(b) == 0 {
		return 0, 0
	}
	switch b[0] {
	case '%':
		width = 3
	case '+':
		width = 1
	default:
		return 0, 0
	}
	if len(b) < width {
		return 0, 0
	}
	if c != nil && uint(view) < uint(len(c.form.value)) && c.sameFormSource(b, at, width) && c.form.Valid() {
		if f := c.field; f != nil && f.work != nil && f.units.Valid() {
			f.work.BorrowedFormUnits++
		}
		return c.form.value[view], width
	}
	if c != nil && c.field.live() && at >= c.begin && at < c.end {
		f := c.field
		offset := at - f.base
		if f.owner != nil {
			if c.sameFormSource(b, at, width) {
				if s := c.take(spanForm, at, at, len(b)); s != nil {
					return byte(s.raw), s.end - at
				}
			}
		} else if f.mapping == nil && &f.src[offset] == &b[0] {
			if width > c.end-at {
				return 0, 0
			}
			if s := c.take(spanForm, at, at, len(b)); s != nil {
				return byte(s.raw), s.end - at
			}
		} else if f.mapping != nil && &f.origin[offset] == &b[0] {
			if width > c.end-at {
				return 0, 0
			}
			if uint(view) < uint(len(f.form)) {
				from, to, ok := f.mapping.TrackRawRange(TrackDecoded, view, view+1)
				if ok && from == offset && to == offset+width {
					if f.work != nil {
						f.work.BorrowedFormUnits++
					}
					v := f.form[view]
					// For ASCII letters only, the original high nibble
					// distinguishes upper (4,5) from lower (6,7).
					if width == 3 && v-'a' < 26 && b[1]-'4' <= 1 {
						v -= 'a' - 'A'
					}
					return v, width
				}
			}
		}
	}
	if width == 1 {
		return ' ', 1
	}
	x, ok := escapeOctet(b[1:])
	if !ok {
		return 0, 0
	}
	return byte(x), 3
}

// The lexical cursor already owns the source when a spelling is attached.
type attachedForm struct {
	source []byte
	FormSpelling
}

// A whole-field attachment starts at zero. A projection prepared from
// a chunk must not advance across the end of that chunk.
func (c *LexemeCursor) sameFormSource(b []byte, at, width int) bool {
	off := at
	if f := c.field; f != nil && f.owner != nil {
		if at < c.begin || at > c.end-width {
			return false
		}
		if len(c.form.source) != f.bound.width {
			off -= c.begin
		}
	}
	return off >= 0 && off <= len(c.form.source)-width && &c.form.source[off] == &b[0]
}
