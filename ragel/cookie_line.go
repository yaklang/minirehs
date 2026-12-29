package ragel

import "encoding/binary"

// CookieHeaders prepares an optional child cursor for HTTPHead.OpenHeader.
// Only the compact, single-lane grammar can borrow a not-yet-framed
// suffix. Other configurations use the ordinary complete-value adapter.
func (g *CookieGrammar) CookieHeaders() CookieBatch { return CookieBatch{grammar: g} }

// ResetCookieHeaders prepares a caller-owned CookieBatch for HTTPHead.OpenHeader
// without clearing its reusable native event buffer.
func (b *CookieBatch) ResetCookieHeaders(g *CookieGrammar) {
	b.cursor = CookieCursor{}
	b.grammar = g
	b.resetNative()
}

// InHeader is true between OpenHeader and CloseCookie, even after the
// last pair. Pair offsets are relative to the byte after the colon, not
// to a subsequently trimmed value.
func (b *CookieBatch) InHeader() bool { return b.cursor.wire.active || b.isInlineHeader() }

func (b *CookieBatch) canStartLine() bool {
	if b == nil {
		return false
	}
	g := b.grammar
	return g != nil && !(g.fragment != nil && g.compact == nil) && !(g.extra != nil && (g.fields.forms != nil || g.fields.objects != nil))
}

func (b *CookieBatch) startLine(raw []byte) bool {
	if !b.canStartLine() {
		return false
	}
	b.cursor = CookieCursor{p: b.grammar.fields, data: raw, wire: cookieWire{active: true, start: -1}}
	b.resetNative()
	return true
}

// OpenHeader behaves like SplitHeader except on a declared Cookie with a
// compatible grammar. In that case line and rest are nil, and InHeader
// reports true. Drain Next and call CloseCookie with the original input.
// Physical LF, NUL, the name grammar and the pair boundary share a cursor.
func (h *HTTPHead) OpenHeader(data, scratch []byte, hash bool, out *HeaderLine, control *HTTPControl, cookies *CookieBatch) (line, rest, lower []byte) {
	if h.batch != nil {
		if ln, rst, low, handled := h.batch.openHeaderNative(h, data, scratch, hash, out, control, cookies); handled {
			return ln, rst, low
		}
		h.batch.dirtyControl = true
	}
	columns := h.columns
	if columns != nil {
		columns.clear()
	}
	*control = HTTPControl{}
	line, rest, lower = h.plan.headers.split(data, scratch, hash, out, h.plan, h.maxLength, control, cookies, columns)
	if cookies == nil || !cookies.InHeader() {
		h.commitHeader(data, line, rest, out, control)
		if columns != nil && columns.action != nil {
			columns.commitLine(h.maxLength-len(data), out, rest != nil)
		}
	}
	return
}

// commitHeader only reads its control argument.
var zeroHTTPControl HTTPControl

// CloseCookie commits framing even when the caller stopped consuming
// events early. Skipped pairs cannot become a prefix of the next field.
// For full duplicate accounting the caller must drain all pair events.
func (h *HTTPHead) CloseCookie(data []byte, out *HeaderLine, cookies *CookieBatch) (line, rest []byte) {
	if cookies == nil || !cookies.InHeader() || out == nil {
		return nil, nil
	}
	if cookies.isInlineHeader() {
		return cookies.closeInlineCookie(h, data, out)
	}
	if h.batch != nil && h.batch.cookieLimit > 0 {
		h.batch.cookieLimit = 0
	}
	cur := &cookies.cursor
	value := out.Delimiter + 1
	if value <= 0 || value > len(data) || len(data)-value != len(cur.data) || (len(cur.data) > 0 && &data[value] != &cur.data[0]) {
		return nil, nil
	}
	if !cur.wire.done {
		var tmp CookieEvent
		for cookies.Next(&tmp, nil, false) {
		}
	}
	w := cur.wire
	end := value + cur.pos
	if end < len(data) {
		rest = data[end+1:]
	}
	for end > value && data[end-1] == '\r' {
		end--
	}
	line = data[:end]
	out.HasNUL = out.HasNUL || w.nul
	if w.start < 0 {
		out.ValueStart, out.ValueEnd = end, end
	} else {
		out.ValueStart, out.ValueEnd = value+w.start, value+w.end
	}
	*cur = CookieCursor{}
	cookies.resetNative()
	h.commitHeader(data, line, rest, out, &zeroHTTPControl)
	return
}

type cookieWire struct {
	start, end, skip  int
	active, done, nul bool
}

func (c *CookieCursor) advance(stop, trim int) {
	w := &c.wire
	if w.active {
		stop += w.skip
		w.skip = 0
		if stop >= len(c.data) || c.data[stop] == '\n' {
			w.end, w.done, c.pos = trim, true, stop
			return
		}
		w.end = stop + 1
	}
	c.pos = stop
	if stop < len(c.data) {
		c.pos++
	}
}

// The unprojected suffix still owns three byte classes. The vector
// filter checks all three before committing a block as uninteresting.
func (w *cookieWire) stop(b []byte) int {
	i := 0
	for len(b)-i >= 8 {
		x := binary.LittleEndian.Uint64(b[i:])
		if firstColumnMask(x^0x3b3b3b3b3b3b3b3b)|firstColumnMask(x^0x0a0a0a0a0a0a0a0a)|firstColumnMask(x) != 0 {
			break
		}
		i += 8
	}
	for ; i < len(b); i++ {
		c := b[i]
		if c == ';' || c == '\n' {
			break
		}
		if c == 0 {
			w.nul = true
		}
	}
	return i
}

// A pending whitespace run belongs to the field unless a physical
// terminator follows. Only the preceding state is saved. The common
// trailing CR takes no copying or speculative DFA transitions.
func (w *cookieWire) spaced(b []byte, i int, state uint16, lo, hi uint64, p *CookiePlan, out *CookieValue, words cookieWordState, marks windowCursor) int {
	if b[i] == '\r' && (i+1 == len(b) || b[i+1] == '\n') {
		w.skip = 1
	} else if b[i] != '\n' {
		start := -1
		var prior uint16
		var left, right, flags uint64
		for ; i < len(b) && b[i] != ';' && b[i] != '\n'; i++ {
			c := b[i]
			if cookieSpace(c) {
				if start < 0 {
					start, prior, left, right, flags = i, state, lo, hi, marks.bits
				}
			} else {
				start = -1
				if c == 0 {
					w.nul = true
				}
				if c >= 128 || p.limit > 0 && i >= p.limit {
					return i + w.stop(b[i:])
				}
			}
			marks.step(p.windows, i, c)
			if p.contains != nil && words.seen&p.contains.end == 0 {
				words.step(p.contains, c)
			}
			if state != 0 && (p.formLimit == 0 || i < p.formLimit) {
				state = p.steps.one(state, c)
			}
			lo |= uint64(1) << c
			hi |= uint64(1) << (c - 64)
		}
		if start >= 0 {
			if i < len(b) && b[i] == ';' {
				return i
			}
			w.skip = i - start
			i, state, lo, hi, marks.bits = start, prior, left, right, flags
		}
	}
	if p.limit == 0 || i <= p.limit {
		out.Known = true
		out.Mask = [2]uint64{lo, hi}
		if state == 0 || p.formLimit == 0 || i <= p.formLimit {
			out.FormsKnown = true
			out.Forms = p.forms.output[state] | marks.bits
			words.publish(p.contains, out)
		}
	}
	return i
}

// A wire object shares the borrowed single/double escape decoder. Only
// a run of physical whitespace needs a provisional transition: discard
// it at LF or EOF, otherwise commit the configured single-layer veto.
func (w *cookieWire) objectSpace(b []byte, i int, p *EncodedObjectPlan, repeated bool) (int, bool) {
	end, veto := i, false
	for end < len(b) && b[end] != '\n' && cookieSpace(b[end]) {
		veto = veto || (!repeated && p.single[b[end]])
		end++
	}
	if end == len(b) || b[end] == '\n' {
		w.skip = end - i
		return i, false
	}
	return end, veto
}
