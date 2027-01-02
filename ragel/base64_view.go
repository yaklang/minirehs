package ragel

import "unicode/utf8"

// Base64Head is a bounded lexical lookahead on a complete field. It
// accepts either spelling of sextets 62 and 63 independently. Unlike a
// TransferToken, this is a permissive transport view and never proves
// canonical spelling. Its continuation borrows only the unconsumed tail.
type Base64Head struct {
	buf           [9]byte
	end, digits   int
	padding       int
	bytes, groups int
	valid         bool
	tail          []byte
}

// Base64Lookahead consumes up to three complete groups and any partial
// final group within the window. All prefix projections use those bytes.
// The padding suffix is inspected once. A failed later group does not
// invalidate an already complete, shorter lookahead.
func Base64Lookahead(src []byte) Base64Head {
	var h Base64Head
	n := len(src)
	for n > 0 && src[n-1] == '=' {
		n--
	}
	h.digits, h.padding = n, len(src)-n
	cut := min(n, 12)
	h.valid = cut%4 != 1
	for h.end+4 <= cut {
		a, b, c, ok := looseQuartet(src[h.end:])
		if !ok {
			h.valid = false
			return h
		}
		i := h.bytes
		h.buf[i], h.buf[i+1], h.buf[i+2] = a, b, c
		h.end += 4
		h.bytes += 3
		h.groups++
	}
	if h.end < cut && h.valid {
		a, b, k := looseTail(src[h.end:cut])
		if k == 0 {
			h.valid = false
			return h
		}
		h.buf[h.bytes] = a
		if k == 2 {
			h.buf[h.bytes+1] = b
		}
		h.bytes += k
		h.end = cut
	}
	h.tail = src[h.end:n:n]
	return h
}

func looseQuartet(q []byte) (byte, byte, byte, bool) {
	_ = q[3]
	a, b, c, d := tokenSextets[q[0]], tokenSextets[q[1]], tokenSextets[q[2]], tokenSextets[q[3]]
	return byte(a<<2 | (b&63)>>4), byte(b<<4 | (c&63)>>2), byte(c<<6 | d&63), a|b|c|d < 256
}

func looseTail(q []byte) (byte, byte, int) {
	if len(q) < 2 || len(q) > 3 {
		return 0, 0, 0
	}
	a, b := tokenSextets[q[0]], tokenSextets[q[1]]
	if a|b >= 256 {
		return 0, 0, 0
	}
	first := byte(a<<2 | (b&63)>>4)
	if len(q) == 2 {
		return first, 0, 1
	}
	c := tokenSextets[q[2]]
	if c >= 256 {
		return 0, 0, 0
	}
	return first, byte(b<<4 | (c&63)>>2), 2
}

func (h *Base64Head) Digits() int  { return h.digits }
func (h *Base64Head) Padding() int { return h.padding }

// Groups reports committed full groups without deciding anything about
// the remainder of the spelling.
func (p *TransferPlan) Groups(h *Base64Head, n int) bool {
	if h == nil || p == nil || n < 1 || n > h.groups {
		return false
	}
	for _, c := range h.buf[:3*n] {
		if !p.ok[c] {
			return false
		}
	}
	return true
}

func (p *TransferPlan) validHead(h *Base64Head) bool {
	if h == nil || p == nil || !h.valid || h.digits%4 == 1 || h.bytes == 0 {
		return false
	}
	for _, c := range h.buf[:h.bytes] {
		if !p.ok[c] {
			return false
		}
	}
	return true
}

// UTF8Prefix checks a bounded view and permits a valid but unfinished
// final rune. A malformed prefix always fails, even at a chunk boundary.
func (p *TransferPlan) UTF8Prefix(h *Base64Head) bool {
	if !p.validHead(h) {
		return false
	}
	b := h.buf[:h.bytes]
	for len(b) > 0 {
		if b[0] < utf8.RuneSelf {
			b = b[1:]
			continue
		}
		if !utf8.FullRune(b) {
			return true
		}
		r, n := utf8.DecodeRune(b)
		if r == utf8.RuneError && n == 1 {
			return false
		}
		b = b[n:]
	}
	return true
}

// ContinueBase64 emits the already decoded head and advances through the
// tail. No bytes from the prefix or trailing padding are decoded twice.
// Unlike Decode, non-zero unused bits and mixed alphabets are accepted.
// The caller selects the padding profile before requesting this view.
func (p *TransferPlan) ContinueBase64(h *Base64Head, dst []byte) (int, GrammarStatus) {
	if !p.validHead(h) || h.digits+h.padding > p.max64 {
		return 0, Invalid
	}
	if h.digits/4*3+max(0, h.digits%4-1) > len(dst) {
		return 0, Overflow
	}
	n := copy(dst, h.buf[:h.bytes])
	src := h.tail
	for len(src) >= 4 {
		a, b, c, ok := looseQuartet(src)
		if !ok || !p.ok[a] || !p.ok[b] || !p.ok[c] {
			return n, Invalid
		}
		dst[n], dst[n+1], dst[n+2] = a, b, c
		n += 3
		src = src[4:]
	}
	if len(src) > 0 {
		a, b, k := looseTail(src)
		if k == 0 || !p.ok[a] || k == 2 && !p.ok[b] {
			return n, Invalid
		}
		dst[n] = a
		if k == 2 {
			dst[n+1] = b
		}
		n += k
	}
	return n, 0
}
