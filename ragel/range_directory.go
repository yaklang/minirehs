package ragel

import "math/bits"

// Facts at the end of each token. Offsets are relative to a physical
// action spelling. Each child can select windows of the same directory
// without reclassifying its bytes, including events crossing a word edge.
type rangeMarker uint8

const (
	rangeEscape rangeMarker = iota
	rangeSpace
	rangePercent
	rangeOpener
	rangeDelimiter
	rangeDoubled
	rangeQuote
	rangeBrace
	rangeGuard
	rangeSeparator
	rangeStarter
	rangeContinued
	rangeMarkerCount
)

type rangePage [rangeMarkerCount]uint64
type rangeDirectory struct {
	pages []rangePage
	tail  uint64
}

func (d *rangeDirectory) reset() {
	d.pages, d.tail = d.pages[:0], 0
}
func (d *rangeDirectory) inherit(src *rangeDirectory) {
	d.pages = append(d.pages[:0], src.pages...)
	d.tail = src.tail
}

func (d *rangeDirectory) put(p *partitionActionsPlan, b byte, i int) {
	if i&63 == 0 {
		d.pages = append(d.pages, rangePage{})
	}
	page, bit := &d.pages[i>>6], uint64(1)<<(i&63)
	d.tail = d.tail<<8 | uint64(b)
	if p != nil {
		if p.escapes[b] {
			page[rangeEscape] |= bit
		}
		if b == p.continued {
			page[rangeContinued] |= bit
		}
		if p.utf8 && b&0xc0 != 0x80 {
			page[rangeStarter] |= bit
		}
	}
	switch b {
	case ' ':
		page[rangeSpace] |= bit
	case '[', '{':
		page[rangeOpener] |= bit
	}
	switch b {
	case ';', '|', '&', '{':
		page[rangeGuard] |= bit
	}
	switch uint16(d.tail) {
	case 0x3a3a:
		page[rangeSeparator] |= bit
	case 0x2727, 0x2222:
		page[rangeQuote] |= bit
	case 0x5c5c:
		page[rangeDoubled] |= bit
	}
	if byte(d.tail>>16) == '%' && isHexByte(byte(d.tail>>8)) && isHexByte(b) {
		page[rangePercent] |= bit
	}
	if d.tail&0xffffff == 0x245c7b {
		page[rangeBrace] |= bit
	}
	if d.tail&0xffffffffff == 0x5c222c5c22 {
		page[rangeDelimiter] |= bit
	}
}

func (d *rangeDirectory) last(mark rangeMarker, from, until int) int {
	if until <= from {
		return -1
	}
	for i := (until - 1) >> 6; i >= from>>6; i-- {
		m := d.pages[i][mark]
		if i == (until-1)>>6 {
			m &= ^uint64(0) >> (63 - ((until - 1) & 63))
		}
		if m != 0 {
			at := i*64 + 63 - bits.LeadingZeros64(m)
			if at >= from {
				return at
			}
			return -1
		}
	}
	return -1
}

// many counts non-overlapping multi-byte tokens. A boundary that cuts a
// token cannot inherit its terminal evidence from a parent scope.
func (d *rangeDirectory) many(mark rangeMarker, start, until, width, need int) bool {
	at := start + width - 1
	for at < until {
		i := at >> 6
		m := d.pages[i][mark] & (^uint64(0) << (at & 63))
		if i == (until-1)>>6 {
			m &= ^uint64(0) >> (63 - ((until - 1) & 63))
		}
		if m == 0 {
			at = (i + 1) << 6
			continue
		}
		if width == 1 {
			need -= bits.OnesCount64(m)
			at = (i + 1) << 6
		} else {
			need--
			at = i*64 + bits.TrailingZeros64(m) + width
		}
		if need <= 0 {
			return true
		}
	}
	return false
}

func (d *rangeDirectory) decisions(a *flowActionReader, p *partitionActionsPlan, start, n int, limited bool) {
	cap := a.plan.loop.decodeCap
	if limited && p != nil && p.scale > 0 && n > p.prefix && p.prefix < cap && d.many(rangeEscape, start, start+p.prefix, 1, 1+(p.prefix-1)/p.scale) {
		a.decode.probe, a.decode.short = p.prefix, true
		cap = p.prefix
	}
	end := start + min(n, cap)
	a.decode.space = d.last(rangeSpace, start, end) >= 0
	a.decode.hasHex = d.last(rangePercent, start+2, end) >= 0
	if end-start < 10 || end-start >= 512 {
		return
	}
	// The short form probe is a sibling of the decoder. It observes
	// through byte 511 of the declared view even if the density proof
	// shortened the decoder itself. Its eligibility uses the final budget.
	end = start + min(n, a.plan.loop.decodeCap, 511)
	x := &a.short
	x.container = d.last(rangeOpener, start, start+1) >= 0
	x.guard = d.last(rangeGuard, start, end) >= 0
	x.quotes = d.last(rangeQuote, start+1, end) >= 0
	x.sep = d.last(rangeSeparator, start+1, end) >= 0
	x.brace = d.last(rangeBrace, start+2, end) >= 0
	if !x.container && d.many(rangeDelimiter, start, end, 5, 2) {
		x.delims = 2
	}
	if x.guard && d.many(rangeDoubled, start, end, 2, 4) {
		x.doubled = 4
	}
}

func (d *rangeDirectory) prefixLength(p *partitionActionsPlan, start, n int) int {
	if p.utf8 {
		cut := d.last(rangeStarter, start, start+n+1)
		if cut <= start {
			return 0
		}
		n = cut - start
	}
	if p.width > 1 && n >= p.width-1 {
		if i := d.last(rangeContinued, start+n-p.width+1, start+n); i >= 0 {
			n = i - start
		}
	}
	return n
}
