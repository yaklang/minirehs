package morpheme

import (
	"unicode/utf16"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

// derivedDecoder drives single-pass incremental derived-view decoding over raw bytes
// simultaneously with the raw UTF-8 stream, never re-reading raw buffers and preserving
// exact [rawStart, rawEnd) intervals across arbitrary 1-byte chunk splits.
type derivedDecoder struct {
	drv            derivedStreamState
	pct            pctUTF8State
	u8             utf8StreamState
	declaredOnly   bool
	pendingControl TransformMask
	applied        TransformMask
	presentation   [MaxCarryBytes]runeEvent
	presentationN  uint8
}

func (dd *derivedDecoder) reset(mode InputMode, hypothesis bool, maxBytes uint32) {
	dd.drv.reset(mode, hypothesis, maxBytes)
	dd.presentationN = 0
	dd.applied = 0
	dd.pendingControl = 0
	dd.pct = pctUTF8State{}
	dd.u8.reset()
}

func (dd *derivedDecoder) hypMask() TransformMask {
	if dd.drv.hypothesis {
		return TransformHypothesis
	}
	return 0
}

// Plain ASCII may bypass the decoding state machine only between complete
// escapes. The next byte can still finish a presentation control sequence
// or inherit a suppressed separator from the previous chunk.
func (dd *derivedDecoder) isPassthroughIdle() bool {
	return dd.drv.state == drvNormal && !dd.drv.overflowed && dd.u8.bufLen == 0 &&
		dd.pct.n == 0 && dd.pendingControl == 0 && dd.presentationN == 0
}

// feedByte consumes one raw byte at rawPos in O(1) time and emits zero or more derived runeEvents.
func (dd *derivedDecoder) feedByte(b byte, rawPos uint32, emit func(runeEvent)) {
	if dd.drv.overflowed {
		return
	}
	if b < utf8.RuneSelf && dd.u8.bufLen == 0 {
		// A complete ASCII hex digit needs neither a UTF-8 carry nor
		// the malformed escape recovery path. Consume exactly this byte.
		d := &dd.drv
		if d.state == drvPct1 && hexVal(b) >= 0 {
			d.escBuf[0], d.escEnd, d.state = b, rawPos+1, drvPct2
			return
		}
		if d.state == drvPct2 && hexVal(b) >= 0 {
			d.state = drvNormal
			decoded := byte(hexVal(d.escBuf[0])<<4 | hexVal(b))
			dd.feedPercentByte(decoded, d.escStart, rawPos+1, TransformURLPercent|dd.hypMask(), emit)
			return
		}
		dd.feedRawRune(runeEvent{r: rune(b), rawStart: rawPos, rawEnd: rawPos + 1, validUTF8: true}, emit)
		return
	}
	dd.u8.feedByte(b, rawPos, func(ev runeEvent) {
		dd.feedRawRune(ev, emit)
	})
}

func (dd *derivedDecoder) flushPctUTF8(emit func(runeEvent)) {
	if dd.pct.n == 0 {
		return
	}
	// Incomplete percent-encoded UTF-8 sequence before a non-%XX rune: emit invalid rune with exact span
	dd.emitFolded(runeEvent{
		r:         utf8.RuneError,
		rawStart:  dd.pct.start,
		rawEnd:    dd.pct.end,
		transform: dd.pct.xf,
		validUTF8: false,
	}, emit)
	dd.pct.n = 0
}

func (dd *derivedDecoder) feedPercentByte(decodedByte byte, rawStart, rawEnd uint32, xf TransformMask, emit func(runeEvent)) {
	if dd.pct.n == 0 {
		if decodedByte < 0x80 {
			// Handle single-level nested escape inside percent decoding (e.g. %2527 or %26lt%3b -> bounded!)
			dd.emitFolded(runeEvent{
				r:         rune(decodedByte),
				rawStart:  rawStart,
				rawEnd:    rawEnd,
				transform: xf,
				validUTF8: true,
			}, emit)
			return
		}
		if decodedByte < 0xC2 || decodedByte > 0xF4 {
			// Outside a UTF-8 sequence a C1 octet is ambiguous. Keep
			// the invalid atom and status. Record the alternate control
			// role without replacing the byte or joining adjacent words.
			if decodedByte >= 0x80 && decodedByte <= 0x9f {
				xf |= TransformControl | TransformHypothesis
			}
			dd.emitFolded(runeEvent{
				r:         utf8.RuneError,
				rawStart:  rawStart,
				rawEnd:    rawEnd,
				transform: xf,
				validUTF8: false,
			}, emit)
			return
		}
		dd.pct.buf[0] = decodedByte
		dd.pct.start = rawStart
		dd.pct.end = rawEnd
		dd.pct.n = 1
		dd.pct.xf = xf
		return
	}

	dd.pct.buf[dd.pct.n] = decodedByte
	dd.pct.end = rawEnd
	dd.pct.xf |= xf
	dd.pct.n++
	if utf8.FullRune(dd.pct.buf[:dd.pct.n]) {
		r, w := utf8.DecodeRune(dd.pct.buf[:dd.pct.n])
		start, end, pxf := dd.pct.start, dd.pct.end, dd.pct.xf
		dd.pct.n = 0
		if r == utf8.RuneError && w == 1 {
			dd.emitFolded(runeEvent{r: utf8.RuneError, rawStart: start, rawEnd: end, transform: pxf, validUTF8: false}, emit)
			return
		}
		dd.emitFolded(runeEvent{r: r, rawStart: start, rawEnd: end, transform: pxf, validUTF8: true}, emit)
	}
}

// Only the effective view can elide a formatting control. The raw
// lane retains all events. A complete CSI has a leader, optional
// parameters and a final byte. An incomplete sequence is literal, and
// the bounded pending events are never read across a transport flush.
func (dd *derivedDecoder) emitFolded(ev runeEvent, emit func(runeEvent)) {
	if n := int(dd.presentationN); n > 0 {
		wantBracket := n == 1 && dd.presentation[0].r == 0x1b
		switch {
		case ev.validUTF8 && !wantBracket && ev.r >= 0x40 && ev.r <= 0x7e:
			dd.drv.changed = true
			dd.pendingControl |= TransformControl | ev.transform | dd.hypMask()
			for _, p := range dd.presentation[:n] {
				dd.pendingControl |= p.transform
			}
			dd.presentationN = 0
			return
		case ev.validUTF8 && n < len(dd.presentation) && (wantBracket && ev.r == '[' || !wantBracket && ev.r >= 0x30 && ev.r <= 0x3f):
			dd.presentation[n] = ev
			dd.presentationN++
			return
		default:
			dd.flushPresentation(emit)
		}
	}
	if ev.validUTF8 {
		switch ev.r {
		case 0x1b, 0x9b:
			dd.presentation[0] = ev
			dd.presentationN = 1
			return
		case '\b':
			dd.drv.changed = true
			dd.pendingControl |= ev.transform | TransformControl | dd.hypMask()
			return
		}
	}
	dd.emitVisible(ev, emit)
}

func (dd *derivedDecoder) flushPresentation(emit func(runeEvent)) {
	for _, p := range dd.presentation[:dd.presentationN] {
		dd.emitVisible(p, emit)
	}
	dd.presentationN = 0
}

func (dd *derivedDecoder) emitVisible(ev runeEvent, emit func(runeEvent)) {
	if dd.drv.overflowed {
		return
	}
	if dd.drv.maxBytes > 0 && dd.drv.outBytes >= dd.drv.maxBytes {
		dd.drv.overflowed = true
		return
	}
	// Apply single-pass Unicode compatibility folding (Fullwidth, MathAlnum, Unicode spaces, C1 NEL)
	if ev.validUTF8 && ev.r >= 0x80 {
		// Strip zero-width & soft-hyphen splitters in derived view while marking TransformUnicodeCompat!
		if ev.r == 0x200B || ev.r == 0x200C || ev.r == 0x200D || ev.r == 0x00AD || ev.r == 0xFEFF {
			dd.drv.changed = true
			dd.pendingControl |= ev.transform | TransformUnicodeCompat | TransformControl | dd.hypMask()
			return
		}
		if isControlOrZeroWidth(ev.r) {
			ev.transform |= TransformControl
		}
		if folded, ok := foldCompatibilityRune(ev.r); ok {
			ev.r = folded
			ev.transform |= TransformUnicodeCompat | dd.hypMask()
			dd.drv.changed = true
		}
	}
	ev.transform |= dd.pendingControl
	dd.pendingControl = 0
	if ev.transform != 0 {
		dd.applied |= ev.transform
		dd.drv.changed = true
	}
	dd.drv.outBytes++
	emit(ev)
}

func (dd *derivedDecoder) feedRawRune(ev runeEvent, emit func(runeEvent)) {
	d := &dd.drv
	hyp := dd.hypMask()

	for {
		switch d.state {
		case drvNormal:
			if !ev.validUTF8 {
				dd.flushPctUTF8(emit)
				dd.emitFolded(ev, emit)
				return
			}
			// Form/Query '+' -> ' '
			if ev.r == '+' && (d.mode == ModeQuery || d.mode == ModeForm) {
				dd.flushPctUTF8(emit)
				dd.emitFolded(runeEvent{
					r:         ' ',
					rawStart:  ev.rawStart,
					rawEnd:    ev.rawEnd,
					transform: TransformFormPlus | hyp,
					validUTF8: true,
				}, emit)
				return
			}
			// URL '%XX'
			if ev.r == '%' && (!dd.declaredOnly || d.mode == ModeQuery || d.mode == ModeForm || d.mode == ModeJSON && d.hypothesis) {
				d.state = drvPct1
				d.escStart = ev.rawStart
				d.escEnd = ev.rawEnd
				return
			}
			// Any non-% rune flushes pending multi-byte %XX UTF-8 carry
			dd.flushPctUTF8(emit)

			// Backslash escape (\uXXXX, \xXX, \n, \t, \r, \", \', \\, \/)
			if ev.r == '\\' && (!dd.declaredOnly || d.mode == ModeJSON) {
				d.state = drvBackslash
				d.escStart = ev.rawStart
				d.escEnd = ev.rawEnd
				return
			}
			// HTML/XML Entity (&lt;, &#x3c;, &#60;)
			if ev.r == '&' && !dd.declaredOnly {
				d.state = drvEntity
				d.escStart = ev.rawStart
				d.escEnd = ev.rawEnd
				d.escLen = 0
				return
			}
			dd.emitFolded(ev, emit)
			return

		case drvPct1:
			if ev.validUTF8 && ev.r < 0x80 && hexVal(byte(ev.r)) >= 0 {
				d.escBuf[0] = byte(ev.r)
				d.escEnd = ev.rawEnd
				d.state = drvPct2
				return
			}
			// Not valid %XX: flush literal '%' and re-process current ev!
			dd.flushPctUTF8(emit)
			d.state = drvNormal
			dd.emitFolded(runeEvent{r: '%', rawStart: d.escStart, rawEnd: d.escEnd, validUTF8: true}, emit)
			continue

		case drvPct2:
			if ev.validUTF8 && ev.r < 0x80 && hexVal(byte(ev.r)) >= 0 {
				hi := hexVal(d.escBuf[0])
				lo := hexVal(byte(ev.r))
				b := byte((hi << 4) | lo)
				start := d.escStart
				end := ev.rawEnd
				d.state = drvNormal
				dd.feedPercentByte(b, start, end, TransformURLPercent|hyp, emit)
				return
			}
			// Second char wasn't hex: flush '%' and first hex char literally, then re-process ev!
			dd.flushPctUTF8(emit)
			c0 := rune(d.escBuf[0])
			s0, e0 := d.escStart, d.escEnd
			d.state = drvNormal
			dd.emitFolded(runeEvent{r: '%', rawStart: s0, rawEnd: s0 + 1, validUTF8: true}, emit)
			dd.emitFolded(runeEvent{r: c0, rawStart: s0 + 1, rawEnd: e0, validUTF8: true}, emit)
			continue

		case drvBackslash:
			if !ev.validUTF8 || ev.r >= 0x80 {
				s0, e0 := d.escStart, d.escEnd
				d.state = drvNormal
				dd.emitFolded(runeEvent{r: '\\', rawStart: s0, rawEnd: e0, validUTF8: true}, emit)
				continue
			}
			switch ev.r {
			case 'n':
				d.state = drvNormal
				dd.emitFolded(runeEvent{r: '\n', rawStart: d.escStart, rawEnd: ev.rawEnd, transform: TransformJSONEscape | hyp, validUTF8: true}, emit)
				return
			case 'r':
				d.state = drvNormal
				dd.emitFolded(runeEvent{r: '\r', rawStart: d.escStart, rawEnd: ev.rawEnd, transform: TransformJSONEscape | hyp, validUTF8: true}, emit)
				return
			case 't':
				d.state = drvNormal
				dd.emitFolded(runeEvent{r: '\t', rawStart: d.escStart, rawEnd: ev.rawEnd, transform: TransformJSONEscape | hyp, validUTF8: true}, emit)
				return
			case 'b':
				d.state = drvNormal
				dd.emitFolded(runeEvent{r: '\b', rawStart: d.escStart, rawEnd: ev.rawEnd, transform: TransformJSONEscape | hyp, validUTF8: true}, emit)
				return
			case 'f':
				d.state = drvNormal
				dd.emitFolded(runeEvent{r: '\f', rawStart: d.escStart, rawEnd: ev.rawEnd, transform: TransformJSONEscape | hyp, validUTF8: true}, emit)
				return
			case '0':
				d.state = drvNormal
				dd.emitFolded(runeEvent{r: 0, rawStart: d.escStart, rawEnd: ev.rawEnd, transform: TransformJSONEscape | hyp, validUTF8: true}, emit)
				return
			case '"', '\'', '\\', '/':
				d.state = drvNormal
				dd.emitFolded(runeEvent{r: ev.r, rawStart: d.escStart, rawEnd: ev.rawEnd, transform: TransformJSONEscape | hyp, validUTF8: true}, emit)
				return
			case 'x':
				d.state = drvHexX1
				d.escEnd = ev.rawEnd
				return
			case 'u':
				d.state = drvUni1
				d.escEnd = ev.rawEnd
				return
			default:
				// Preserve literal '\' + char (e.g. Windows path C:\Windows\Temp) without false JSON unescaping!
				s0, e0 := d.escStart, d.escEnd
				d.state = drvNormal
				dd.emitFolded(runeEvent{r: '\\', rawStart: s0, rawEnd: e0, validUTF8: true}, emit)
				continue
			}

		case drvHexX1:
			if ev.validUTF8 && ev.r < 0x80 && hexVal(byte(ev.r)) >= 0 {
				d.escBuf[0] = byte(ev.r)
				d.escEnd = ev.rawEnd
				d.state = drvHexX2
				return
			}
			s0, e0 := d.escStart, d.escEnd
			d.state = drvNormal
			dd.emitFolded(runeEvent{r: '\\', rawStart: s0, rawEnd: s0 + 1, validUTF8: true}, emit)
			dd.emitFolded(runeEvent{r: 'x', rawStart: s0 + 1, rawEnd: e0, validUTF8: true}, emit)
			continue

		case drvHexX2:
			if ev.validUTF8 && ev.r < 0x80 && hexVal(byte(ev.r)) >= 0 {
				val := rune((hexVal(d.escBuf[0]) << 4) | hexVal(byte(ev.r)))
				s0 := d.escStart
				d.state = drvNormal
				dd.emitFolded(runeEvent{r: val, rawStart: s0, rawEnd: ev.rawEnd, transform: TransformJSONEscape | hyp, validUTF8: true}, emit)
				return
			}
			s0, e0 := d.escStart, d.escEnd
			c0 := rune(d.escBuf[0])
			d.state = drvNormal
			dd.emitFolded(runeEvent{r: '\\', rawStart: s0, rawEnd: s0 + 1, validUTF8: true}, emit)
			dd.emitFolded(runeEvent{r: 'x', rawStart: s0 + 1, rawEnd: s0 + 2, validUTF8: true}, emit)
			dd.emitFolded(runeEvent{r: c0, rawStart: s0 + 2, rawEnd: e0, validUTF8: true}, emit)
			continue

		case drvUni1, drvUni2, drvUni3, drvUni4:
			idx := d.state - drvUni1
			if ev.validUTF8 && ev.r < 0x80 && hexVal(byte(ev.r)) >= 0 {
				d.escBuf[idx] = byte(ev.r)
				d.escEnd = ev.rawEnd
				if d.state < drvUni4 {
					d.state++
					return
				}
				code := rune((hexVal(d.escBuf[0]) << 12) | (hexVal(d.escBuf[1]) << 8) | (hexVal(d.escBuf[2]) << 4) | hexVal(d.escBuf[3]))
				if utf16.IsSurrogate(code) {
					if code >= 0xD800 && code <= 0xDBFF {
						if d.highSurr != 0 {
							dd.emitFolded(runeEvent{r: utf8.RuneError, rawStart: d.highSurrStart, rawEnd: d.highSurrEnd, transform: TransformJSONEscape | hyp, validUTF8: false}, emit)
						}
						d.highSurr = code
						d.highSurrStart = d.escStart
						d.highSurrEnd = ev.rawEnd
						d.state = drvAfterHighSurr
						return
					}
					if d.highSurr != 0 && code >= 0xDC00 && code <= 0xDFFF {
						combined := utf16.DecodeRune(d.highSurr, code)
						s0 := d.highSurrStart
						d.highSurr = 0
						d.state = drvNormal
						dd.emitFolded(runeEvent{r: combined, rawStart: s0, rawEnd: ev.rawEnd, transform: TransformJSONEscape | hyp, validUTF8: true}, emit)
						return
					}
					d.highSurr = 0
					d.state = drvNormal
					dd.emitFolded(runeEvent{r: utf8.RuneError, rawStart: d.escStart, rawEnd: ev.rawEnd, transform: TransformJSONEscape | hyp, validUTF8: false}, emit)
					return
				}
				if d.highSurr != 0 {
					dd.emitFolded(runeEvent{r: utf8.RuneError, rawStart: d.highSurrStart, rawEnd: d.highSurrEnd, transform: TransformJSONEscape | hyp, validUTF8: false}, emit)
					d.highSurr = 0
				}
				s0 := d.escStart
				d.state = drvNormal
				dd.emitFolded(runeEvent{r: code, rawStart: s0, rawEnd: ev.rawEnd, transform: TransformJSONEscape | hyp, validUTF8: true}, emit)
				return
			}
			// Incomplete \u escape: flush literal prefix and re-process ev
			if d.highSurr != 0 {
				dd.emitFolded(runeEvent{r: utf8.RuneError, rawStart: d.highSurrStart, rawEnd: d.highSurrEnd, transform: TransformJSONEscape | hyp, validUTF8: false}, emit)
				d.highSurr = 0
			}
			s0, e0 := d.escStart, d.escEnd
			d.state = drvNormal
			dd.emitFolded(runeEvent{r: '\\', rawStart: s0, rawEnd: s0 + 1, validUTF8: true}, emit)
			dd.emitFolded(runeEvent{r: 'u', rawStart: s0 + 1, rawEnd: minU32(s0+2, e0), validUTF8: true}, emit)
			for i := uint8(0); i < idx; i++ {
				dd.emitFolded(runeEvent{r: rune(d.escBuf[i]), rawStart: minU32(s0+2+uint32(i), e0), rawEnd: e0, validUTF8: true}, emit)
			}
			continue

		case drvAfterHighSurr:
			if ev.validUTF8 && ev.r == '\\' {
				d.escStart = ev.rawStart
				d.escEnd = ev.rawEnd
				d.state = drvAfterHighSurrSlash
				return
			}
			dd.emitFolded(runeEvent{r: utf8.RuneError, rawStart: d.highSurrStart, rawEnd: d.highSurrEnd, transform: TransformJSONEscape | hyp, validUTF8: false}, emit)
			d.highSurr = 0
			d.state = drvNormal
			continue

		case drvAfterHighSurrSlash:
			if ev.validUTF8 && ev.r == 'u' {
				d.escEnd = ev.rawEnd
				d.state = drvUni1
				return
			}
			dd.emitFolded(runeEvent{r: utf8.RuneError, rawStart: d.highSurrStart, rawEnd: d.highSurrEnd, transform: TransformJSONEscape | hyp, validUTF8: false}, emit)
			d.highSurr = 0
			s0, e0 := d.escStart, d.escEnd
			d.state = drvNormal
			dd.emitFolded(runeEvent{r: '\\', rawStart: s0, rawEnd: e0, validUTF8: true}, emit)
			continue

		case drvEntity:
			if ev.validUTF8 && ev.r == ';' {
				if decoded, ok := decodeNamedHTMLEntity(d.escBuf[:d.escLen]); ok {
					s0 := d.escStart
					d.state = drvNormal
					dd.emitFolded(runeEvent{r: decoded, rawStart: s0, rawEnd: ev.rawEnd, transform: TransformHTMLEntity | hyp, validUTF8: true}, emit)
					return
				}
				// Unknown entity: emit literally '&' + buffered chars + ';'
				dd.flushLiteralEntity(emit)
				d.state = drvNormal
				dd.emitFolded(ev, emit)
				return
			}
			isEntChar := ev.validUTF8 && ev.r < 0x80 && (isASCIIAlpha(ev.r) || isASCIIDigit(ev.r) || (d.escLen == 0 && ev.r == '#'))
			if isEntChar && int(d.escLen) < len(d.escBuf) {
				d.escBuf[d.escLen] = byte(ev.r)
				d.escLen++
				d.escEnd = ev.rawEnd
				return
			}
			// Handle semicolon-less numeric HTML entity (e.g. &#x3c or &#60 followed by non-hex/digit)
			if d.escLen >= 2 && d.escBuf[0] == '#' {
				if decoded, ok := decodeNamedHTMLEntity(d.escBuf[:d.escLen]); ok {
					s0, e0 := d.escStart, d.escEnd
					d.state = drvNormal
					dd.emitFolded(runeEvent{r: decoded, rawStart: s0, rawEnd: e0, transform: TransformHTMLEntity | hyp, validUTF8: true}, emit)
					continue
				}
			}
			dd.flushLiteralEntity(emit)
			d.state = drvNormal
			continue
		}
	}
}

func (dd *derivedDecoder) flushLiteralEntity(emit func(runeEvent)) {
	d := &dd.drv
	s0, e0 := d.escStart, d.escEnd
	dd.emitFolded(runeEvent{r: '&', rawStart: s0, rawEnd: minU32(s0+1, e0), validUTF8: true}, emit)
	for i := uint8(0); i < d.escLen; i++ {
		p := minU32(s0+1+uint32(i), e0)
		dd.emitFolded(runeEvent{r: rune(d.escBuf[i]), rawStart: p, rawEnd: minU32(p+1, e0), validUTF8: true}, emit)
	}
	d.escLen = 0
}

// flushEOF flushes any incomplete UTF-8 or trailing incomplete escape at stream end.
// Returns true if an escape or UTF-8 sequence was truncated at EOF.
func (dd *derivedDecoder) flushEOF(emit func(runeEvent)) bool {
	defer dd.flushPresentation(emit)
	truncated := dd.u8.flushEOF(func(ev runeEvent) {
		dd.feedRawRune(ev, emit)
	})
	if dd.pct.n > 0 {
		truncated = true
		dd.flushPctUTF8(emit)
	}
	d := &dd.drv
	hyp := dd.hypMask()
	switch d.state {
	case drvPct1:
		// Literal '%' at EOF (e.g. "uptime 99%") is valid plain text unless in strict URL-encoded query/form mode
		if d.mode == ModeQuery || d.mode == ModeForm {
			truncated = true
		}
		dd.emitFolded(runeEvent{r: '%', rawStart: d.escStart, rawEnd: d.escEnd, validUTF8: true}, emit)
	case drvPct2:
		if d.mode == ModeQuery || d.mode == ModeForm {
			truncated = true
		}
		dd.emitFolded(runeEvent{r: '%', rawStart: d.escStart, rawEnd: minU32(d.escStart+1, d.escEnd), validUTF8: true}, emit)
		dd.emitFolded(runeEvent{r: rune(d.escBuf[0]), rawStart: minU32(d.escStart+1, d.escEnd), rawEnd: d.escEnd, validUTF8: true}, emit)
	case drvBackslash:
		if d.mode == ModeJSON {
			truncated = true
		}
		dd.emitFolded(runeEvent{r: '\\', rawStart: d.escStart, rawEnd: d.escEnd, validUTF8: true}, emit)
	case drvHexX1, drvHexX2:
		truncated = true
		dd.emitFolded(runeEvent{r: '\\', rawStart: d.escStart, rawEnd: d.escEnd, validUTF8: true}, emit)
	case drvUni1, drvUni2, drvUni3, drvUni4:
		truncated = true
		if d.highSurr != 0 {
			dd.emitFolded(runeEvent{r: utf8.RuneError, rawStart: d.highSurrStart, rawEnd: d.highSurrEnd, transform: TransformJSONEscape | hyp, validUTF8: false}, emit)
			d.highSurr = 0
		}
		dd.emitFolded(runeEvent{r: '\\', rawStart: d.escStart, rawEnd: d.escEnd, validUTF8: true}, emit)
	case drvAfterHighSurr, drvAfterHighSurrSlash:
		truncated = true
		dd.emitFolded(runeEvent{r: utf8.RuneError, rawStart: d.highSurrStart, rawEnd: d.highSurrEnd, transform: TransformJSONEscape | hyp, validUTF8: false}, emit)
		d.highSurr = 0
	case drvEntity:
		if d.escLen >= 2 && d.escBuf[0] == '#' {
			if decoded, ok := decodeNamedHTMLEntity(d.escBuf[:d.escLen]); ok {
				dd.emitFolded(runeEvent{r: decoded, rawStart: d.escStart, rawEnd: d.escEnd, transform: TransformHTMLEntity | hyp, validUTF8: true}, emit)
				d.state = drvNormal
				return truncated
			}
		}
		dd.flushLiteralEntity(emit)
	}
	d.state = drvNormal
	return truncated
}

// feedFormUnit consumes an entire printable form transition when the
// decoder is idle. Incomplete, multibyte and control input stays with the
// streaming decoder. The derived event still shares its last physical
// byte with the raw lane for event-budget accounting.
func (w *Workspace) feedFormUnit(raw, drv *laneLexer, b []byte, tokens *ragel.LexemeCursor) int {
	pos := w.rawPos
	value, n := tokens.FormByte(b, int(pos), int(w.derived.drv.outBytes))
	if n == 0 || value < ' ' || value >= 0x7f {
		return 0
	}
	xf := TransformURLPercent
	if n == 1 {
		xf = TransformFormPlus
	}
	xf |= w.derived.hypMask()
	end := pos + uint32(n)
	if raw != nil {
		for j := 0; j < n-1; j++ {
			w.eventsByte = 0
			at := pos + uint32(j)
			w.feedLaneRune(raw, runeEvent{r: rune(b[j]), rawStart: at, rawEnd: at + 1, validUTF8: true})
			if w.eventsByte > w.Ledger.MaxEventsOnSingleByte {
				w.Ledger.MaxEventsOnSingleByte = w.eventsByte
			}
		}
	}
	w.derived.applied |= xf
	w.derived.drv.changed = true
	w.derived.drv.outBytes++
	w.eventsByte = 0
	if raw != nil {
		w.feedLaneRune(raw, runeEvent{r: rune(b[n-1]), rawStart: end - 1, rawEnd: end, validUTF8: true})
	}
	w.feedLaneRune(drv, runeEvent{r: rune(value), rawStart: pos, rawEnd: end, transform: xf, validUTF8: true})
	if w.eventsByte > w.Ledger.MaxEventsOnSingleByte {
		w.Ledger.MaxEventsOnSingleByte = w.eventsByte
	}
	w.rawPos = end
	w.Ledger.BytesScanned += uint32(n)
	if raw != nil {
		w.Ledger.RunesDecoded += uint32(n)
	}
	w.Ledger.DerivedBytesDecoded++
	return n
}
