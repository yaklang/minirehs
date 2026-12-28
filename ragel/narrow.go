package ragel

import (
	"bytes"
	"math/bits"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	narrowSyntaxM0 = (uint64(1) << '\t') | (uint64(1) << '\n') | (uint64(1) << '\r') | (uint64(1) << ' ') |
		(uint64(1) << '!') | (uint64(1) << '"') | (uint64(1) << '#') | (uint64(1) << '$') | (uint64(1) << '%') |
		(uint64(1) << '&') | (uint64(1) << '\'') | (uint64(1) << '(') | (uint64(1) << ')') | (uint64(1) << '*') |
		(uint64(1) << '+') | (uint64(1) << ',') | (uint64(1) << '-') | (uint64(1) << '.') | (uint64(1) << '/') |
		(uint64(1) << ':') | (uint64(1) << ';') | (uint64(1) << '<') | (uint64(1) << '=') | (uint64(1) << '>') | (uint64(1) << '?')
	narrowSyntaxM1 = (uint64(1) << ('@' - 64)) | (uint64(1) << ('[' - 64)) | (uint64(1) << ('\\' - 64)) |
		(uint64(1) << (']' - 64)) | (uint64(1) << ('_' - 64)) | (uint64(1) << ('`' - 64)) |
		(uint64(1) << ('{' - 64)) | (uint64(1) << ('|' - 64)) | (uint64(1) << ('}' - 64)) | (uint64(1) << ('~' - 64))
)

var plainNarrowASCIILUT = func() [256]uint8 {
	var t [256]uint8
	for c := 0x20; c <= 0x7e; c++ {
		if c != '\\' && c != '%' && c != '&' {
			t[c] = 1
		}
	}
	t['\t'] = 1
	t['\n'] = 1
	t['\r'] = 1
	return t
}()

func mayHaveNarrowingCandidate(m [4]uint64) bool {
	const unicodeMarker = 1<<('u'-64) | 1<<('U'-64)
	const highNibble = 0xf<<('c'-64) | 0xf<<('C'-64)
	const contDigits = 1<<'8' | 1<<'9'
	const contAlpha = 1<<('a'-64) | 1<<('b'-64) | 1<<('A'-64) | 1<<('B'-64)
	hasCont := m[0]&contDigits != 0 || m[1]&contAlpha != 0
	return m[3]&^uint64(0xf) != 0 ||
		m[0]&(1<<'%') != 0 && (m[1]&unicodeMarker != 0 || m[1]&highNibble != 0 && hasCont) ||
		m[0]&(1<<'&'|1<<'#') == (1<<'&'|1<<'#') ||
		m[1]&(1<<('\\'-64)) != 0 && m[1]&unicodeMarker != 0
}

func isNarrowCastPrintableASCII(b byte) bool {
	return (b >= 0x20 && b <= 0x7e) || b == '\t' || b == '\n' || b == '\r'
}

func isNarrowWordDotSlash(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
		b == '.' || b == '/' || b == '_' || b == '-'
}

func isNarrowAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isNarrowTargetOpOrSyntax(b byte) bool {
	switch b {
	case '\'', '"', '`', '<', '>', '$', '@', '{', '}', '(', ')', '[', ']', ';', '|', '&', '=', '/', '\\', '.', '%', ':', '\r', '\n', '!', '-', '*', '+':
		return true
	default:
		return false
	}
}

func isNarrowHardDelimiter(b byte) bool {
	switch b {
	case '\'', '"', '`', '<', '>', '$', '{', '}', '(', ')', ';', '|', '\\', 0:
		return true
	default:
		return false
	}
}

func narrowHexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func narrowParseHexUint16(s []byte) (uint16, bool) {
	if len(s) < 4 {
		return 0, false
	}
	var v uint16
	for i := 0; i < 4; i++ {
		nib, ok := narrowHexNibble(s[i])
		if !ok {
			return 0, false
		}
		v = (v << 4) | uint16(nib)
	}
	return v, true
}

func narrowParseNumericEntity(s []byte) (rune, int, bool) {
	limit := min(len(s), 12)
	semi := bytes.IndexByte(s[2:limit], ';')
	if semi <= 0 {
		return 0, 0, false
	}
	body := s[2 : 2+semi]
	var val uint32
	if body[0] == 'x' || body[0] == 'X' {
		if len(body) < 2 || len(body) > 7 {
			return 0, 0, false
		}
		for i := 1; i < len(body); i++ {
			nib, ok := narrowHexNibble(body[i])
			if !ok {
				return 0, 0, false
			}
			val = (val << 4) | uint32(nib)
		}
	} else {
		if len(body) > 7 {
			return 0, 0, false
		}
		for i := 0; i < len(body); i++ {
			if body[i] < '0' || body[i] > '9' {
				return 0, 0, false
			}
			val = val*10 + uint32(body[i]-'0')
		}
	}
	if val == 0 || val > utf8.MaxRune || (val >= 0xd800 && val <= 0xdfff) {
		return 0, 0, false
	}
	return rune(val), 2 + semi + 1, true
}

func narrowScriptFamilyBit(hi byte) uint8 {
	switch {
	case hi == 0x01 || hi == 0x02:
		return 1 << 0
	case hi >= 0x03 && hi <= 0x05:
		return 1 << 1
	case hi >= 0x06 && hi <= 0x1f:
		return 1 << 2
	case hi >= 0x20 && hi <= 0x33:
		return 1 << 3
	case hi >= 0x34 && hi <= 0x9f:
		return 1 << 4
	case hi >= 0xac && hi <= 0xd7:
		return 1 << 5
	case hi >= 0xd8 && hi <= 0xdf:
		return 1 << 6
	default:
		return 1 << 7
	}
}

type narrowCastBuf struct {
	w          [1024]byte
	hi         [1024]byte
	castMask   [2]uint64
	n          int
	ghostCount int
	opGhost    int
	nulGhost   int
	crlfGhost  int
	rawStart   int
	rawEnd     int
}

func (w *narrowCastBuf) reset() {
	w.castMask = [2]uint64{}
	w.n = 0
	w.ghostCount = 0
	w.opGhost = 0
	w.nulGhost = 0
	w.crlfGhost = 0
	w.rawStart = -1
	w.rawEnd = -1
}

func (w *narrowCastBuf) pushUnit(b, hi byte, isGhost bool, startOff, endOff int) {
	if w.n >= len(w.w) {
		return
	}
	if w.rawStart < 0 {
		w.rawStart = startOff
	}
	w.rawEnd = endOff
	idx := w.n
	w.w[idx] = b
	if isGhost {
		if hi == 0 {
			hi = 1
		}
		w.hi[idx] = hi
		w.ghostCount++
		if b == 0 {
			w.nulGhost++
		} else {
			if b == '\r' || b == '\n' {
				w.crlfGhost++
			}
			if isNarrowTargetOpOrSyntax(b) {
				w.opGhost++
			}
		}
	} else {
		w.hi[idx] = 0
	}
	w.castMask[(b&0x7f)>>6] |= uint64(1) << (b & 63)
	w.n++
}

func (w *narrowCastBuf) canPushRune(r rune, curLen int, prevByte byte) bool {
	if r <= 0xffff {
		low := byte(r & 0xff)
		if isNarrowCastPrintableASCII(low) {
			return true
		}
		return low == 0 && curLen >= 3 && isNarrowWordDotSlash(prevByte)
	}
	hi, lo := utf16.EncodeRune(r)
	return isNarrowCastPrintableASCII(byte(hi&0xff)) && isNarrowCastPrintableASCII(byte(lo&0xff))
}

func (w *narrowCastBuf) pushRune(r rune, startOff, endOff int) bool {
	if r <= 0xffff {
		low := byte(r & 0xff)
		hi := byte(r >> 8)
		if isNarrowCastPrintableASCII(low) {
			w.pushUnit(low, hi, true, startOff, endOff)
			return true
		}
		if low == 0 && w.n >= 3 && isNarrowWordDotSlash(w.w[w.n-1]) {
			w.pushUnit(0, hi, true, startOff, endOff)
			return true
		}
		return false
	}
	hi, lo := utf16.EncodeRune(r)
	low1, low2 := byte(hi&0xff), byte(lo&0xff)
	if !isNarrowCastPrintableASCII(low1) || !isNarrowCastPrintableASCII(low2) {
		return false
	}
	w.pushUnit(low1, byte(hi>>8), true, startOff, endOff)
	w.pushUnit(low2, byte(lo>>8), true, startOff, endOff)
	return true
}

// collectNarrowingFacts performs single-pass Go UTF-16 -> 8-bit narrowing window
// collection identical to C99 ragel_c_collect_narrowing.
func collectNarrowingFacts(raw []byte, opts *StreamOptions, out *NarrowingFacts, winBuf, hiBuf *[1024]byte) {
	*out = NarrowingFacts{}
	n := len(raw)
	if n < 4 || n > 65536 {
		return
	}
	var cur narrowCastBuf
	cur.reset()
	pendingStart, pendingEnd := -1, -1
	winLen := 0

	ensureWin := func() {
		if pendingStart >= 0 {
			if cur.rawStart < 0 {
				cur.rawStart = pendingStart
			}
			span := raw[pendingStart:pendingEnd]
			avail := len(cur.w) - cur.n
			if avail > 0 {
				k := min(len(span), avail)
				copy(cur.w[cur.n:cur.n+k], span[:k])
				clear(cur.hi[cur.n : cur.n+k])
				for _, b := range span[:k] {
					cur.castMask[(b&0x7f)>>6] |= uint64(1) << (b & 63)
				}
				cur.n += k
				cur.rawEnd = pendingStart + k
			}
			pendingStart, pendingEnd = -1, -1
		}
	}

	curLenAndLast := func() (int, byte) {
		if pendingStart >= 0 {
			tot := min(1024, cur.n+(pendingEnd-pendingStart))
			if tot > cur.n {
				return tot, raw[pendingStart+(tot-cur.n)-1]
			}
		}
		if cur.n > 0 {
			return cur.n, cur.w[cur.n-1]
		}
		return 0, 0
	}

	flushCur := func() {
		pendingStart, pendingEnd = -1, -1
		if cur.ghostCount > 0 && cur.n >= 4 &&
			(cur.opGhost > 0 || cur.nulGhost > 0 ||
				cur.castMask[0]&narrowSyntaxM0 != 0 || cur.castMask[1]&narrowSyntaxM1 != 0) {
			if out.Count == 0 {
				out.FirstOffset = cur.rawStart
			}
			out.LastOffset = cur.rawEnd
			out.Count += cur.ghostCount
			out.NulCount += cur.nulGhost
			out.CRLFCount += cur.crlfGhost
			out.OpCount += cur.opGhost
			for _, b := range cur.w[:cur.n] {
				out.WindowMask[b>>6] |= 1 << (b & 63)
			}
			need := cur.n
			sep := 0
			if winLen > 0 {
				sep = 1
			}
			if winLen+sep+need <= len(winBuf) {
				if sep != 0 {
					winBuf[winLen] = 0x7f
					hiBuf[winLen] = 0
					winLen++
				}
				copy(winBuf[winLen:winLen+need], cur.w[:need])
				copy(hiBuf[winLen:winLen+need], cur.hi[:need])
				winLen += need
			}
		}
		cur.reset()
	}

	pushUTF16 := func(u uint16, startOff, endOff int) bool {
		low := byte(u & 0xff)
		hi := byte(u >> 8)
		isGhost := u >= 0x0100
		if isNarrowCastPrintableASCII(low) {
			ensureWin()
			cur.pushUnit(low, hi, isGhost, startOff, endOff)
			return true
		}
		curN, prevB := curLenAndLast()
		if isGhost && low == 0 && curN >= 3 && isNarrowWordDotSlash(prevB) {
			ensureWin()
			cur.pushUnit(0, hi, true, startOff, endOff)
			return true
		}
		return false
	}

	i := 0
	for i < n {
		stepStart := i
		c := raw[i]

		if plainNarrowASCIILUT[c] != 0 {
			i++
			for i+8 <= n &&
				(plainNarrowASCIILUT[raw[i]]&plainNarrowASCIILUT[raw[i+1]]&plainNarrowASCIILUT[raw[i+2]]&plainNarrowASCIILUT[raw[i+3]]&
					plainNarrowASCIILUT[raw[i+4]]&plainNarrowASCIILUT[raw[i+5]]&plainNarrowASCIILUT[raw[i+6]]&plainNarrowASCIILUT[raw[i+7]]) != 0 {
				i += 8
			}
			for i < n && plainNarrowASCIILUT[raw[i]] != 0 {
				i++
			}
			if cur.ghostCount == 0 && cur.n == 0 {
				if pendingStart < 0 {
					pendingStart = stepStart
				}
				pendingEnd = i
			} else {
				pendingStart, pendingEnd = stepStart, i
				ensureWin()
			}
			continue
		}

		// 1. \uXXXX / \UXXXX escape (including UTF-16 surrogate pairs)
		if c == '\\' && i+5 < n && (raw[i+1] == 'u' || raw[i+1] == 'U') {
			if u1, ok := narrowParseHexUint16(raw[i+2 : i+6]); ok {
				next := i + 6
				if utf16.IsSurrogate(rune(u1)) && next+6 <= n && raw[next] == '\\' && (raw[next+1] == 'u' || raw[next+1] == 'U') {
					if u2, ok2 := narrowParseHexUint16(raw[next+2 : next+6]); ok2 {
						low1, low2 := byte(u1&0xff), byte(u2&0xff)
						if isNarrowCastPrintableASCII(low1) && isNarrowCastPrintableASCII(low2) {
							ensureWin()
							cur.pushUnit(low1, byte(u1>>8), u1 >= 0x0100, stepStart, next)
							cur.pushUnit(low2, byte(u2>>8), u2 >= 0x0100, next, next+6)
						} else {
							flushCur()
						}
						i = next + 6
						continue
					}
				}
				if !pushUTF16(u1, stepStart, next) {
					flushCur()
				}
				i = next
				continue
			}
		}

		// 1b. %uXXXX / %25uXXXX
		if c == '%' && i+5 < n && (raw[i+1] == 'u' || raw[i+1] == 'U') {
			if u1, ok := narrowParseHexUint16(raw[i+2 : i+6]); ok {
				if !pushUTF16(u1, stepStart, i+6) {
					flushCur()
				}
				i += 6
				continue
			}
		}
		if c == '%' && i+7 < n && raw[i+1] == '2' && raw[i+2] == '5' && (raw[i+3] == 'u' || raw[i+3] == 'U') {
			if u1, ok := narrowParseHexUint16(raw[i+4 : i+8]); ok {
				if !pushUTF16(u1, stepStart, i+8) {
					flushCur()
				}
				i += 8
				continue
			}
		}

		// 1c. &#...; numeric HTML entity
		if c == '&' && i+4 < n && raw[i+1] == '#' {
			if r, endEnt, ok := narrowParseNumericEntity(raw[i:]); ok {
				if r < 0x80 {
					if isNarrowCastPrintableASCII(byte(r)) {
						ensureWin()
						cur.pushUnit(byte(r), 0, false, stepStart, i+endEnt)
					}
					i += endEnt
					continue
				} else if r >= 0x0100 {
					curN, prevB := curLenAndLast()
					if cur.canPushRune(r, curN, prevB) {
						ensureWin()
						_ = cur.pushRune(r, stepStart, i+endEnt)
					} else {
						flushCur()
					}
					i += endEnt
					continue
				}
			}
		}

		// 2. %XX or %25XX (ASCII or multi-byte UTF-8)
		if c == '%' && i+2 < n {
			pctStep := 3
			hOff := i + 1
			if raw[i+1] == '2' && raw[i+2] == '5' && i+4 < n {
				if _, okA := narrowHexNibble(raw[i+3]); okA {
					if _, okB := narrowHexNibble(raw[i+4]); okB {
						pctStep = 5
						hOff = i + 3
					}
				}
			}
			hi, ok1 := narrowHexNibble(raw[hOff])
			lo, ok2 := narrowHexNibble(raw[hOff+1])
			if ok1 && ok2 {
				b0 := (hi << 4) | lo
				if b0 < 0x80 {
					if isNarrowCastPrintableASCII(b0) {
						ensureWin()
						cur.pushUnit(b0, 0, false, stepStart, i+pctStep)
					} else {
						flushCur()
					}
					i += pctStep
					continue
				}
				need := 0
				switch {
				case b0 >= 0xc4 && b0 <= 0xdf:
					need = 2
				case b0 >= 0xe0 && b0 <= 0xef:
					need = 3
				case b0 >= 0xf0 && b0 <= 0xf4:
					need = 4
				}
				if need > 0 {
					var u8 [4]byte
					u8[0] = b0
					uLen := 1
					curPos := i + pctStep
					for uLen < need && curPos+pctStep-1 < n && raw[curPos] == '%' {
						subH := curPos + 1
						if pctStep == 5 {
							if !(raw[curPos+1] == '2' && raw[curPos+2] == '5') {
								break
							}
							subH = curPos + 3
						}
						h2, k1 := narrowHexNibble(raw[subH])
						l2, k2 := narrowHexNibble(raw[subH+1])
						if !k1 || !k2 {
							break
						}
						bx := (h2 << 4) | l2
						if bx < 0x80 || bx >= 0xc0 {
							break
						}
						u8[uLen] = bx
						uLen++
						curPos += pctStep
					}
					if uLen == need {
						if need == 2 {
							low := ((b0 & 3) << 6) | (u8[1] & 0x3f)
							hiB := (b0 & 0x1c) >> 2
							if isNarrowCastPrintableASCII(low) {
								ensureWin()
								cur.pushUnit(low, hiB, true, stepStart, curPos)
							} else if low == 0 {
								curN, prevB := curLenAndLast()
								if curN >= 3 && isNarrowWordDotSlash(prevB) {
									ensureWin()
									cur.pushUnit(0, hiB, true, stepStart, curPos)
								} else {
									flushCur()
								}
							} else {
								flushCur()
							}
							i = curPos
							continue
						} else if need == 3 && ((b0 > 0xe0 && b0 != 0xed) || (b0 == 0xe0 && u8[1] >= 0xa0) || (b0 == 0xed && u8[1] < 0xa0)) {
							low := ((u8[1] & 3) << 6) | (u8[2] & 0x3f)
							hiB := ((b0 & 0x0f) << 4) | ((u8[1] & 0x3c) >> 2)
							if isNarrowCastPrintableASCII(low) {
								ensureWin()
								cur.pushUnit(low, hiB, true, stepStart, curPos)
							} else if low == 0 {
								curN, prevB := curLenAndLast()
								if curN >= 3 && isNarrowWordDotSlash(prevB) {
									ensureWin()
									cur.pushUnit(0, hiB, true, stepStart, curPos)
								} else {
									flushCur()
								}
							} else {
								flushCur()
							}
							i = curPos
							continue
						} else {
							r, width := utf8.DecodeRune(u8[:uLen])
							if r != utf8.RuneError && width == uLen && r >= 0x0100 {
								curN, prevB := curLenAndLast()
								if cur.canPushRune(r, curN, prevB) {
									ensureWin()
									_ = cur.pushRune(r, stepStart, curPos)
								} else {
									flushCur()
								}
								i = curPos
								continue
							}
						}
					}
				}
			}
		}

		// 3. Remaining ASCII byte
		if c < 0x80 {
			if isNarrowCastPrintableASCII(c) {
				if cur.ghostCount == 0 && cur.n == 0 {
					if pendingStart < 0 {
						pendingStart = stepStart
					}
					pendingEnd = i + 1
				} else {
					ensureWin()
					cur.pushUnit(c, 0, false, stepStart, i+1)
				}
			} else {
				flushCur()
			}
			i++
			continue
		}

		// 4. Direct multi-byte UTF-8 rune
		if c >= 0xe0 && c <= 0xef && i+2 < n {
			b1, b2 := raw[i+1], raw[i+2]
			if (b1&0xc0) == 0x80 && (b2&0xc0) == 0x80 &&
				((c > 0xe0 && c != 0xed) || (c == 0xe0 && b1 >= 0xa0) || (c == 0xed && b1 < 0xa0)) {
				low := ((b1 & 3) << 6) | (b2 & 0x3f)
				hi := ((c & 0x0f) << 4) | ((b1 & 0x3c) >> 2)
				if isNarrowCastPrintableASCII(low) {
					ensureWin()
					cur.pushUnit(low, hi, true, stepStart, i+3)
				} else if low == 0 {
					curN, prevB := curLenAndLast()
					if curN >= 3 && isNarrowWordDotSlash(prevB) {
						ensureWin()
						cur.pushUnit(0, hi, true, stepStart, i+3)
					} else {
						flushCur()
					}
				} else {
					flushCur()
				}
				i += 3
				continue
			}
		} else if c >= 0xc4 && c <= 0xdf && i+1 < n {
			b1 := raw[i+1]
			if (b1 & 0xc0) == 0x80 {
				low := ((c & 3) << 6) | (b1 & 0x3f)
				hi := (c & 0x1c) >> 2
				if isNarrowCastPrintableASCII(low) {
					ensureWin()
					cur.pushUnit(low, hi, true, stepStart, i+2)
				} else if low == 0 {
					curN, prevB := curLenAndLast()
					if curN >= 3 && isNarrowWordDotSlash(prevB) {
						ensureWin()
						cur.pushUnit(0, hi, true, stepStart, i+2)
					} else {
						flushCur()
					}
				} else {
					flushCur()
				}
				i += 2
				continue
			}
		} else if (c == 0xc2 || c == 0xc3) && i+1 < n && (raw[i+1]&0xc0) == 0x80 {
			flushCur()
			i += 2
			continue
		}
		r, width := utf8.DecodeRune(raw[i:])
		if (r == utf8.RuneError && width <= 1) || r < 0x0100 {
			flushCur()
			if r == utf8.RuneError && width <= 1 {
				i++
			} else {
				i += width
			}
			continue
		}
		curN, prevB := curLenAndLast()
		if cur.canPushRune(r, curN, prevB) {
			ensureWin()
			_ = cur.pushRune(r, stepStart, i+width)
		} else {
			flushCur()
		}
		i += width
	}
	flushCur()

	if out.Count > 0 && winLen > 0 {
		var plan *TextPlan
		var lit *LiteralMask
		if opts != nil {
			plan = opts.NarrowingText
			lit = opts.NarrowingMask
		}
		evalNarrowWindows(winBuf[:winLen], hiBuf[:winLen], plan, lit, out)
	}
}

func evalNarrowWindows(w, hi []byte, plan *TextPlan, lit *LiteralMask, out *NarrowingFacts) {
	for pos := 0; pos < len(w); {
		end := bytes.IndexByte(w[pos:], 0x7f)
		if end < 0 {
			end = len(w)
		} else {
			end += pos
		}
		if end > pos {
			evalOneNarrowWindow(w[pos:end], hi[pos:end], plan, lit, out)
		}
		pos = end + 1
	}
}

func evalOneNarrowWindow(seg, shi []byte, plan *TextPlan, lit *LiteralMask, out *NarrowingFacts) {
	evalNarrowProximity(seg, shi, out)

	var foldedW, foldedH [1024]byte
	cw, ch := seg, shi
	if hasNarrowHexCandidate(seg, shi) {
		if fl, ok := foldNarrowHexLookups(seg, shi, &foldedW, &foldedH); ok {
			cw, ch = foldedW[:fl], foldedH[:fl]
			out.HexFolded = true
			for _, b := range cw {
				out.WindowMask[b>>6] |= 1 << (b & 63)
			}
		}
	}

	var plainBuf [1024]byte
	copy(plainBuf[:len(cw)], cw)
	for j := 0; j < len(cw); j++ {
		if ch[j] == 0 {
			continue
		}
		plainBuf[j] = 0xff
		b := cw[j]
		switch b {
		case ';', '|', '`', '$', '&':
			out.HasNarrowedSep = true
		case '\'', '"':
			out.NarrowedQuotes++
		}
		if b == 0 && j >= 3 && j+2 <= len(cw) && (cw[j+1] == '.' || isNarrowAlnum(cw[j+1])) {
			out.HasNulTrail = true
			if plan != nil {
				r := plan.Start(nil)
				r.Feed(cw[:j], true, nil)
				out.NulPrefixWords |= r.Words
				out.NulPrefixClasses |= uint64(r.Classes)
			}
			if lit != nil {
				l0, l1 := lit.Matches(cw[:j])
				t0, t1 := lit.Terminal(cw[:j])
				out.NulPrefixMask[0] |= l0
				out.NulPrefixMask[1] |= l1
				out.NulTerminalMask[0] |= t0
				out.NulTerminalMask[1] |= t1
			}
		}
		if b == '\r' || b == '\n' {
			p := j + 1
			for p < len(cw) && (cw[p] == '\r' || cw[p] == '\n' || cw[p] == ' ' || cw[p] == '\t') {
				p++
			}
			if p < len(cw) {
				rem := cw[p:min(len(cw), p+128)]
				if plan != nil {
					r := plan.Start(nil)
					r.Feed(rem, true, nil)
					out.AfterCRLFWords |= r.Words
					out.AfterCRLFClasses |= uint64(r.Classes)
				}
				if lit != nil {
					var line [129]byte
					line[0] = '\n'
					k := copy(line[1:], rem)
					l0, l1 := lit.Matches(line[:1+k])
					out.AfterCRLFMask[0] |= l0
					out.AfterCRLFMask[1] |= l1
				}
			}
		}
	}
	plain := plainBuf[:len(cw)]

	if plan != nil {
		out.HasText = true
		r := plan.Start(nil)
		r.Feed(cw, true, nil)
		out.TextWords |= r.Words
		out.TextClasses |= uint64(r.Classes)
		out.TextForms |= r.Forms

		rp := plan.Start(nil)
		rp.Feed(plain, true, nil)
		out.ChangedWords |= r.Words &^ rp.Words
		if out.AfterCRLFWords != 0 {
			out.AfterCRLFChanged |= evalPlainCRLFText(plain, plan, nil)
			out.AfterCRLFChanged = out.AfterCRLFWords &^ out.AfterCRLFChanged
		}
	}
	if lit != nil {
		m0, m1 := lit.Matches(cw)
		p0, p1 := lit.Matches(plain)
		out.Mask[0] |= m0
		out.Mask[1] |= m1
		out.PlainMask[0] |= p0
		out.PlainMask[1] |= p1
		out.ChangedMask[0] |= m0 &^ p0
		out.ChangedMask[1] |= m1 &^ p1

		evalTokenEndMasks(cw, lit, &out.TokenEndMask)
		evalTokenEndMasks(plain, lit, &out.TokenEndPlain)

		if out.AfterCRLFMask[0]|out.AfterCRLFMask[1] != 0 {
			var plainCRLF [2]uint64
			evalPlainCRLFLit(plain, lit, &plainCRLF)
			out.AfterCRLFPlain[0] |= plainCRLF[0]
			out.AfterCRLFPlain[1] |= plainCRLF[1]
		}
	}
}

func evalTokenEndMasks(b []byte, lit *LiteralMask, dst *[2]uint64) {
	for i, c := range b {
		if c == '"' || c == '\'' || c == ';' || c <= ' ' || c == '?' {
			if i > 0 {
				t0, t1 := lit.Terminal(b[:i])
				dst[0] |= t0
				dst[1] |= t1
			}
		}
	}
	if len(b) > 0 {
		t0, t1 := lit.Terminal(b)
		dst[0] |= t0
		dst[1] |= t1
	}
}

func evalPlainCRLFText(plain []byte, plan *TextPlan, _ *LiteralMask) uint64 {
	var seen uint64
	for i := 0; i+1 < len(plain); i++ {
		if plain[i] == '\r' && plain[i+1] == '\n' {
			p := i + 2
			for p < len(plain) && (plain[p] == '\r' || plain[p] == '\n' || plain[p] == ' ' || plain[p] == '\t') {
				p++
			}
			if p < len(plain) {
				rem := plain[p:min(len(plain), p+128)]
				r := plan.Start(nil)
				r.Feed(rem, true, nil)
				seen |= r.Words
			}
		}
	}
	return seen
}

func evalPlainCRLFLit(plain []byte, lit *LiteralMask, dst *[2]uint64) {
	for i := 0; i+1 < len(plain); i++ {
		if plain[i] == '\r' && plain[i+1] == '\n' {
			p := i + 2
			for p < len(plain) && (plain[p] == '\r' || plain[p] == '\n' || plain[p] == ' ' || plain[p] == '\t') {
				p++
			}
			if p < len(plain) {
				var line [129]byte
				line[0] = '\n'
				k := copy(line[1:], plain[p:min(len(plain), p+128)])
				l0, l1 := lit.Matches(line[:1+k])
				dst[0] |= l0
				dst[1] |= l1
			}
		}
	}
}

func hasNarrowHexCandidate(b, hi []byte) bool {
	for g, h := range hi {
		if h == 0 {
			continue
		}
		lo := max(0, g-3)
		for i := lo; i <= g; i++ {
			if b[i] == '%' || (b[i] == '\\' && i+1 < len(b) && (b[i+1] == 'x' || b[i+1] == 'X')) {
				return true
			}
		}
	}
	return false
}

func foldNarrowHexLookups(b, hi []byte, dstW, dstH *[1024]byte) (int, bool) {
	n := 0
	triggered := false
	for i := 0; i < len(b); i++ {
		if (b[i] == '%' && i+2 < len(b)) || (b[i] == '\\' && i+3 < len(b) && (b[i+1] == 'x' || b[i+1] == 'X')) {
			step := 3
			hOff := i + 1
			if b[i] == '\\' {
				step = 4
				hOff = i + 2
			}
			hn, ok1 := narrowHexNibble(b[hOff])
			ln, ok2 := narrowHexNibble(b[hOff+1])
			hasG := false
			for k := i; k < i+step; k++ {
				if hi[k] != 0 {
					hasG = true
					break
				}
			}
			if ok1 && ok2 && hasG {
				dec := (hn << 4) | ln
				if isNarrowCastPrintableASCII(dec) {
					dstW[n] = dec
					dstH[n] = 1
					n++
					triggered = true
					i += step - 1
					continue
				}
			}
		}
		dstW[n] = b[i]
		dstH[n] = hi[i]
		n++
	}
	return n, triggered
}

func evalNarrowProximity(b, hi []byte, out *NarrowingFacts) {
	n := len(b)
	if n < 6 {
		return
	}
	var ghostCnt, opPlusNul int
	for i := 0; i < n; i++ {
		if hi[i] != 0 {
			ghostCnt++
			if b[i] == 0 || isNarrowTargetOpOrSyntax(b[i]) {
				opPlusNul++
			}
		}
	}
	if ghostCnt < 3 || opPlusNul < 2 {
		return
	}
	const span = 26
	for start := 0; start < n; start++ {
		end := min(n, start+span)
		if end-start < 6 {
			break
		}
		ghosts := 0
		nonLatinEmojiGhosts := 0
		hardOps := 0
		nonLatinHardOps := 0
		plainAlnum := 0
		castLetters := 0
		adjPlainToGhostOp := false
		var scriptMask, nonLatinScriptMask uint8
		var sawAngle, sawDollarBrace, sawQuoteEq, sawSemiSlash, sawParens bool
		var hasLT, hasDollar, hasRBrace, hasQuote, hasEq, hasSemiPipe, hasLParen bool

		for j := start; j < end; j++ {
			ch := b[j]
			h := hi[j]
			if h != 0 {
				if h == 0xd8 || h == 0x20 {
					continue
				}
				ghosts++
				isLatinDiacritic := h == 0x01 || h == 0x02 || h == 0x1e
				scriptMask |= narrowScriptFamilyBit(h)
				if !isLatinDiacritic {
					nonLatinEmojiGhosts++
					nonLatinScriptMask |= narrowScriptFamilyBit(h)
				}
				if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') {
					castLetters++
				}
				if isNarrowHardDelimiter(ch) {
					hardOps++
					if !isLatinDiacritic {
						nonLatinHardOps++
					}
					if (j > 0 && hi[j-1] == 0 && isNarrowAlnum(b[j-1])) ||
						(j+1 < n && hi[j+1] == 0 && isNarrowAlnum(b[j+1])) {
						adjPlainToGhostOp = true
					}
				}
			} else if isNarrowAlnum(ch) {
				plainAlnum++
			}
			switch ch {
			case '<':
				hasLT = true
			case '>':
				if hasLT {
					sawAngle = true
				}
			case '$':
				hasDollar = true
			case '{':
				if hasDollar {
					sawDollarBrace = true
				}
			case '}':
				hasRBrace = true
			case '\'', '"':
				if hasEq {
					sawQuoteEq = true
				}
				hasQuote = true
			case '=':
				if hasQuote {
					sawQuoteEq = true
				}
				hasEq = true
			case ';', '|', '`':
				hasSemiPipe = true
			case '/':
				if hasSemiPipe {
					sawSemiSlash = true
				}
			case '(':
				hasLParen = true
			case ')':
				if hasLParen {
					sawParens = true
				}
			}
		}

		exprCluster := sawDollarBrace && (hasRBrace || sawParens)
		hasPairedSyntax := exprCluster || (sawAngle && (sawParens || hasEq || hasNarrowSlash(b[start:end]))) ||
			(sawQuoteEq && (plainAlnum >= 3 || sawParens)) || (sawSemiSlash && plainAlnum >= 3)
		scripts := bits.OnesCount8(scriptMask)
		nonLatinScripts := bits.OnesCount8(nonLatinScriptMask)

		matched := false
		switch {
		case ghosts >= 4 && nonLatinEmojiGhosts >= 2 && scripts >= 3 && nonLatinScripts >= 2 && hardOps >= 2 && nonLatinHardOps >= 2 && hasPairedSyntax && (plainAlnum+castLetters >= 3):
			matched = true
		case nonLatinEmojiGhosts >= 3 && nonLatinScripts >= 2 && nonLatinHardOps >= 2 && plainAlnum >= 3 && adjPlainToGhostOp && hasPairedSyntax:
			matched = true
		case nonLatinEmojiGhosts >= 8 && nonLatinScripts >= 2 && nonLatinHardOps >= 3 && castLetters >= 4 && hasPairedSyntax &&
			(plainAlnum != 0 || !sawAngle || hasNarrowCastTagName(b[start:end])):
			matched = true
		}
		if matched {
			out.ClusterFlags |= NarrowClusterPaired
			if exprCluster || sawDollarBrace {
				out.ClusterFlags |= NarrowClusterExpr
			}
			if sawAngle {
				out.ClusterFlags |= NarrowClusterAngle
				if hasNarrowCastTagName(b[start:end]) {
					out.ClusterFlags |= NarrowClusterTagName
				}
			}
			if sawSemiSlash {
				out.ClusterFlags |= NarrowClusterSemiSlash
			}
			if sawQuoteEq {
				out.ClusterFlags |= NarrowClusterQuoteEq
			}
		}
	}
}

func hasNarrowSlash(b []byte) bool {
	return bytes.IndexByte(b, '/') >= 0
}

func hasNarrowCastTagName(b []byte) bool {
	for i, c := range b {
		if c != '<' {
			continue
		}
		j := i + 1
		if j < len(b) && b[j] == '/' {
			j++
		}
		start := j
		for j < len(b) && ((b[j] >= 'A' && b[j] <= 'Z') || (b[j] >= 'a' && b[j] <= 'z')) {
			j++
		}
		if j-start >= 2 && j < len(b) && (b[j] == '>' || b[j] == ' ' || b[j] == '/') {
			return true
		}
	}
	return false
}
