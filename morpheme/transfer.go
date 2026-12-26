package morpheme

// TextTransform describes a tentative spelling, never a declared
// transport. A complete field can have at most one such hypothesis.
type TextTransform uint8

const (
	Base64ThenROT13 TextTransform = iota + 1
	ROT13ThenBase64
	Base64ThenHex
	HexThenBase64
)

// Bound the additional work to one short, printable scalar. No prefix
// can be returned when the field exceeds the supported token size.
const MaxTransferToken = 344

type textCandidate struct {
	data    [MaxTransferToken / 4 * 3]byte
	n       uint16
	invalid bool
}

// A hexadecimal inner spelling is a reduction of the printable
// candidate, not a third source of symbols. It has at most half as
// many bytes. Keep the original spelling intact until the field ends.
type hexReduction struct {
	data             [MaxTransferToken / 8 * 3]byte
	n                uint16
	high             byte
	pending, invalid bool
}

func (h *hexReduction) feed(b byte) {
	if h.invalid {
		return
	}
	v := hexVal(b)
	if v < 0 {
		h.invalid = true
		return
	}
	if !h.pending {
		h.high, h.pending = byte(v)<<4, true
		return
	}
	x := h.high | byte(v)
	if x < ' ' || x > '~' || int(h.n) == len(h.data) {
		h.invalid = true
		return
	}
	h.data[h.n] = x
	h.n++
	h.pending = false
}

type textTransfer struct {
	q              [4]byte
	n              uint16
	pad, invalid   bool
	plain, rotated textCandidate
	hex            hexReduction
	fromHex        bool
	high           byte
}

// ObserveTextTransfer opts in for the next complete field, immediately
// after Reset. Recognition consumes input events before quote replay.
// It cannot change the atoms, reducers or vectors of either lane.
func (w *Workspace) ObserveTextTransfer() {
	if w.rawPos == 0 && !w.finished && w.curFieldID == 0 {
		if w.cfg.Budget.MaxDerivedViews == 0 {
			w.Status |= StatusOverflowViews | StatusPartial
			return
		}
		if k := w.cfg.Budget.MaxParallelCandidates; k != 0 && k < 2 {
			w.Status |= StatusOverflowCandidates | StatusPartial
			return
		}
		w.transfer = true
		w.lanes[0].text = textTransfer{}
	}
}

// TextTransfer exposes a borrowed hypothesis only after Finish. The
// caller must validate an independent complete structure. The result
// cannot be combined with symbols from the source or other fields.
func (w *Workspace) TextTransfer() ([]byte, TextTransform) {
	if !w.transfer || !w.finished || w.curFieldID > 1 || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 {
		return nil, 0
	}
	t := &w.lanes[0].text
	if w.DerivedChanged() {
		if !w.cfg.DeclaredOnly {
			return nil, 0
		}
		t = &w.lanes[1].text
	}
	if t.invalid || t.n < 8 || t.n%4 != 0 || t.plain.invalid == t.rotated.invalid {
		return nil, 0
	}
	if !t.plain.invalid {
		if t.fromHex {
			if t.n%8 != 0 {
				return nil, 0
			}
			return t.plain.data[:t.plain.n], HexThenBase64
		}
		// A complete hexadecimal alphabet cannot itself contain
		// operators, whitespace or quotes. Incomplete pairs never
		// supply a reduced prefix.
		if h := &t.hex; !h.invalid && !h.pending && h.n != 0 {
			return h.data[:h.n], Base64ThenHex
		}
		return t.plain.data[:t.plain.n], Base64ThenROT13
	}
	return t.rotated.data[:t.rotated.n], ROT13ThenBase64
}

func rotateASCII(b byte) byte {
	switch {
	case b >= 'A' && b <= 'M' || b >= 'a' && b <= 'm':
		return b + 13
	case b >= 'N' && b <= 'Z' || b >= 'n' && b <= 'z':
		return b - 13
	}
	return b
}

var b64StrictLUT = func() (lut [256]uint8) {
	for i := range lut {
		lut[i] = 0xff
	}
	for i := uint8(0); i < 26; i++ {
		lut['A'+i] = i
		lut['a'+i] = 26 + i
	}
	for i := uint8(0); i < 10; i++ {
		lut['0'+i] = 52 + i
	}
	lut['+'] = 62
	lut['/'] = 63
	return lut
}()

func strictDecodeQuantum(dst []byte, q [4]byte) (int, bool) {
	v0, v1 := b64StrictLUT[q[0]], b64StrictLUT[q[1]]
	if (v0 | v1) == 0xff {
		return 0, false
	}
	if q[2] == '=' {
		if q[3] != '=' || v1&0x0f != 0 {
			return 0, false
		}
		dst[0] = (v0 << 2) | (v1 >> 4)
		return 1, true
	}
	v2 := b64StrictLUT[q[2]]
	if v2 == 0xff {
		return 0, false
	}
	if q[3] == '=' {
		if v2&0x03 != 0 {
			return 0, false
		}
		dst[0] = (v0 << 2) | (v1 >> 4)
		dst[1] = (v1 << 4) | (v2 >> 2)
		return 2, true
	}
	v3 := b64StrictLUT[q[3]]
	if v3 == 0xff {
		return 0, false
	}
	dst[0] = (v0 << 2) | (v1 >> 4)
	dst[1] = (v1 << 4) | (v2 >> 2)
	dst[2] = (v2 << 6) | v3
	return 3, true
}

func (c *textCandidate) quantum(q [4]byte, hex *hexReduction) {
	if c.invalid {
		return
	}
	dst := c.data[c.n : c.n+3]
	n, ok := strictDecodeQuantum(dst, q)
	if !ok {
		c.invalid = true
		return
	}
	for i, b := range dst[:n] {
		if b < ' ' || b > '~' {
			c.invalid = true
			return
		}
		if hex != nil {
			hex.feed(b)
			dst[i] = rotateASCII(b)
		}
	}
	c.n += uint16(n)
}

// MayHaveTextTransferASCII reports whether an unescaped raw ASCII slice could
// yield a non-empty TextTransfer() hypothesis. It fails fast on the first
// invalid 4-byte quantum without allocating or resetting a Workspace.
func MayHaveTextTransferASCII(raw []byte) bool {
	n := len(raw)
	if n < 8 || n > MaxTransferToken || n%4 != 0 {
		return false
	}
	var t textTransfer
	for i := 0; i < n; i++ {
		t.feed(runeEvent{r: rune(raw[i]), rawStart: uint32(i), rawEnd: uint32(i + 1), validUTF8: true})
		if t.invalid {
			return false
		}
	}
	if t.fromHex && t.n%8 != 0 {
		return false
	}
	return t.plain.invalid != t.rotated.invalid
}

func (t *textTransfer) feed(ev runeEvent) {
	if t.invalid {
		return
	}
	if !ev.validUTF8 || ev.r < '!' || ev.r > '~' || ev.transform & ^(TransformURLPercent|TransformJSONEscape) != 0 ||
		t.n == MaxTransferToken {
		t.invalid = true
		return
	}
	b := byte(ev.r)
	if t.n == 0 && b >= '2' && b <= '7' {
		// The high nibble of an ASCII base64 character is 2..7.
		// Those leading digits cannot yield printable base64 output
		// in either of the two existing interpretations.
		t.fromHex, t.rotated.invalid = true, true
	}
	t.n++
	n := t.n
	if t.fromHex {
		v := hexVal(b)
		if v < 0 {
			t.invalid = true
			return
		}
		if n%2 != 0 {
			t.high = byte(v) << 4
			return
		}
		b = t.high | byte(v)
		n /= 2
	}
	// The standard decoder ignores CR and LF. A field hypothesis
	// requires an unbroken token, including after a pair reduction.
	if b < '!' || b > '~' || t.pad && b != '=' {
		t.invalid = true
		return
	}
	t.pad = b == '='
	t.q[(n-1)%4] = b
	if n%4 != 0 {
		return
	}
	if t.fromHex {
		t.plain.quantum(t.q, nil)
		t.invalid = t.plain.invalid
		return
	}
	t.plain.quantum(t.q, &t.hex)
	q := t.q
	for i, b := range q {
		q[i] = rotateASCII(b)
	}
	t.rotated.quantum(q, nil)
	t.invalid = t.plain.invalid && t.rotated.invalid
}

func (t *textTransfer) decodedBytes() uint32 {
	if t.fromHex {
		return uint32(t.n/2 + t.plain.n)
	}
	return uint32(max(t.plain.n+t.hex.n, t.rotated.n))
}

func (w *Workspace) feedInput(l *laneLexer, ev runeEvent) {
	if w.observeColumns || w.observeLayout {
		w.observeRecordInput(l, ev)
	}
	if w.observeOperand {
		w.collectOperand(l, ev)
	}
	if w.transfer {
		if l.fieldID != 0 {
			w.transfer = false
		} else {
			t := &w.lanes[w.laneIndex(l.view)].text
			t.feed(ev)
			if k := w.cfg.Budget.MaxDecodeBytes; k != 0 && t.decodedBytes() > k {
				w.transfer = false
				w.Status |= StatusOverflowViews | StatusPartial
			}
		}
	}
	if ev.r < ' ' {
		w.lanes[w.laneIndex(l.view)].recordLayout(ev.r, l.viewPos)
	}
	w.feedLaneRune(l, ev)
}
