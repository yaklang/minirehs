package ragel

// PrintableKind describes a tentative spelling, never a declared
// transport. A complete field can have at most one such hypothesis.
type PrintableKind uint8

const (
	Base64ThenROT13 PrintableKind = iota + 1
	ROT13ThenBase64
	Base64ThenHex
	HexThenBase64
)

// Bound the additional work to one short, printable scalar. No prefix
// can be returned when the field exceeds the supported token size.
const MaxPrintableToken = 344

type textCandidate struct {
	data    [MaxPrintableToken / 4 * 3]byte
	n       uint16
	invalid bool
}

// A hexadecimal inner spelling is a reduction of the printable
// candidate, not a third source of symbols. It has at most half as
// many bytes. Keep the original spelling intact until the field ends.
type hexReduction struct {
	data             [MaxPrintableToken / 8 * 3]byte
	n                uint16
	high             byte
	pending, invalid bool
}

func (h *hexReduction) feed(b byte) {
	if h.invalid {
		return
	}
	v := ASCIIHexValue(b)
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

// PrintableToken keeps two strict, bounded printable alternatives. Its
// zero value starts an independent token. It never borrows input bytes.
type PrintableToken struct {
	q              [4]byte
	n              uint16
	pad, invalid   bool
	plain, rotated textCandidate
	hex            hexReduction
	fromHex        bool
	high           byte
}

// Spelling yields an independent, borrowed hypothesis for a complete token.
// The receiver owns the output. It cannot be combined with another view.
func (t *PrintableToken) Spelling() ([]byte, PrintableKind) {
	if t.invalid || t.n < 8 || t.n%4 != 0 || t.plain.invalid == t.rotated.invalid {
		return nil, 0
	}
	if !t.plain.invalid {
		if t.fromHex {
			if t.n%8 != 0 {
				return nil, 0
			}
			return t.plain.data[:t.plain.n:t.plain.n], HexThenBase64
		}
		// A complete hexadecimal alphabet cannot itself contain
		// operators, whitespace or quotes. Incomplete pairs never
		// supply a reduced prefix.
		if h := &t.hex; !h.invalid && !h.pending && h.n != 0 {
			return h.data[:h.n:h.n], Base64ThenHex
		}
		return t.plain.data[:t.plain.n:t.plain.n], Base64ThenROT13
	}
	return t.rotated.data[:t.rotated.n:t.rotated.n], ROT13ThenBase64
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

// MayHavePrintableToken reports whether an unescaped raw ASCII slice could
// yield a non-empty Spelling() hypothesis. It fails fast on the first
// invalid 4-byte quantum without allocating or resetting a Workspace.
func MayHavePrintableToken(raw []byte) bool {
	n := len(raw)
	if n < 8 || n > MaxPrintableToken || n%4 != 0 {
		return false
	}
	var t PrintableToken
	for i := 0; i < n; i++ {
		t.Push(raw[i])
		if t.invalid {
			return false
		}
	}
	if t.fromHex && t.n%8 != 0 {
		return false
	}
	return t.plain.invalid != t.rotated.invalid
}

// Push admits the next contiguous symbol of the same field.
func (t *PrintableToken) Push(b byte) {
	if t.invalid {
		return
	}
	if b < '!' || b > '~' ||
		t.n == MaxPrintableToken {
		t.invalid = true
		return
	}
	if t.n == 0 && b >= '2' && b <= '7' {
		// The high nibble of an ASCII base64 character is 2..7.
		// Those leading digits cannot yield printable base64 output
		// in either of the two existing interpretations.
		t.fromHex, t.rotated.invalid = true, true
	}
	t.n++
	n := t.n
	if t.fromHex {
		v := ASCIIHexValue(b)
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

// DecodedBytes reports the derived-view charge for the current prefix.
func (t *PrintableToken) DecodedBytes() uint32 {
	if t.fromHex {
		return uint32(t.n/2 + t.plain.n)
	}
	return uint32(max(t.plain.n+t.hex.n, t.rotated.n))
}

// Reject terminates the candidate on an out-of-alphabet input event.
func (t *PrintableToken) Reject() { t.invalid = true }

// Rejected reports that no continuation can match this token.
func (t *PrintableToken) Rejected() bool { return t.invalid }
