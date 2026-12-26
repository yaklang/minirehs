package ragel

// IPv4Numbers describes the lexical components of a numeric host. Each
// component is saturated to 32 bits. Overflow records that information
// was lost. A leading zero is recorded even if an 8 or 9 selected the
// decimal interpretation. No network address policy is applied.
type IPv4Numbers struct {
	Parts            [4]uint32
	Count            int
	Longest          int
	LeadingZero, Hex bool
	Status           GrammarStatus
}

// Packed applies the historical one-to-four component IPv4 layout.
// The low bits of a wide component are returned alongside fits=false.
// A consumer requiring a valid address must check fits.
func (f IPv4Numbers) Packed() (value uint32, fits bool) {
	if f.Status&^Overflow != 0 || f.Count < 1 || f.Count > 4 {
		return 0, false
	}
	a, b, c, d := f.Parts[0], f.Parts[1], f.Parts[2], f.Parts[3]
	ok := f.Status == 0
	switch f.Count {
	case 1:
		return a, ok
	case 2:
		return a<<24 | b&0xffffff, ok && a <= 255 && b <= 0xffffff
	case 3:
		return a<<24 | (b&255)<<16 | c&0xffff, ok && a <= 255 && b <= 255 && c <= 0xffff
	default:
		return a<<24 | (b&255)<<16 | (c&255)<<8 | d&255, ok && (a|b|c|d) <= 255
	}
}

// IPv4NumberReader runs the decimal and provisional octal interpretations
// together. A late decimal digit never causes a restart of the label.
// A zero reader starts a new host. Facts does not close the reader.
type IPv4NumberReader struct {
	f                  IPv4Numbers
	width              int
	dec, base          uint64
	zero, hex, decimal bool
}

const numberLimit = uint64(1) << 32

func (r *IPv4NumberReader) push(c byte) {
	if c == '.' {
		r.commit()
		return
	}
	if r.width == 0 {
		if c < '0' || c > '9' {
			r.f.Status |= Invalid
			return
		}
		r.zero = c == '0'
		r.dec = uint64(c - '0')
		r.width = 1
		return
	}
	r.width++
	if r.zero && r.width == 2 && c|32 == 'x' {
		r.hex = true
		return
	}
	if r.hex {
		v := ASCIIHexValue(c)
		if v < 0 {
			r.f.Status |= Invalid
			return
		}
		r.base = min(numberLimit, r.base*16+uint64(v))
		return
	}
	d := uint64(c - '0')
	if d > 9 {
		r.f.Status |= Invalid
		return
	}
	r.dec = min(numberLimit, r.dec*10+d)
	if r.zero {
		r.decimal = r.decimal || d > 7
		r.base = min(numberLimit, r.base*8+d)
	}
}
func (r *IPv4NumberReader) commit() {
	f := &r.f
	if r.width == 0 || r.hex && r.width == 2 || f.Count == len(f.Parts) {
		f.Status |= Invalid
		return
	}
	x := r.dec
	if r.hex {
		f.Hex = true
		x = r.base
	} else if r.zero && r.width > 1 {
		f.LeadingZero = true
		if !r.decimal {
			x = r.base
		}
	}
	if x == numberLimit {
		f.Status |= Overflow
		x--
	}
	f.Parts[f.Count] = uint32(x)
	f.Count++
	f.Longest = max(f.Longest, r.width)
	r.width, r.base, r.dec = 0, 0, 0
	r.zero, r.hex, r.decimal = false, false, false
}
func (r *IPv4NumberReader) Feed(chunk []byte) {
	for _, b := range chunk {
		if r.f.Status&Invalid != 0 {
			return
		}
		r.push(b)
	}
}

// Facts treats the current offset as the end of the spelling. Use
// committed endpoints only. An incomplete last component is Invalid.
func (r IPv4NumberReader) Facts() IPv4Numbers {
	if r.f.Status&Invalid == 0 {
		r.commit()
	}
	return r.f
}
func ParseIPv4Numbers(b []byte) IPv4Numbers {
	var r IPv4NumberReader
	r.Feed(b)
	return r.Facts()
}
