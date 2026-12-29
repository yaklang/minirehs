package ragel

// RadixCapture selects two outputs of LanguageHead.Starts. Open marks
// the end of a four-symbol radix-64 prefix. Again marks any subsequent
// possible record. Those two bits do not represent suffix lengths.
// Only a unique, unambiguous view may establish a negative result.
type RadixCapture struct {
	Open, Again      uint64
	Space, Ambiguous [4]uint64
	Terms            *LiteralMask
	Form             *ASCIIClassifier
}
type RadixCaptureFacts struct {
	Seen   bool
	Status GrammarStatus
	Bytes  int
	Terms  [2]uint64
	Forms  uint64
}
type radixCaptureState struct {
	last         uint32
	word, form   uint16
	count, carry byte
	closed       bool
}

func (r *radixCaptureState) put(p *RadixCapture, f *RadixCaptureFacts, b byte, m uint64) {
	if !f.Seen {
		r.last = r.last<<8 | uint32(b)
		if m&p.Open == 0 {
			return
		}
		f.Seen = true
		r.form = 1
		// The opening quartet is a fixed-size lookbehind. Reduce
		// its three derived bytes at activation without retaining text.
		var bits uint32
		for shift := 24; shift >= 0; shift -= 8 {
			x := pathSextet(byte(r.last >> shift))
			if x > 63 {
				f.Status = Invalid
				return
			}
			bits = bits<<6 | uint32(x)
		}
		r.last = 0
		r.commit(p, f, byte(bits>>16))
		r.commit(p, f, byte(bits>>8))
		r.commit(p, f, byte(bits))
		return
	}
	if m&(p.Open|p.Again) != 0 {
		f.Status |= Pending
	}
	if r.closed || f.Status != 0 {
		return
	}
	if p.Ambiguous[b>>6]&(1<<(b&63)) != 0 {
		f.Status = Pending
		return
	}
	if p.Space[b>>6]&(1<<(b&63)) != 0 {
		return
	}
	x := pathSextet(b)
	if x > 63 {
		r.closed = true
		return
	}
	k := r.count + 6
	v := uint16(r.carry)<<6 | uint16(x)
	if k >= 8 {
		k -= 8
		r.commit(p, f, byte(v>>k))
	}
	r.carry = byte(v)
	r.count = k
}
func (r *radixCaptureState) commit(p *RadixCapture, f *RadixCaptureFacts, b byte) {
	f.Bytes++
	next, a, c := p.Terms.Step(r.word, b)
	r.word = next
	f.Terms[0] |= a
	f.Terms[1] |= c
	if b >= 128 {
		r.form = 1
		return
	}
	r.form = p.Form.next[r.form][b]
	f.Forms |= p.Form.output[r.form]
}
