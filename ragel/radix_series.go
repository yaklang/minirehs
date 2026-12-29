package ragel

import "errors"

// RadixSeries recognizes the first exact prefix of a delimited record.
// The first part uses unpadded URL radix-64, the second is opaque and
// the first symbol of the third selects a declared terminal class. Only
// aggregate facts escape the reduction. Min and Max are grammar bounds
// on the first part, measured before decoding.
type RadixSeries struct {
	Lead                     string
	Min, Max                 int
	Separator                byte
	RejectBefore, Boundaries [4]uint64
	Classes                  *LiteralMask
}
type RadixSeriesFacts struct {
	Terms              [2]uint64
	Decoded, Body      int
	Found, Valid, Tail bool
}
type radixSeriesPlan struct {
	RadixSeries
	leadMask, lead uint64
	seed           radixSeriesState
	facts          RadixSeriesFacts
}
type radixSeriesState struct {
	history             uint64
	word                uint16
	phase, count, carry byte
	width               int
}

const (
	seekPart = iota
	radixPart
	opaquePart
	tailPart
	donePart
)

func compileRadixSeries(s RadixSeries) (*radixSeriesPlan, error) {
	if len(s.Lead) == 0 || len(s.Lead) > 7 || s.Min < len(s.Lead) || s.Max < s.Min || s.Classes == nil || urlDigit(s.Separator) < 64 {
		return nil, errors.New("ragel: invalid radix series")
	}
	p := &radixSeriesPlan{RadixSeries: s}
	p.seed.phase = radixPart
	p.facts.Found = true
	for i := 0; i < len(s.Lead); i++ {
		c := s.Lead[i]
		if urlDigit(c) >= 64 {
			return nil, errors.New("ragel: non-alphabet lead")
		}
		p.leadMask = p.leadMask<<8 | 255
		p.lead = p.lead<<8 | uint64(c)
		p.seed.digit(p, &p.facts, c)
	}
	return p, nil
}
func urlDigit(c byte) byte {
	if c == '+' || c == '/' {
		return 255
	}
	return pathSextet(c)
}
func (r *radixSeriesState) digit(p *radixSeriesPlan, f *RadixSeriesFacts, c byte) {
	x := urlDigit(c)
	if x >= 64 || r.width >= p.Max {
		r.phase = donePart
		return
	}
	r.width++
	k := r.count + 6
	v := uint16(r.carry)<<6 | uint16(x)
	if k >= 8 {
		k -= 8
		r2, a, b := p.Classes.Step(r.word, byte(v>>k))
		r.word = r2
		f.Terms[0] |= a
		f.Terms[1] |= b
		f.Decoded++
	}
	r.carry = byte(v)
	r.count = k
}
func (r *radixSeriesState) put(p *radixSeriesPlan, f *RadixSeriesFacts, c byte, pos int) {
	switch r.phase {
	case seekPart:
		r.history = r.history<<8 | uint64(c)
		if r.history&p.leadMask != p.lead {
			return
		}
		prev := byte(r.history >> (8 * len(p.Lead)))
		if pos >= len(p.Lead) && p.RejectBefore[prev>>6]&(1<<(prev&63)) != 0 {
			f.Found = true
			r.phase = donePart
			return
		}
		*r = p.seed
		*f = p.facts
	case radixPart:
		if c == p.Separator {
			if r.width < p.Min || r.width%4 == 1 {
				r.phase = donePart
				return
			}
			r.phase = opaquePart
			return
		}
		r.digit(p, f, c)
	case opaquePart:
		if c == p.Separator {
			r.phase = tailPart
			f.Valid = true
			return
		}
		f.Body++
	case tailPart:
		f.Tail = p.Boundaries[c>>6]&(1<<(c&63)) == 0
		r.phase = donePart
	}
}
