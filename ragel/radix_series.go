package ragel

import (
	"bytes"
	"errors"
)

// RadixSeries recognizes the first exact prefix of a delimited record.
// The first part uses unpadded URL radix-64, the second is opaque and
// the first symbol of the third selects a declared terminal class. Only
// aggregate facts escape the reduction. Min and Max are grammar bounds
// on the first part, measured before decoding.
type RadixSeries struct {
	BodyClasses              *LiteralMask
	BodyIf                   uint64
	BodyMax                  int
	Lead                     string
	Min, Max                 int
	Separator                byte
	RejectBefore, Boundaries [4]uint64
	Classes                  *LiteralMask
	Forms                    *ASCIIClassifier
}
type RadixSeriesFacts struct {
	BodyTerms   [2]uint64
	BodyStatus  GrammarStatus
	InvalidTail bool
	Forms       uint64
	// FinalForms reports exact terminal membership of the complete first
	// decoded part. Searches reported in Forms remain independently visible.
	FinalForms uint64
	// Repeated is the subset of Terms[0] with multiple terminal positions.
	Repeated           uint64
	NonASCII           bool
	Terms              [2]uint64
	Decoded, Body      int
	Found, Valid, Tail bool
}
type radixSeriesPlan struct {
	RadixSeries
	leadBytes      []byte
	leadMask, lead uint64
	seed           radixSeriesState
	facts          RadixSeriesFacts
}
type radixSeriesState struct {
	history             uint64
	word, form          uint16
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
	if (s.BodyClasses == nil) != (s.BodyMax == 0) || s.BodyMax < 0 || s.BodyIf != 0 && (s.BodyClasses == nil || s.Forms == nil) {
		return nil, errors.New("ragel: invalid second-part subscription")
	}
	if len(s.Lead) == 0 || len(s.Lead) > 7 || s.Min < len(s.Lead) || s.Max < s.Min || s.Classes == nil || urlDigit(s.Separator) < 64 {
		return nil, errors.New("ragel: invalid radix series")
	}
	p := &radixSeriesPlan{RadixSeries: s, leadBytes: []byte(s.Lead)}
	if s.Forms != nil && (len(s.Forms.next) < 2 || s.Forms.output[1] != 0) {
		return nil, errors.New("ragel: invalid radix form")
	}
	p.seed.form = 1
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
		sym := byte(v >> k)
		if p.Forms != nil {
			if sym >= 128 {
				r.form = 1
				f.NonASCII = true
			} else {
				r.form = p.Forms.next[r.form][sym]
				f.Forms |= p.Forms.output[r.form]
			}
		}
		r2, a, b := p.Classes.Step(r.word, sym)
		r.word = r2
		f.Repeated |= f.Terms[0] & a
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
			if p.Forms != nil && !f.NonASCII {
				f.FinalForms = p.Forms.output[r.form]
			}
			r.word, r.count, r.carry = 0, 0, 0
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
		if p.BodyClasses == nil || p.BodyIf != 0 && f.Forms&p.BodyIf == 0 || f.BodyStatus != 0 {
			return
		}
		if f.Body > p.BodyMax {
			f.BodyStatus = Truncated
			return
		}
		x := urlDigit(c)
		if x >= 64 {
			f.BodyStatus = Invalid
			return
		}
		n := r.count + 6
		v := uint16(r.carry)<<6 | uint16(x)
		if n >= 8 {
			n -= 8
			q, a, b := p.BodyClasses.Step(r.word, byte(v>>n))
			r.word = q
			f.BodyTerms[0] |= a
			f.BodyTerms[1] |= b
		}
		r.count, r.carry = n, byte(v)
	case tailPart:
		if p.Boundaries[c>>6]&(1<<(c&63)) != 0 {
			r.phase = donePart
		} else {
			f.Tail = true
			if urlDigit(c) >= 64 {
				f.InvalidTail = true
				r.phase = donePart
			}
		}
	}
}

func (r *radixSeriesState) matchLead(p *radixSeriesPlan, f *RadixSeriesFacts, pos int) {
	prev := byte(r.history >> (8 * len(p.Lead)))
	if pos >= len(p.Lead) && p.RejectBefore[prev>>6]&(1<<(prev&63)) != 0 {
		f.Found = true
		r.phase = donePart
		return
	}
	*r = p.seed
	*f = p.facts
}

func (p *radixSeriesPlan) eval(data []byte) RadixSeriesFacts {
	if len(data) < len(p.leadBytes) {
		return RadixSeriesFacts{}
	}
	idx := bytes.Index(data, p.leadBytes)
	if idx < 0 {
		return RadixSeriesFacts{}
	}
	var f RadixSeriesFacts
	if idx > 0 {
		prev := data[idx-1]
		if p.RejectBefore[prev>>6]&(1<<(prev&63)) != 0 {
			f.Found = true
			return f
		}
	}
	r := p.seed
	f = p.facts
	for i := idx + len(p.leadBytes); i < len(data) && r.phase != donePart; i++ {
		if r.phase == opaquePart && (p.BodyClasses == nil || (p.BodyIf != 0 && f.Forms&p.BodyIf == 0) || f.BodyStatus != 0) {
			sep := bytes.IndexByte(data[i:], p.Separator)
			if sep < 0 {
				f.Body += len(data) - i
				break
			}
			f.Body += sep
			i += sep
			r.phase = tailPart
			f.Valid = true
			continue
		}
		r.put(p, &f, data[i], i)
	}
	return f
}
