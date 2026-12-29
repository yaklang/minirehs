package ragel

import "math/bits"

// Framing is a finite-state reduction, not a search on a completed
// spelling. Multiple productions can share the same run of decimal bytes.
type sizeRun struct {
	start int
	live  uint32
	state byte
}
type sizeFacts struct {
	run       sizeRun
	open, hit uint32
	pending   uint32
	ready     int
}

// An unterminated suffix is kept independently of the input buffer.
// Quoted frames require two bytes beyond the quote and eight in total.
func (s *sizeFacts) push(d *envelopeProgram, pos int, b, prev byte, embedded bool) {
	if s.pending != 0 && pos >= s.ready && (!embedded || !envelopeSpace(b)) {
		s.hit |= s.pending
		s.pending = 0
	}
	if b == '}' {
		s.hit |= s.open
	}
	if r := &s.run; r.live != 0 {
		switch r.state {
		case 0:
			if b == ':' {
				r.state = 1
				return
			}
		case 1, 2, 3:
			if b >= '0' && b <= '9' {
				r.state = 3
				return
			}
			if r.state == 1 && b == '+' {
				for x := r.live; x != 0; x &= x - 1 {
					i := bits.TrailingZeros32(x)
					if !d.plan.textRules[i].allowPlus {
						r.live &^= 1 << i
					}
				}
				r.state = 2
				return
			}
			if r.state == 3 && b == ':' {
				r.state = 4
				return
			}
		case 4:
			switch b {
			case '"':
				if hit := r.live &^ d.braced; hit != 0 {
					s.pending = hit
					s.ready = max(r.start+7, pos+2)
				}
			case '{':
				s.open |= r.live & d.braced
			}
		}
		r.live = 0
	}
	k := d.kindStart[b]
	if pos > 0 {
		if !embedded {
			return
		}
		k &= d.embedded &^ s.hit
		for x := k; x != 0; x &= x - 1 {
			i := bits.TrailingZeros32(x)
			if !byteInMask4(&d.plan.textRules[i].preBoundarySet, prev) {
				k &^= 1 << i
			}
		}
	} else if !embedded {
		k &^= d.embedded
	}
	if k != 0 {
		s.run = sizeRun{start: pos, live: k}
	}
}

type envelopeBody struct {
	compression   envelopeCompressed
	size          sizeFacts
	head          [envelopeLookahead]byte
	hits          [WireFormatMaxMasks][2]uint64
	pending       [WireFormatMaxMasks][2]uint64
	wait          uint16
	sample, later uint64
	bytes         int
}

func envelopeSpace(b byte) bool { return b == ' ' || b >= '\t' && b <= '\r' }

func (z *envelopeBody) begin() {
	z.size = sizeFacts{}
	z.compression.source = z.compression.source[:0]
	z.hits = [WireFormatMaxMasks][2]uint64{}
	z.bytes, z.wait, z.sample, z.later = 0, 0, 0, 0
}

// Dictionary terms may cross an internal space. A match ending on a
// trim byte is speculative until a later non-space byte commits it.
func (z *envelopeBody) confirm() {
	for m := z.wait; m != 0; m &= m - 1 {
		i := bits.TrailingZeros16(m)
		z.hits[i][0] |= z.pending[i][0]
		z.hits[i][1] |= z.pending[i][1]
	}
	z.wait = 0
	z.sample |= z.later
	z.later = 0
}

func (z *envelopeBody) word(v *envelopeOutput, pad bool) {
	if z.bytes < len(v.word) {
		return
	}
	if v.kind == envSample {
		if pad {
			z.later |= 1 << v.bit
		} else {
			z.sample |= 1 << v.bit
		}
		return
	}
	w := &z.hits[v.slot]
	if pad {
		w = &z.pending[v.slot]
		if z.wait&(1<<v.slot) == 0 {
			*w = [2]uint64{}
			z.wait |= 1 << v.slot
		}
	}
	w[v.bit>>6] |= 1 << (v.bit & 63)
}

func gateEnvelope(hits *[WireFormatMaxMasks][2]uint64, p *WireFormatPlan, out *WireFormatFacts) {
	for i := range p.spec.Masks {
		if hits[i] == [2]uint64{} {
			continue
		}
		if gate := p.spec.MaskFormatGate[i]; gate == 0 || gate&out.Formats != 0 {
			out.MaskHits[i][0] |= hits[i][0]
			out.MaskHits[i][1] |= hits[i][1]
		}
	}
}

// Only a fixed-size header is retained for byte-offset and magic
// comparisons. minLen is relative to the full, committed spelling.
func (z *envelopeBody) binary(d *envelopeProgram, n int) WireFormatBits {
	if n < 4 {
		return 0
	}
	prefix := z.head[:min(n, len(z.head))]
	for i := range d.plan.binaryRules {
		r := &d.plan.binaryRules[i]
		if n >= r.minLen && headerMatches(prefix, r) {
			return r.format
		}
	}
	if n < 6 {
		return 0
	}
	for i := range d.plan.textRules {
		r := &d.plan.textRules[i]
		if r.checkUnpacked && z.size.hit&(1<<i) != 0 && (r.kind == WireTextColonLenBraced || r.kind == WireTextColonLenQuoted) {
			return r.format
		}
	}
	return 0
}

func (t *envelopeColumn) shapes(out *WireFormatFacts) {
	d := t.def
	for i := range d.plan.textRules {
		r := &d.plan.textRules[i]
		if r.skipIfFormats&out.Formats != 0 {
			continue
		}
		if r.needByte != 0 && !asciiMaskHas(t.low, t.high, r.needByte) {
			continue
		}
		ok := false
		switch r.kind {
		case WireTextColonLenBraced, WireTextColonLenQuoted, WireTextEmbeddedColonLenQuoted:
			ok = t.body.size.hit&(1<<i) != 0 && t.end >= 6
		case WireTextAngleMarkup:
			ok = t.body.head[0] == '<' && (t.greater > 3 || t.markers&(1<<i) != 0)
		case WireTextMarkerSet:
			ok = t.markers&(1<<i) != 0
		case WireTextLeadWithByte:
			ok = byteInMask4(&r.leadSet, t.body.head[0])
		}
		if ok {
			out.Formats |= r.format
		}
	}
}
