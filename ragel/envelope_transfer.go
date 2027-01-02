package ragel

// Each derived stream has its own AC state. A token that is already
// being reduced on an identical transport track borrows that transition
// until the alphabets, transfer limits or printable requirements diverge.
type envelopeTransfer struct {
	body               envelopeBody
	word               uint16
	left, alphabet     byte
	state, digits, pad int
	stopped            bool
}

func (r *envelopeTransfer) begin() {
	r.body.begin()
	r.state, r.digits, r.pad, r.word, r.left, r.alphabet, r.stopped = 0, 0, 0, 0, 0, 0, false
}
func (r *envelopeTransfer) valid() bool {
	if r.digits&3 == 1 || r.alphabet == 192 {
		return false
	}
	if r.alphabet == 128 || (r.digits+r.pad)&3 != 0 {
		return r.digits >= 8
	}
	return r.digits+r.pad >= 8 && r.pad <= 2
}
func (r *envelopeTransfer) push(t *envelopeColumn, b byte, shared *radixProbe) bool {
	if b == '=' {
		r.pad++
		return true
	}
	x := tokenSextets[b]
	if x >= 256 || r.pad != 0 {
		return false
	}
	r.digits++
	if shared != nil && shared.n == r.digits && !shared.invalid {
		r.word, r.alphabet, r.left = shared.word, shared.alphabet, shared.left
		if shared.decoded != r.body.bytes {
			r.state = shared.match.state
			r.body.derive(t, byte(r.word>>r.left), r.state)
		}
		return true
	}
	r.alphabet |= byte(x & 192)
	if r.alphabet == 192 {
		return false
	}
	r.word = r.word<<6 | uint16(x&63)
	r.left += 6
	if r.left >= 8 {
		r.left -= 8
		r.emit(t, byte(r.word>>r.left))
	}
	return true
}
func (r *envelopeTransfer) emit(t *envelopeColumn, b byte) {
	r.state = stepEnvelope(t.a, r.state, b)
	r.body.derive(t, b, r.state)
}

func stepEnvelope(a *acDFA, state int, b byte) int {
	i := state*a.stride + int(a.alphaMap[b])
	if a.use32 {
		return int(a.trans32[i] & 0x7fffffff)
	}
	return int(a.trans16[i] & 0x7fff)
}

func (z *envelopeBody) derive(t *envelopeColumn, b byte, state int) {
	i := z.bytes
	if i < len(z.head) {
		z.head[i] = b
	}
	z.bytes++
	if i == 0 || z.size.run.live|z.size.open|z.size.pending != 0 {
		z.size.push(t.def, i, b, 0, false)
	}
	if t.a.envelopes != nil {
		for _, q := range t.a.envelopes[state] {
			o := &t.def.outputs[q]
			if o.kind == envMask {
				z.word(o, false)
			}
		}
	}
	z.compression.push(&z.head, i, b)
}

// The input to a compression codec must survive until a bounded reader
// can consume it. Allocate only after a plausible two-byte lead. The
// storage is private to the workspace and reused on later messages.
type envelopeCompressed struct {
	source []byte
}

func (w *envelopeCompressed) push(head *[envelopeLookahead]byte, i int, b byte) {
	if i == 1 && ((head[0] == 0x1f && b == 0x8b) || (head[0] == 0x78 && (b == 0x9c || b == 0xda || b == 1))) {
		w.source = append(w.source[:0], head[0], b)
	} else if len(w.source) > 0 {
		w.source = append(w.source, b)
	}
}
func (w *envelopeCompressed) fork(u *envelopeCompressed) {
	w.source = append(w.source[:0], u.source...)
}

type envelopeResult struct {
	formats WireFormatBits
	layer   uint8
	hits    [WireFormatMaxMasks][2]uint64
}

func (z *envelopeBody) result(t *envelopeColumn, n int, layer uint8) envelopeResult {
	if n < 4 {
		return envelopeResult{}
	}
	if layer < 2 && n <= len(z.compression.source) && isPlausibleCompressedHeader(z.compression.source[:n]) {
		if t.pool.work == nil {
			t.pool.work = new(envelopeInflater)
		}
		dst := decompressBoundedPooled(z.compression.source[:n], t.pool.work, t.def.plan.spec.MaxDecompBytes)
		if len(dst) >= 4 {
			v := &t.pool.inner[layer]
			v.begin()
			for _, c := range dst {
				v.emit(t, c)
			}
			res := v.body.result(t, len(dst), layer+1)
			res.formats |= WireFmtCompressed
			return res
		}
		return envelopeResult{formats: WireFmtCompressed | z.binary(t.def, n), layer: layer, hits: z.hits}
	}
	return envelopeResult{formats: z.binary(t.def, n), layer: layer, hits: z.hits}
}

func (v *envelopeResult) apply(p *WireFormatPlan, out *WireFormatFacts) {
	out.Formats |= v.formats
	if v.layer > out.Layer {
		out.Layer = v.layer
	}
	if v.layer > 0 && out.Formats != 0 {
		gateEnvelope(&v.hits, p, out)
	}
}

// A hex spelling commits its maximal clean prefix. A bad trailing
// nibble cannot undo a complete pair on the left.
type envelopeHex struct {
	lane     envelopeTransfer
	step, hi uint8
	enabled  bool
}

func (r *envelopeHex) push(t *envelopeColumn, b byte) {
	switch r.step {
	case 0:
		switch b {
		case ' ', ':', '-', '\t':
			return
		case '\\':
			r.step = 1
			return
		}
	case 1:
		if b != 'x' && b != 'X' {
			r.enabled = false
			return
		}
		r.step = 2
		return
	}
	k := syntaxBytes[b].hex
	if k > 15 {
		r.enabled = false
		return
	}
	if r.step == 3 {
		r.lane.emit(t, r.hi|k)
		if r.lane.body.bytes == 4096 {
			r.enabled = false
		}
		r.step = 0
	} else {
		r.hi = k << 4
		r.step = 3
	}
}

func (r *envelopeHex) commit(t *envelopeColumn, out *WireFormatFacts) {
	v := &r.lane.body
	var data envelopeResult
	for i := range t.def.plan.hexRules {
		h := &t.def.plan.hexRules[i]
		if t.end < h.minLen || !byteInMask4(&h.leadSet, t.body.head[0]) || v.bytes < len(h.decodedPrefix) {
			continue
		}
		good := true
		for j, c := range h.decodedPrefix {
			if c != v.head[j] {
				good = false
				break
			}
		}
		if !good {
			continue
		}
		out.Formats |= WireFmtHexWrapped | h.format
		if data.layer == 0 {
			data = v.result(t, v.bytes, 1)
		}
		data.apply(t.def.plan, out)
	}
}
