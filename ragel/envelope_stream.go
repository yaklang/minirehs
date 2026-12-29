package ragel

// Three views share the trie and scratch used by any bounded inflater.
// The unquoted view forks only at the first escape. In the absence of
// an escape, both consumers read the same result.
type envelopeViews struct {
	raw, decoded, escaped envelopeColumn
	work                  *envelopeInflater
	inner                 [2]envelopeTransfer
	seed                  []envelopeTransfer
}
type envelopeColumn struct {
	def                    *envelopeProgram
	a                      *acDFA
	pool                   *envelopeViews
	peer                   *radixProbe
	values                 ContainerFacts
	active, sealed         bool
	body                   envelopeBody
	word                   envelopeTransfer
	hex                    envelopeHex
	compact                envelopeCompact
	candidates             envelopeCandidates
	low, high              uint64
	history, behind        uint64
	firstDot, greater, end int
	leading                uint16
	markers                uint32
}

func newEnvelopeViews(d *envelopeProgram, a *acDFA) *envelopeViews {
	s := new(envelopeViews)
	for _, t := range []*envelopeColumn{&s.raw, &s.decoded, &s.escaped} {
		t.def, t.a, t.pool = d, a, s
	}
	s.seed = make([]envelopeTransfer, len(d.plan.b64Prefixes))
	for i, v := range d.plan.b64Prefixes {
		r := &s.seed[i]
		r.begin()
		for _, c := range v.text {
			r.push(&s.raw, c, nil)
		}
	}
	return s
}
func (x *envelopeViews) begin(n int) {
	x.decoded.active, x.decoded.sealed = false, false
	x.escaped.active, x.escaped.sealed = false, false
	if n >= 4 && n <= x.raw.def.plan.spec.MaxBytes {
		x.raw.start()
	} else {
		x.raw.active, x.raw.sealed = false, false
	}
}
func (t *envelopeColumn) start() {
	t.active, t.sealed = true, false
	t.values = ContainerFacts{}
	t.low, t.high, t.history, t.behind = 0, 0, 0, 0
	t.markers, t.greater, t.firstDot, t.end, t.leading = 0, 0, 0, 0, 0
	t.body.begin()
	t.hex.enabled = false
	t.word.begin()
	t.candidates.reset()
	t.compact.seen = false
}
func (t *envelopeColumn) fork(s *envelopeColumn) {
	if !s.active {
		t.active, t.sealed = false, false
		return
	}
	// Only bounded recognizer state and active codec input are cloned.
	b, w, h, c := t.body.compression, t.word.body.compression, t.hex.lane.body.compression, t.candidates
	*t = *s
	t.peer = nil
	b.fork(&s.body.compression)
	w.fork(&s.word.body.compression)
	h.fork(&s.hex.lane.body.compression)
	c.fork(&s.candidates)
	t.body.compression, t.word.body.compression, t.hex.lane.body.compression, t.candidates = b, w, h, c
}

func (t *envelopeColumn) push(b byte, state int) {
	if !t.active {
		return
	}
	t.values.Bytes++
	if t.values.Bytes > t.def.plan.spec.MaxBytes {
		t.active = false
		return
	}
	if b < 64 {
		t.low |= 1 << b
	} else if b < 128 {
		t.high |= 1 << (b - 64)
	}
	pos := t.body.bytes
	pad := envelopeSpace(b)
	if pos == 0 {
		if pad {
			return
		}
		t.hex.enabled = byteInMask4(&t.def.hexStarts, b)
		if t.hex.enabled {
			t.hex.step = 0
			t.hex.lane.begin()
		}
	}
	if !pad {
		t.end = pos + 1
		if t.body.wait != 0 || t.body.later != 0 {
			t.body.confirm()
		}
	}
	if pos < len(t.body.head) {
		t.body.head[pos] = b
	}
	t.body.bytes++
	if b == '>' && t.greater == 0 {
		t.greater = pos + 1
	}
	if b == '.' && t.firstDot == 0 {
		t.firstDot = pos + 1
	}
	if t.def.kindStart[b] != 0 || t.body.size.run.live|t.body.size.open|t.body.size.pending != 0 {
		t.body.size.push(t.def, pos, b, byte(t.history), true)
	}
	t.behind = t.behind<<8 | t.history>>56
	t.history = t.history<<8 | uint64(b)
	if pos < 2 || len(t.body.compression.source) != 0 {
		t.body.compression.push(&t.body.head, pos, b)
	}
	if t.hex.enabled {
		t.hex.push(t, b)
	}
	if t.compact.seen && !t.compact.closed {
		t.compact.push(t.def.plan, b)
	}
	if len(t.candidates.live) > 0 {
		t.candidates.push(t, b, pos)
	}
	if !t.word.stopped {
		if pos == embeddedWidth || !t.word.push(t, b, t.peer) {
			t.word.stopped = true
			if t.leading != 0 && (pos == embeddedWidth || tokenSextets[b] >= 256 && b != '=') {
				t.candidates.record(t, &t.word, 0, t.leading)
			}
		}
	}
	if t.a.envelopes != nil && len(t.a.envelopes[state]) > 0 {
		t.notify(t.a.envelopes[state], pad)
	}
}
func (t *envelopeColumn) notify(l []uint16, pad bool) {
	for _, i := range l {
		v := &t.def.outputs[i]
		if v.kind == envMask || v.kind == envSample {
			t.body.word(v, pad)
			continue
		}
		if v.kind == envLead {
			if t.body.bytes == len(v.word) {
				t.markers |= 1 << v.slot
			}
			continue
		}
		if t.body.bytes < len(v.word) || t.history&(uint64(1)<<(len(v.word)*8)-1) != v.exact {
			continue
		}
		switch v.kind {
		case envMarker:
			t.markers |= 1 << v.slot
		case envCompact:
			if !t.compact.seen {
				t.compact.start(t.def.plan)
			}
		case envTransfer:
			t.candidates.trigger(t, v)
		}
	}
}
func (t *envelopeColumn) finish() {
	if !t.active {
		return
	}
	t.active, t.sealed = false, true
	if t.end < 4 {
		return
	}
	out, p := &t.values.Facts, t.def.plan
	t.shapes(out)
	if t.firstDot > 7 {
		t.compact.commit(out, t.body.sample)
	}
	root := t.body.result(t, t.end, 0)
	root.apply(p, out)
	if byteInMask4(&t.def.hexStarts, t.body.head[0]) {
		t.hex.commit(t, out)
	}
	if len(t.candidates.live) != 0 {
		t.candidates.push(t, 0, t.body.bytes)
	}
	if !t.word.stopped && t.leading != 0 {
		t.candidates.record(t, &t.word, 0, t.leading)
	}
	found := t.candidates.slots != 0 && t.candidates.commit(t, out)
	// The container grammar trims all six ASCII spaces. The transfer
	// spelling admits only horizontal tab, CR, LF and ordinary space.
	if !found && t.low&(1<<11|1<<12) == 0 && t.end >= 8 && t.end <= embeddedWidth && t.word.digits+t.word.pad == t.end && t.word.valid() && out.Formats&p.skipPureB64Mask == 0 {
		prev := out.Formats
		b := &t.word.body
		if list := t.candidates.ready; len(list) > 0 && list[0].pos == 0 {
			// A leading candidate and the complete token have the same
			// physical decoder and, for compressed values, the same member.
			list[0].apply(p, out)
		} else {
			nested := b.result(t, b.bytes, 1)
			nested.apply(p, out)
		}
		if out.Formats != prev {
			out.Formats |= WireFmtBase64Wrapped
		}
	}
	gateEnvelope(&t.body.hits, p, out)
}
