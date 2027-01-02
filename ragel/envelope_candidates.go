package ragel

// Embeddings have a bounded lifetime. A stream of independent tokens can
// reuse the same decoder. Overlapping prefixes share their committed
// DFA outputs and keep separate alignment only from their own start.
const (
	maxEmbeddedLive    = 16
	maxEmbeddedResults = 128
	embeddedWidth      = 8192
)

type envelopeCandidate struct {
	decoder envelopeTransfer
	pos     int
	slots   uint16
}
type envelopePending struct {
	envelopeResult
	pos   int
	slots uint16
}
type envelopeCandidates struct {
	live  []envelopeCandidate
	ready []envelopePending
	slots uint16
}

func (b *envelopeCandidates) reset() {
	b.live = b.live[:0]
	b.ready = b.ready[:0]
	b.slots = 0
}
func (b *envelopeCandidates) fork(src *envelopeCandidates) {
	b.reset()
	b.ready = append(b.ready, src.ready...)
	b.slots = src.slots
	for i := range src.live {
		dst := b.allocate()
		c := dst.decoder.body.compression
		*dst = src.live[i]
		c.fork(&src.live[i].decoder.body.compression)
		dst.decoder.body.compression = c
	}
}
func (b *envelopeCandidates) allocate() *envelopeCandidate {
	if len(b.live) == cap(b.live) {
		b.live = append(b.live, envelopeCandidate{})
	} else {
		b.live = b.live[:len(b.live)+1]
	}
	return &b.live[len(b.live)-1]
}
func (b *envelopeCandidates) record(t *envelopeColumn, decoder *envelopeTransfer, pos int, slots uint16) {
	if !decoder.valid() || slots == 0 {
		return
	}
	if len(b.ready) == maxEmbeddedResults {
		t.values.Status |= Overflow
		return
	}
	z := &decoder.body
	x := envelopePending{envelopeResult: z.result(t, z.bytes, 1), pos: pos, slots: slots}
	b.slots |= slots
	i := len(b.ready)
	b.ready = append(b.ready, x)
	for i > 0 && b.ready[i-1].pos > x.pos {
		b.ready[i] = b.ready[i-1]
		i--
	}
	b.ready[i] = x
}
func (b *envelopeCandidates) push(t *envelopeColumn, c byte, pos int) {
	for i := 0; i < len(b.live); {
		l := &b.live[i]
		if pos-l.pos < embeddedWidth && (tokenSextets[c] < 256 || c == '=') {
			if l.decoder.push(t, c, nil) {
				i++
				continue
			}
		} else {
			b.record(t, &l.decoder, l.pos, l.slots)
		}
		k := len(b.live) - 1
		saved := l.decoder.body.compression
		if k != i {
			*l = b.live[k]
		}
		b.live[k].decoder.body.compression = saved
		b.live = b.live[:k]
	}
}

func (b *envelopeCandidates) trigger(t *envelopeColumn, v *envelopeOutput) {
	start := t.body.bytes - len(v.word)
	if start < 0 {
		return
	}
	if start > 0 && v.word[0] != '/' {
		pos := t.history >> uint(len(v.word)*8)
		prev := byte(pos)
		if len(v.word) == 8 {
			prev = byte(t.behind)
			pos = t.behind
		} else if len(v.word) > 5 {
			pos |= t.behind << uint((8-len(v.word))*8)
		}
		if tokenSextets[prev] < 256 && (start < 3 || byte(pos>>16) != '%' || syntaxBytes[byte(pos>>8)].hex >= 16 || syntaxBytes[prev].hex >= 16) {
			return
		}
	}
	slot := uint16(1) << v.slot
	if start == 0 {
		t.leading |= slot
		return
	}
	for i := range b.live {
		if b.live[i].pos == start {
			b.live[i].slots |= slot
			return
		}
	}
	if len(b.live) == maxEmbeddedLive {
		t.values.Status |= Overflow
		return
	}
	x := b.allocate()
	x.pos, x.slots = start, slot
	seed := &t.pool.seed[v.slot]
	m := x.decoder.body.compression
	x.decoder = *seed
	m.fork(&seed.body.compression)
	x.decoder.body.compression = m
}

// Declarations retain their original precedence even when a shorter
// alternative commits first. No input or decoder is needed to resolve it.
func (b *envelopeCandidates) commit(t *envelopeColumn, out *WireFormatFacts) bool {
	hit := false
	for i := range t.def.plan.b64Prefixes {
		if b.slots&(1<<i) == 0 {
			continue
		}
		for j := range b.ready {
			x := &b.ready[j]
			if x.slots&(1<<i) == 0 || x.pos+12 > t.end {
				continue
			}
			prev := out.Formats
			x.apply(t.def.plan, out)
			if prev != out.Formats {
				hit = true
				out.Formats |= WireFmtBase64Wrapped
				break
			}
		}
	}
	return hit
}
