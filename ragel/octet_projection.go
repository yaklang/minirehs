package ragel

import "errors"

// OctetSpec reduces terms and leading symbols over a bounded decoded
// view. Offset 0 and 1 each accept multiple classes. The first layer
// is always evaluated, a declared repeat byte requests one more layer
// over the first window only. The decoder must preserve unknown bytes.
type OctetSpec struct {
	Decoder *EscapePlan
	Terms   *LiteralMask
	Window  int
	Head    []OctetClass
	Repeat  string
}

type OctetClass struct {
	Offset int
	Bytes  string
	Class  Class
}

type OctetPlan struct {
	decoder *EscapePlan
	terms   *LiteralMask
	window  int
	head    [2][256]Class
	repeat  [4]uint64
}

func CompileOctetPlan(spec OctetSpec) (*OctetPlan, error) {
	if spec.Decoder == nil || !spec.Decoder.byteOnly || !spec.Decoder.keep || spec.Terms == nil || spec.Window <= 0 || spec.Window > 65536 {
		return nil, errors.New("ragel: invalid octet projection")
	}
	p := &OctetPlan{decoder: spec.Decoder, terms: spec.Terms, window: spec.Window, repeat: BuildByteSetMask(spec.Repeat)}
	for _, c := range spec.Head {
		if c.Offset < 0 || c.Offset >= len(p.head) || len(c.Bytes) == 0 || c.Class == 0 {
			return nil, errors.New("ragel: invalid octet prefix class")
		}
		for i := 0; i < len(c.Bytes); i++ {
			p.head[c.Offset][c.Bytes[i]] |= c.Class
		}
	}
	return p, nil
}

// OctetFacts contains a snapshot for one exact prefix. Input is the
// number of parent bytes consumed to produce Width octets. Clipped
// describes the declaration's window, independent of wider consumers.
type OctetFacts struct {
	Bits            [2]uint64
	Head            Class
	Input, Width    int
	Clipped, Repeat bool
}

type octetReduction struct {
	plan  *OctetPlan
	state uint16
	view  OctetFacts
}

func (s *octetReduction) emit(b byte, at, consumed int) {
	if at < len(s.plan.head) {
		s.view.Head |= s.plan.head[at][b]
	}
	state, lo, hi := s.plan.terms.Step(s.state, b)
	s.state = state
	s.view.Bits[0] |= lo
	s.view.Bits[1] |= hi
	s.view.Width = at + 1
	s.view.Input = consumed
	if s.plan.repeat[b>>6]&(uint64(1)<<(b&63)) != 0 {
		s.view.Repeat = true
	}
}

// Subscribe attaches a reducer before any output has been written.
// It observes each emitted byte at most once, even across many Prefix
// calls with overlapping widths. Never backfill a late attachment.
func (c *OctetCursor) Subscribe(p *OctetPlan) bool {
	if c == nil || p == nil {
		return false
	}
	if c.reduce.plan != nil {
		return c.reduce.plan == p
	}
	if c.written != 0 || c.plan != nil && c.plan != p.decoder {
		return false
	}
	c.reduce.plan = p
	return true
}

// Facts is unavailable until the whole declaration has been covered.
// This includes reaching EOF early. It cannot expose a shorter requested
// prefix as a complete result.
func (c *OctetCursor) Facts(p *OctetPlan) (OctetFacts, bool) {
	if c == nil || p == nil || c.plan != p.decoder || c.reduce.plan != p || c.written < p.window && c.read < c.length {
		return OctetFacts{}, false
	}
	f := c.reduce.view
	f.Clipped = f.Input < c.length
	return f, true
}

// OctetGate controls a trimmed projection. All characters
// in Required and one complete Alternative (when present) must occur in
// the submitted alphabet. ASCII case is folded only for these tests,
// never for the decoder. Empty alternatives select the required set alone.
type OctetGate struct {
	Min, Max     int
	Required     string
	Alternatives []string
	ExcludeFirst string
}

// OctetSelection binds a decoder and its activation conditions. It can be
// shared by the main stream and independent transport spellings.
type OctetSelection struct {
	plan              *OctetPlan
	min, max          int
	required, exclude [4]uint64
	any               [][4]uint64
}

func foldedOctetSet(s string) (m [4]uint64) {
	for i := 0; i < len(s); i++ {
		c := asciiLowerLUT[s[i]]
		m[c>>6] |= 1 << (c & 63)
	}
	return
}

// ObserveOctets schedules one optional bounded transform on both raw
// and normalized tracks before region delivery. A single plan per builder
// keeps decoder ownership unambiguous. Multiple terms share that decoder.
func (b *Builder) ObserveOctets(p *OctetPlan, g OctetGate) {
	b.ObserveOctetSelection(g.Compile(p))
}

// ObserveOctetSelection installs a shared immutable selection.
func (b *Builder) ObserveOctetSelection(a *OctetSelection) {
	if a == nil || a.plan == nil || b.octets != nil && b.octets != a {
		panic("ragel: invalid or competing octet plans")
	}
	b.octets = a
}

// Compile resolves the activation alphabet once. Invalid declarations
// are programming errors, as with Builder.ObserveOctets.
func (g OctetGate) Compile(p *OctetPlan) *OctetSelection {
	if p == nil || g.Min < 0 || g.Max < g.Min || g.Max == 0 {
		panic("ragel: invalid octet observation")
	}
	a := &OctetSelection{plan: p, min: g.Min, max: g.Max, required: foldedOctetSet(g.Required), exclude: BuildByteSetMask(g.ExcludeFirst)}
	for _, v := range g.Alternatives {
		a.any = append(a.any, foldedOctetSet(v))
	}
	return a
}

func (a *OctetSelection) enabled(t TrackTrimStats, mask [4]uint64) bool {
	if t.TrimLen < a.min || t.TrimLen > a.max || a.exclude[t.FirstByte>>6]&(1<<(t.FirstByte&63)) != 0 {
		return false
	}
	mask[1] |= (mask[1] & 0x07fffffe) << 32
	if !coversLiteral(&mask, &a.required) {
		return false
	}
	if len(a.any) == 0 {
		return true
	}
	for i := range a.any {
		if coversLiteral(&mask, &a.any[i]) {
			return true
		}
	}
	return false
}

type octetDelivery struct {
	retained bool
	next     *octetDelivery
	cursor   [2]OctetCursor
	storage  []byte
	layers   int
}

func (d *octetDelivery) release() {
	for j := 0; j < d.layers; j++ {
		off := j * (len(d.storage) / 2)
		clear(d.storage[off : off+d.cursor[j].written])
		d.cursor[j] = OctetCursor{}
	}
	d.layers = 0
}

func (a *OctetSelection) commitIf(output *regionDelivery, t *trackRuntime, length int, trim TrackTrimStats, mask [4]uint64, raw []byte, sc *Scratch) {
	if t == nil || length == 0 || t.octetsCommitted || trim.LeadWS+trim.TrimLen+trim.TrailWS != length {
		return
	}
	t.octetsCommitted = true
	if !a.enabled(trim, mask) {
		return
	}
	src := raw
	if src == nil {
		src = sc.NormBytes()
		if len(src) < trim.LeadWS+trim.TrimLen {
			return
		}
	}
	if t.octets == nil {
		t.octets = new(octetDelivery)
	}
	d := t.octets
	if !d.retained {
		d.retained = true
		d.next = output.owned
		output.owned = d
	}
	w := a.plan.window
	if cap(d.storage) < 2*w {
		d.storage = make([]byte, 2*w)
	}
	d.storage = d.storage[:2*w]
	d.layers = 1
	c := &d.cursor[0]
	c.Subscribe(a.plan)
	v, _ := c.Prefix(a.plan.decoder, d.storage[:w], src[trim.LeadWS:trim.LeadWS+trim.TrimLen])
	if c.reduce.view.Repeat {
		d.layers++
		c = &d.cursor[1]
		c.Subscribe(a.plan)
		c.Prefix(a.plan.decoder, d.storage[w:], v)
	}
}

func (a *OctetSelection) prepare(output *regionDelivery, sc *Scratch, raw []byte) {
	if sc.Stats.ZeroSignalCertified || len(raw) == 0 {
		return
	}
	if sc.statsDirtyMorph {
		a.commitIf(output, &sc.rawTrack, len(raw), sc.Stats.RawTrim, sc.Stats.RawByteMask, raw, nil)
	}
	if sc.statsDirtyNorm && sc.Stats.NormLen > 0 {
		a.commitIf(output, sc.trackPtr(TrackDecoded), sc.Stats.NormLen, sc.Stats.NormTrim, sc.Stats.NormByteMask, nil, sc)
	}
}

// Octets returns the last requested layer of this declared projection.
// A known zero layer count means the trigger did not select the transform.
// A case-preserving alternative cannot reuse an ASCII-folded decode.
func (v LiteralProjection) Octets(p *OctetPlan) (OctetFacts, int, bool) {
	t := v.track
	if p == nil || v.foldedOnly || t == nil || !t.octetsCommitted || t.prog == nil || t.prog.octets == nil || t.prog.octets.plan != p {
		return OctetFacts{}, 0, false
	}
	if d := t.octets; d != nil && d.layers != 0 {
		f, ok := d.cursor[d.layers-1].Facts(p)
		if d.layers == 2 {
			f.Clipped = f.Clipped || d.cursor[0].read < d.cursor[0].length
		}
		return f, d.layers, ok
	}
	return OctetFacts{}, 0, true
}

// ContinueOctets hands an already materialized prefix to a wider,
// independent decoder consumer. The consumer must own the identical
// trimmed parent. This compatibility operation belongs to Scratch, not
// RegionOutput, and never makes a decision from the borrowed bytes.
func (sc *Scratch) ContinueOctets(kind TrackKind, p *OctetPlan, layer, width int, c *OctetCursor, dst []byte) bool {
	if sc == nil || sc.Stats.ZeroSignalCertified || kind > TrackDecoded || p == nil || layer < 1 || c == nil || c.plan != nil {
		return false
	}
	t := sc.trackPtr(kind)
	if t == nil || !t.octetsCommitted || t.octets == nil || layer > t.octets.layers {
		return false
	}
	d := t.octets
	x := &d.cursor[layer-1]
	if x.reduce.plan != p || width != x.length || len(dst) < x.written {
		return false
	}
	at := (layer - 1) * p.window
	copy(dst, d.storage[at:at+x.written])
	*c = *x
	return true
}
