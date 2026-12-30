package ragel

import (
	"errors"
	"unicode/utf8"
)

// A derived spelling needs only a state number in the same AC and a
// packed selection of its passive outputs. No actions run on this branch.
type viewTermPlan struct {
	scopes                             *scopeProgram
	printable                          uint8
	mapped                             *MappedClassifier
	envelope                           *envelopeProgram
	variants                           *VariantPlan
	layout                             *ReferenceLayout
	jsonLimit, pctLimit, continueLimit int
	literalReference, continuePlan     *PercentPlan
	percent                            *PercentPlan
	bindings                           []viewTermBinding
}
type viewTermBinding struct {
	mask         *LiteralMask
	shift, width uint8
}

// ObserveJSONMasks binds ASCII-folded terms to an unquoted JSON string
// body as well as the physical and normalized tracks. Strict consumers
// and tolerant consumers share one transition stream. Width is the budget
// in source bytes. This compact projection has one word of output bits.
func (b *Builder) ObserveJSONMasks(limit int, masks ...*LiteralMask) error {
	return b.observeViewTerms(nil, limit, masks)
}

// ObservePercentMasks requests the same passive, ASCII-folded outputs
// for one exact transport layer. The declaration is bounded by source
// bytes. Equal decoder definitions share one output lane.
func (b *Builder) ObservePercentMasks(p *PercentPlan, limit int, masks ...*LiteralMask) error {
	if p == nil || p.options.AllowMalformed || p.options.PreserveEscapedNUL || p.options.Reject != ([4]uint64{}) {
		return errors.New("ragel: unsupported percent mask decoder")
	}
	return b.observeViewTerms(p, limit, masks)
}
func (b *Builder) observeViewTerms(percent *PercentPlan, limit int, masks []*LiteralMask) error {
	if limit <= 0 || limit > viewScratchCap || len(masks) == 0 {
		return errors.New("ragel: invalid view mask budget")
	}
	plan := b.viewTerms.freeze()
	if percent == nil {
		if plan.jsonLimit != 0 && plan.jsonLimit != limit {
			return errors.New("ragel: inconsistent escaped view budget")
		}
		plan.jsonLimit = limit
	} else {
		if plan.percent != nil && (plan.percent.options != percent.options || plan.pctLimit != limit) {
			return errors.New("ragel: conflicting percent view")
		}
		plan.percent = percent
		plan.pctLimit = limit
	}
	var shift int
	for _, v := range plan.bindings {
		shift += int(v.width)
	}
more:
	for _, m := range masks {
		if m == nil || len(m.terms) == 0 {
			return errors.New("ragel: missing escaped view dictionary")
		}
		for _, v := range plan.bindings {
			if v.mask == m {
				continue more
			}
		}
		width := 0
		for _, t := range m.terms {
			width = max(width, t.Bit+1)
		}
		if shift+width > 64 {
			return errors.New("ragel: escaped dictionary outputs exceed 64 bits")
		}
		plan.bindings = append(plan.bindings, viewTermBinding{mask: m, shift: uint8(shift), width: uint8(width)})
		shift += width
	}
	b.ObserveMasks(masks...)
	b.viewTerms = plan
	return nil
}
func (p viewTermPlan) freeze() viewTermPlan {
	p.bindings = append([]viewTermBinding(nil), p.bindings...)
	return p
}
func (p viewTermPlan) augment(a []acItem) []acItem {
	// An accelerator yields before the first byte that can change a
	// spelling. The marker itself never becomes a decision output.
	add := func(b byte) { a = append(a, acItem{keyBytes: []byte{b}, entry: acOutEntry{viewFork: true, litLen: 1}}) }
	if p.jsonLimit != 0 {
		add('\\')
	}
	if p.percent != nil {
		add('%')
		if p.percent.options.PlusAsSpace {
			add('+')
		}
	}
	for _, v := range p.bindings {
		for _, t := range v.mask.terms {
			a = append(a, acItem{keyBytes: []byte(t.Text), entry: acOutEntry{viewOnly: true, targetIdx: uint16(t.Bit) + uint16(v.shift)}})
		}
	}
	if p.variants != nil {
		for lane, dict := range [2]*LiteralMask{p.variants.spec.Base, p.variants.spec.Extra} {
			for _, t := range dict.terms {
				a = append(a, acItem{keyBytes: []byte(t.Text), entry: acOutEntry{viewOnly: true, targetIdx: uint16(64 + lane*16 + t.Bit)}})
			}
		}
	}
	if p.scopes != nil {
		a = p.scopes.augment(a)
	}
	if p.envelope != nil {
		a = p.envelope.augment(a)
	}
	return a
}

// viewTermLane shares the source DFA up to its first divergent byte.
// The prefix is not matched again. When legacy view consumers also need
// exact spelling, one contiguous buffer represents this derived view.
type viewTermLane struct {
	scope     *scopeLane
	printable *PrintableToken
	mapped    *mappedRun
	envelope  *envelopeColumn
	tap       *variantNode
	list      *KVListReader
	reference *referenceLane
	termPoint
	follow          *percentTail
	policy          *PercentPlan
	prefix, emitted int
	active, sealed  bool
	data            []byte
	mask            [4]uint64
	utf8            uint8
}
type jsonMaskState struct {
	unit symbolUnitValue
	viewTermLane
	esc jsonUnitStream
}
type percentMaskState struct {
	unit symbolUnitValue
	// Both spellings use the very same decoder. Only the reference
	// recognizer forks, and only on an actual unescaped plus.
	literalTarget, literal *referenceLane
	viewTermLane
	next, hi, first byte
	shorter         bool
	invalid         bool
}

func (s *viewTermLane) reset() {
	*s = viewTermLane{data: s.data[:0]}
}

func (s *viewTermLane) begin(sc *Scratch, raw []byte, pos int, state uint8) {
	tr := &sc.rawTrack
	s.active = true
	s.ac = tr.acState
	s.prefix = pos
	s.utf8 = state
	s.mask = sc.Stats.RawByteMask
	if cap(s.data) != 0 {
		s.data = s.data[:pos]
		copy(s.data, raw[:pos])
	}
	prefix := LiteralProjection{track: tr}
	for _, v := range tr.prog.viewTerms.bindings {
		word, _ := prefix.Mask(v.mask)
		s.found |= word[0] << v.shift
	}
}

func (s *viewTermLane) byte(a *acDFA, b byte) {
	s.publish(a, b, false, 1, UnitLiteral)
}
func (s *viewTermLane) publish(a *acDFA, b byte, plus bool, width int, src UnitSource) {
	if s.list != nil {
		s.list.unit(0, b, plus, width)
	}
	tap := s.tap
	if tap != nil && tap.enabled {
		tap.enter(b, plus, width)
	}
	if s.follow != nil {
		s.follow.push(a, s.policy, s.termPoint, b, nil)
	}
	s.accept(a, b)
	if x := s.scope; x != nil {
		if x.fold.live {
			x.step(b, src)
		}
		if x.needs(b, s.ac, s.prefix+s.emitted) {
			x.push(b, s.ac, s.prefix+s.emitted)
		}
	}
	if s.envelope != nil {
		s.envelope.push(b, s.ac)
	}
	if tap != nil && tap.enabled {
		tap.leave(s.ac, b, width)
	}
	if b >= 128 || s.utf8 != 0 {
		s.utf8 = stepUTF8State(s.utf8, b)
	}
	if s.printable != nil && !s.printable.invalid {
		s.printable.Push(b)
	}
	if s.mapped != nil && s.mapped.plan != nil && s.prefix+s.emitted < s.mapped.plan.limit {
		s.mapped.push(b, s.utf8)
	}
	s.mask[b>>6] |= 1 << (b & 63)
	if cap(s.data) != 0 {
		s.data = append(s.data, b)
	}
	if s.reference != nil && !s.reference.closed {
		s.reference.push(b)
	}
	s.emitted++
}

func (s *percentMaskState) advance(a *acDFA, p *PercentPlan, b byte) {
	s.unit.width = 0
	if s.invalid {
		return
	}
	if s.next == 0 {
		v := p.literal[b]
		if v == percentEscape {
			s.next = 1
			return
		}
		if s.literalTarget != nil {
			if b == '+' && s.literal == nil {
				s.literal = s.literalTarget
				s.literal.fork(s.reference)
			}
			if s.literal != nil {
				s.literal.push(b)
			}
		}
		source := UnitLiteral
		if byte(v) != b {
			source = UnitMapped
		}
		s.publish(a, byte(v), b == '+' && p.options.PlusAsSpace, 1, source)
		return
	}
	x := syntaxBytes[b].hex
	if x >= 16 {
		s.invalid = true
		return
	}
	if s.next == 1 {
		s.hi = x << 4
		s.first = b
		s.next = 2
		return
	}
	s.next = 0
	s.shorter = true
	s.unit = symbolUnitValue{value: uint16(s.hi | x), width: 3}
	v := byte(p.escaped[s.hi|x])
	if s.literal != nil {
		s.literal.push(v)
	}
	if s.list != nil {
		s.list.digits = [2]byte{s.first, b}
	}
	s.publish(a, v, false, 3, UnitPercent)
}

func (s *viewTermLane) folded() [4]uint64 {
	mask := s.mask
	const upper = uint64(1<<26-1) << ('A' - 64)
	mask[1] = mask[1]&^upper | (mask[1]&upper)<<32
	return mask
}

func (p *viewTermPlan) samePercent(q *PercentPlan, sc *Scratch) bool {
	if p.percent == q {
		return q != nil
	}
	if q == nil || p.percent == nil {
		return false
	}
	opts := q.options
	if opts.PlusAsSpace != p.percent.options.PlusAsSpace {
		if !sc.statsDirtyMorph || sc.Stats.RawByteMask[0]&(1<<'+') != 0 {
			return false
		}
		opts.PlusAsSpace = p.percent.options.PlusAsSpace
	}
	return opts == p.percent.options
}

// materialized reports a subscribed, divergent view only. A nil lane
// leaves the identity view or an unrelated subscriber to the caller.
func (p *viewTermPlan) materialized(sc *Scratch, v ViewSpec, n int) (lane *viewTermLane, tags uint16, ok bool) {
	switch v.Kind {
	case ViewJSON:
		s := &sc.escaped
		if p.jsonLimit < n || !s.active {
			return
		}
		tags = s.esc.tags
		if v.JSONStrict && s.utf8 != 0 {
			tags |= ViewJSONTagInvalidUnit
		}
		return &s.viewTermLane, tags, s.sealed && !s.esc.bad && (!v.JSONStrict || tags&ViewJSONTagInvalidUnit == 0)
	case ViewPercent:
		s := &sc.percentTerms
		if p.pctLimit < n || !s.active || !p.samePercent(v.Percent, sc) {
			return
		}
		return &s.viewTermLane, 0, s.sealed && !s.invalid && s.next == 0 && (!v.Percent.options.RequireUTF8 || s.utf8 == 0)
	}
	return
}

func (s *jsonMaskState) advance(a *acDFA, b byte) {
	s.unit.width = 0
	q := &s.esc
	if q.bad {
		return
	}
	if b != '\\' && q.state == 0 && q.high == 0 {
		s.byte(a, b)
		return
	}
	var buf [8]byte
	state, high := q.state, q.high
	n := q.push(b, &buf)
	// Publish the UTF-16 code unit before any replacement policy. An
	// unpaired surrogate may still be significant on a parallel track.
	if state == 5 && !q.bad {
		s.unit = symbolUnitValue{value: q.unit, width: 6}
	}
	if n == 0 {
		return
	}
	// Tag only the scalar's own bytes. An unpaired high surrogate
	// may have emitted a replacement before the following scalar.
	source := UnitLiteral
	switch state {
	case 1:
		switch b {
		case '"', '\\', '/', 'n', 'r', 't', 'f', 'b':
			source = UnitEscape
			s.unit = symbolUnitValue{value: uint16(buf[n-1]), width: 2}
		default:
			source = UnitInvalid
		}
	case 5:
		source = UnitUnicode
		if high != 0 && q.unit >= 0xdc00 && q.unit <= 0xdfff {
			source = UnitSurrogate
		}
	}
	if high != 0 && source != UnitSurrogate {
		for _, v := range buf[:3] {
			s.publish(a, v, false, 1, UnitInvalid)
		}
		copy(buf[:], buf[3:n])
		n -= 3
	}
	if state == 5 && q.unit >= 0xdc00 && q.unit <= 0xdfff && source != UnitSurrogate {
		source = UnitInvalid
	}
	for _, v := range buf[:n] {
		s.publish(a, v, false, 1, source)
	}
}
func (s *jsonMaskState) seal(a *acDFA) {
	var buf [8]byte
	n := s.esc.end(&buf)
	for _, b := range buf[:n] {
		s.publish(a, b, false, 1, UnitInvalid)
	}
	s.sealed = true
	if s.envelope != nil {
		s.envelope.finish()
	}
	if s.reference != nil {
		s.reference.finish()
	}
}

// Terms reads a subscribed mask in constant space. A different
// decoder, an incomplete track or an exhausted budget is unavailable;
// none of them starts a reader in the delivery callback.
func (v ViewSpec) Terms(o RegionOutput, m *LiteralMask) ([2]uint64, bool) {
	var no [2]uint64
	sc := o.lane
	if sc == nil || o.delivery == nil || o.delivery.activeLane != sc || m == nil || sc.Stats.ZeroSignalCertified || sc.rawTrack.prog == nil || o.width != sc.Stats.BytesTotal {
		return no, false
	}
	if v.Kind == ViewRaw || v.Kind == ViewDecoded {
		t := TrackRaw
		if v.Kind == ViewDecoded {
			t = TrackDecoded
		}
		n := o.length(t)
		if n <= 0 || v.MaxBytes > 0 && n > v.MaxBytes {
			return no, false
		}
		return o.Literals(t).Mask(m)
	}
	p := &sc.rawTrack.prog.viewTerms
	n := o.length(TrackRaw)
	if n <= 0 || v.MaxBytes > 0 && n > v.MaxBytes {
		return no, false
	}
	switch v.Kind {
	case ViewJSON:
		if n > p.jsonLimit {
			return no, false
		}
	case ViewPercent:
		if n > p.pctLimit || !p.samePercent(v.Percent, sc) {
			return no, false
		}
	default:
		return no, false
	}
	s, _, ok := p.materialized(sc, v, n)
	for _, binding := range p.bindings {
		if binding.mask != m {
			continue
		}
		if s == nil {
			if v.Kind == ViewJSON {
				if sc.Stats.Backslashes != 0 || v.JSONStrict && !sc.Stats.ValidUTF8 {
					return no, false
				}
			} else if sc.Stats.RawByteMask[0]&(1<<'%') != 0 ||
				v.Percent.options.PlusAsSpace && sc.Stats.RawByteMask[0]&(1<<'+') != 0 ||
				v.Percent.options.RequireUTF8 && !sc.Stats.ValidUTF8 {
				return no, false
			}
			return o.Literals(TrackRaw).Mask(m)
		}
		if !ok {
			return no, false
		}
		return [2]uint64{s.found >> binding.shift & (uint64(1)<<binding.width - 1)}, true
	}
	return no, false
}

// A high surrogate costs at most one pending unit. The next non-pair
// produces one replacement followed by its own output. Invalid hex and
// truncation terminate this view without affecting the parent track.
type jsonUnitStream struct {
	high, unit uint16
	tags       uint16
	state      uint8
	bad        bool
}

func (u *jsonUnitStream) replacement(dst []byte) int {
	u.high = 0
	u.tags |= ViewJSONTagInvalidUnit
	return utf8.EncodeRune(dst, utf8.RuneError)
}
func (u *jsonUnitStream) end(dst *[8]byte) int {
	if u.state != 0 {
		u.tags |= ViewJSONTagInvalidUnit
		u.bad = true
	}
	if u.high != 0 {
		return u.replacement(dst[:])
	}
	return 0
}
func (u *jsonUnitStream) push(b byte, dst *[8]byte) int {
	n := 0
	switch u.state {
	case 0:
		if b == '\\' {
			u.state = 1
			return 0
		}
	case 1:
		u.state = 0
		switch b {
		case 'u':
			u.state = 2
			u.unit = 0
			return 0
		case '"', '\\', '/':
		case 'r':
			b = '\r'
			u.tags |= ViewJSONTagEscapedLF
		case 'n':
			b = '\n'
			u.tags |= ViewJSONTagEscapedLF
		case 'b':
			b = '\b'
		case 't':
			b = '\t'
		case 'f':
			b = '\f'
		default:
			u.tags |= ViewJSONTagInvalidUnit
		}
	default:
		v := ASCIIHexValue(b)
		if v < 0 {
			u.tags |= ViewJSONTagInvalidUnit
			u.bad = true
			return 0
		}
		u.unit = u.unit<<4 | uint16(v)
		u.state++
		if u.state < 6 {
			return 0
		}
		u.state = 0
		scalar := rune(u.unit)
		if u.high != 0 {
			if scalar >= 0xdc00 && scalar <= 0xdfff {
				scalar = 0x10000 + (rune(u.high)-0xd800)*1024 + scalar - 0xdc00
				u.high = 0
			} else {
				n = u.replacement(dst[:])
			}
		}
		if scalar >= 0xd800 && scalar <= 0xdbff {
			u.high = uint16(scalar)
			return n
		}
		if scalar >= 0xdc00 && scalar <= 0xdfff {
			return n + u.replacement(dst[n:])
		}
		return n + utf8.EncodeRune(dst[n:], scalar)
	}
	if u.high != 0 {
		n = u.replacement(dst[:])
	}
	dst[n] = b
	return n + 1
}
