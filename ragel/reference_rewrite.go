package ragel

import "unicode/utf8"

// A derived recognizer starts with the parent's committed prefix. Pending
// grammar units, including their coordinate origins, are copied by value.
type referenceBranch struct {
	t         referenceToken
	n, change int
}

func (b *referenceBranch) start(src *referenceToken, n int) {
	b.t = *src
	b.t.reader.capture = &b.t.word
	b.n = n
	b.change = -1
}
func (b *referenceBranch) emit(c byte) {
	b.n++
	if b.t.reader.phase != referenceStop {
		b.t.push(c)
	}
}
func (b *referenceBranch) commit(v *ReferenceNode) {
	if b.n < 6 {
		return
	}
	b.t.complete(v)
	v.SamePrefix = b.change < 0 || b.change >= b.t.reader.f.End
}

// Fold state is forked at the first non-identity unit. Only bytes appended
// on the current transition are dispatched. No prefix is stored or fed.
type referenceFold struct {
	reader FoldReader
	dst    [1024]byte
	branch referenceBranch
}

func (f *referenceFold) start(p *ReferenceLayoutSpec, t *referenceToken, i int, prev byte) {
	f.branch.start(t, i)
	f.reader = p.Fold.Start(f.dst[:], nil)
	f.reader.prev = prev
	f.reader.result.Read = i
	f.reader.result.Bytes = i
}
func (f *referenceFold) feed(data []byte, last bool) FoldResult {
	r := &f.reader
	if r.result.Status&(Overflow|Invalid) != 0 {
		return r.result
	}
	begin := r.result.Bytes
	x := r.Feed(data, last)
	if x.Changed && f.branch.change < 0 {
		f.branch.change = begin
	}
	for _, b := range f.dst[begin:x.Bytes] {
		f.branch.emit(b)
	}
	return x
}
func (f *referenceFold) rebase() {
	f.reader.dst = f.dst[:]
	f.branch.t.reader.capture = &f.branch.t.word
}

// At most one incomplete code unit is pending. A malformed unit never
// eats the introducer of a following unit. Unchanged witnesses remain
// shared up to the introducer that changes the spelling.
type referenceUnit struct {
	buf        [6]byte
	used, want int
}

func (u *referenceUnit) offer(b byte, w int) bool {
	u.buf[u.used] = b
	u.used++
	if w != 0 {
		u.want = w
	}
	return u.used == u.want
}

type referenceTransforms struct {
	fold, foldUnit                     referenceFold
	octet, unit, skip, slash, one, two referenceBranch
	literal, unicode, percent          referenceUnit
	decoder                            strictUnit
	lead                               domainRun
	transformFlags
}
type transformFlags struct {
	folding, escaped, pct, nul, overlong, foldedUnit, boolUnit, unitBad, skipBad, strictBad, twoActive bool
	skipUnit, slashPrev, beforePct                                                                     byte
	heading, trim                                                                                      bool
	utf                                                                                                uint8
}

func (f *referenceTransforms) reset() {
	f.transformFlags = transformFlags{}
	f.unicode, f.literal, f.percent = referenceUnit{}, referenceUnit{}, referenceUnit{}
	f.decoder = strictUnit{}
}
func (f *referenceTransforms) clone(t *referenceTransforms) {
	f.transformFlags = t.transformFlags
	f.unicode, f.literal, f.percent = t.unicode, t.literal, t.percent
	f.decoder = t.decoder
	if f.heading {
		f.lead = t.lead
	}
	if f.folding {
		f.fold = t.fold
		f.fold.rebase()
	}
	if f.foldedUnit {
		f.foldUnit = t.foldUnit
		f.foldUnit.rebase()
	}
	if f.escaped {
		f.octet = t.octet
		f.octet.t.reader.capture = &f.octet.t.word
	}
	if f.pct {
		f.unit = t.unit
		f.unit.t.reader.capture = &f.unit.t.word
		f.skip = t.skip
		f.skip.t.reader.capture = &f.skip.t.word
		f.slash = t.slash
		f.slash.t.reader.capture = &f.slash.t.word
		f.one = t.one
		f.one.t.reader.capture = &f.one.t.word
		if f.twoActive {
			f.two = t.two
			f.two.t.reader.capture = &f.two.t.word
		}
	}
}

func (f *referenceTransforms) push(p *ReferenceLayoutSpec, t *referenceToken, h *layoutHead, z *ReferenceSections, i int, b byte) {
	if len(p.Leading) > 0 {
		if i == 0 {
			f.heading = true
			f.lead = domainRun{}
		}
		if f.heading {
			if i < len(p.Leading) {
				f.heading = b == p.Leading[i]
			} else if i != len(p.Leading) || b != '/' {
				f.lead.push(b, true)
			}
		}
	}
	prev := h.last[(i+7)&7]
	if !f.folding && (b >= 128 || p.Fold.ascii[b] != 0) && i < p.Fold.limit {
		f.folding = true
		f.fold.start(p, t, i, prev)
	}
	if f.folding && i < p.Fold.limit {
		f.fold.feed([]byte{b}, false)
	}
	if i == 0 && b == '\\' {
		f.escaped = true
		f.octet.start(t, i)
	}
	if f.escaped {
		f.escape(p, b)
	}
	if !f.pct && b == '%' {
		f.pct = true
		f.beforePct = prev
		f.unitBad = h.spaced
		f.skipBad = h.spaced
		if i < p.MaxEscape {
			f.unit.start(t, i)
			f.skip.start(t, i)
			f.slash.start(t, i)
			f.slashPrev = prev
		}
		f.one.start(t, i)
		f.strictBad = f.utf == 12
	}
	if f.pct {
		if i < p.MaxEscape && !f.unitBad {
			f.unitByte(p, b)
		}
		f.percentByte(p, h.primary, i, b)
	} else if b >= 128 || f.utf != 0 {
		f.utf = stepUTF8State(f.utf, b)
	}
}

func (f *referenceTransforms) escape(p *ReferenceLayoutSpec, b byte) {
	q := &f.literal
	if q.used == 0 {
		if b == '\\' {
			q.offer(b, 2)
		} else {
			f.octet.emit(b)
		}
		return
	}
	if q.used == 1 {
		switch a := p.Escape.action[b]; a {
		case escapePair:
			q.offer(b, 4)
			return
		case escapeUnit:
			q.offer(b, 6)
			return
		case escapeLiteral:
		default:
			if f.octet.change < 0 {
				f.octet.change = f.octet.n
			}
			f.octet.emit(byte(a))
			q.used = 0
			return
		}
	} else if syntaxBytes[b].hex < 16 {
		if !q.offer(b, 0) {
			return
		}
		var n uint16
		for _, c := range q.buf[2:q.used] {
			n = n<<4 | uint16(syntaxBytes[c].hex)
		}
		if n <= 255 {
			if f.octet.change < 0 {
				f.octet.change = f.octet.n
			}
			f.octet.emit(byte(n))
			q.used = 0
			return
		}
		for _, c := range q.buf[:q.used] {
			f.octet.emit(c)
		}
		q.used = 0
		return
	}
	for _, c := range q.buf[:q.used] {
		f.octet.emit(c)
	}
	q.used = 0
	if b == '\\' {
		q.offer(b, 2)
	} else {
		f.octet.emit(b)
	}
}

func (f *referenceTransforms) emitUnit(b byte) {
	f.unit.emit(b)
	f.beforePct = b
	if f.foldedUnit {
		f.foldUnit.feed([]byte{b}, false)
	}
}
func (f *referenceTransforms) unitByte(p *ReferenceLayoutSpec, b byte) {
	if b <= 32 || b >= 127 {
		f.unitBad = true
		return
	}
	q := &f.unicode
	if q.used == 1 && (b|32) == 'u' {
		q.offer(b, 6)
		return
	}
	if q.used >= 2 && syntaxBytes[b].hex < 16 {
		if !q.offer(b, 0) {
			return
		}
		var cp rune
		for _, c := range q.buf[2:] {
			cp = cp<<4 | rune(syntaxBytes[c].hex)
		}
		if cp <= 32 || cp >= 0xd800 {
			f.unitBad = true
			return
		}
		if !f.foldedUnit {
			f.foldedUnit = true
			f.foldUnit.start(p, &f.unit.t, f.unit.n, f.beforePct)
		}
		var tmp [utf8.UTFMax]byte
		n := utf8.EncodeRune(tmp[:], cp)
		for _, c := range tmp[:n] {
			f.emitUnit(c)
		}
		f.boolUnit = true
		q.used = 0
		return
	}
	for _, c := range q.buf[:q.used] {
		f.emitUnit(c)
	}
	q.used = 0
	if b == '%' {
		q.offer(b, 2)
	} else {
		f.emitUnit(b)
	}
}

// The short escape alternatives share a single nibble reduction. For
// a physical field, the strict interpretation already exists on the
// subscribed literal-plus lane and is joined at commit.
func (f *referenceTransforms) percentByte(p *ReferenceLayoutSpec, primary bool, i int, b byte) {
	if i >= p.MaxEscape && primary {
		return
	}
	q := &f.percent
	if q.used != 0 {
		x := syntaxBytes[b].hex
		if x < 16 {
			if !q.offer(b, 0) {
				return
			}
			c := syntaxBytes[q.buf[1]].hex<<4 | x
			if i < p.MaxEscape {
				if c == 0 {
					f.nul = true
				} else if c < ' ' || c >= 127 {
					f.skipBad = true
				} else {
					f.skip.emit(c)
				}
				f.slashUnit(q.buf[:3], c)
			}
			if !primary {
				f.strictByte(c)
			}
			q.used = 0
			return
		}
		f.strictBad = true
		if i < p.MaxEscape {
			f.flushSlash()
			for _, c := range q.buf[:q.used] {
				f.skip.emit(c)
				f.slash.emit(c)
			}
		}
		q.used = 0
	}
	if b == '%' {
		q.offer(b, 3)
		return
	}
	if i < p.MaxEscape {
		if b <= 32 || b >= 127 {
			f.skipBad = true
		}
		f.skip.emit(b)
		f.flushSlash()
		f.slash.emit(b)
	}
	if !primary {
		f.strictByte(b)
	}
}
func (f *referenceTransforms) flushSlash() {
	if f.skipUnit != 0 {
		f.slash.emit('%')
		f.slash.emit(f.slashPrev)
		f.slash.emit('0')
		f.skipUnit = 0
	}
}
func (f *referenceTransforms) slashUnit(unit []byte, c byte) {
	if f.skipUnit != 0 && c == 0xaf {
		f.slash.emit('/')
		f.skipUnit = 0
		f.overlong = true
		return
	}
	f.flushSlash()
	if c == 0xc0 {
		f.skipUnit = 1
		f.slashPrev = unit[1]
		return
	}
	for _, b := range unit {
		f.slash.emit(b)
	}
}
func (f *referenceTransforms) strictByte(b byte) {
	if f.strictBad {
		return
	}
	if !f.twoActive && b == '%' {
		f.twoActive = true
		f.two.start(&f.one.t, f.one.n)
		f.decoder.state = f.utf
	}
	if f.twoActive {
		if c, ok := f.decoder.push(b); ok {
			f.two.emit(c)
		}
	}
	f.one.emit(b)
	if b >= 128 || f.utf != 0 {
		f.utf = stepUTF8State(f.utf, b)
	}
}

func (f *referenceTransforms) finish(p *ReferenceLayoutSpec, h *layoutHead, z *ReferenceSections, n int) {
	if n < 6 {
		return
	}
	if f.heading && n > len(p.Leading)+4 {
		z.LeadingDomain = f.lead.domain() != 0
	}
	v := &z.Alternatives
	if h.high && f.folding && n <= p.Fold.limit {
		if r := f.fold.feed(nil, true); r.Status == 0 {
			f.fold.branch.commit(&v[ReferenceFold])
		}
	}
	if f.escaped && n >= 8 {
		for _, b := range f.literal.buf[:f.literal.used] {
			f.octet.emit(b)
		}
		if f.octet.n < n {
			f.octet.commit(&v[ReferenceEscape])
		}
	}
	if !f.pct {
		return
	}
	if n <= p.MaxEscape {
		if f.boolUnit && !f.unitBad {
			for _, b := range f.unicode.buf[:f.unicode.used] {
				f.emitUnit(b)
			}
			f.unit.commit(&v[ReferenceUnit])
			if r := f.foldUnit.feed(nil, true); r.Status == 0 {
				f.foldUnit.branch.commit(&v[ReferenceFoldedUnit])
			}
		}
		f.flushSlash()
		for _, b := range f.percent.buf[:f.percent.used] {
			f.skip.emit(b)
			f.slash.emit(b)
		}
		if f.nul && !f.skipBad {
			f.skip.commit(&v[ReferenceElidedZero])
		}
		if f.overlong {
			f.slash.commit(&v[ReferenceSlash])
		}
	}
	if !h.primary && !f.strictBad && f.percent.used == 0 && f.utf == 0 && f.one.n < n {
		f.one.commit(&v[ReferencePercent])
		if f.twoActive && f.decoder.ok() {
			f.two.commit(&v[ReferencePercentTwice])
		}
	}
}

// joinPercent binds the first derived reference to the physical field.
// The next layer, if any, was already reduced on that derived lane.
func (s *percentMaskState) joinPercent(raw *referenceLayoutState) {
	if raw == nil || !s.active || !s.sealed || s.invalid || s.next != 0 || s.utf8 != 0 || !s.shorter || !raw.head.transforms || !raw.forms.pct {
		return
	}
	t := s.literal
	if t == nil {
		t = s.reference
	}
	if t == nil || !t.closed || t.fixed != nil {
		return
	}
	d := t.detail
	if t.inherit != nil {
		d = t.inherit
	}
	raw.alternatives = true
	v := &raw.fields.Alternatives
	v[ReferencePercentTwice] = d.fields.Alternatives[ReferencePercent]
	f := &t.point.Facts
	if f.Status != 0 || f.Dirty || f.Start < 0 || f.End <= f.Start || s.prefix+s.emitted < 6 {
		return
	}
	h := &d.fields
	hh, dh := h.HostHash, h.DomainHash
	if f.LeadingDot {
		hh, dh = fnv1aHostDomainHashes(t.raw.word[max(0, f.At+1-f.Start) : f.End-f.Start])
	}
	v[ReferencePercent] = ReferenceNode{Qualified: f.Host.Qualified, IP: t.point.HostIP, Scheme: f.Scheme, Count: f.Count,
		Relative: f.Relative, Changed: f.Changed, Gapped: f.Gapped, Upper: f.Upper, HostHash: hh, DomainHash: dh}
}

// An escape view may fork after the first percent. Carry the strict
// reference and the pending unit to the new view, without replaying
// bytes preceding that escape.
func (s *percentMaskState) seedEscape(child *referenceLayoutState) {
	if child == nil || !s.active || !child.head.transforms || !child.forms.pct {
		return
	}
	c := &child.forms
	t := s.literal
	if t == nil {
		t = s.reference
	}
	if s.invalid || t == nil || t.closed {
		c.strictBad = true
		return
	}
	c.one.start(&t.raw, s.prefix+s.emitted)
	c.utf = s.utf8
	if d := t.detail; d.head.transforms && d.forms.pct {
		c.twoActive = true
		c.two = d.forms.one
		c.two.t.reader.capture = &c.two.t.word
		u := &d.forms.percent
		c.decoder = strictUnit{next: uint8(u.used), state: d.forms.utf, invalid: d.forms.strictBad, changed: c.two.n < c.one.n-u.used}
		if u.used == 2 {
			c.decoder.hi = syntaxBytes[u.buf[1]].hex << 4
		}
	}
}

// Test only after rejection by the parent. A rewrite that has already
// rejected its own prefix cannot become viable at a later suffix. Pending
// escapes keep their inherited reader active until they resolve.
func (f *referenceTransforms) viable(p *ReferenceLayoutSpec, h *layoutHead, i int) bool {
	if f.heading && !f.lead.bad || f.folding && i <= p.Fold.limit && f.fold.branch.t.reader.phase != referenceStop ||
		f.escaped && f.octet.t.reader.phase != referenceStop {
		return true
	}
	if !f.pct {
		return false
	}
	if !h.primary && !f.strictBad && (f.one.t.reader.phase != referenceStop || f.twoActive && f.two.t.reader.phase != referenceStop) {
		return true
	}
	return i <= p.MaxEscape && (!f.skipBad && f.skip.t.reader.phase != referenceStop || f.slash.t.reader.phase != referenceStop ||
		!f.unitBad && (f.unit.t.reader.phase != referenceStop || f.foldedUnit && f.foldUnit.branch.t.reader.phase != referenceStop))
}
