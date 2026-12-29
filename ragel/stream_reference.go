package ragel

import "errors"

// ObserveReference subscribes to a single authority grammar over the raw and
// normalized tracks. Scheme, label and separator policies belong to the
// immutable declaration. Only a committed track can supply a projection.
func (b *Builder) ObserveReference(p *ReferencePlan) error {
	if p == nil || p.scheme == nil {
		return errors.New("ragel: missing reference grammar")
	}
	if b.reference != nil && b.reference != p {
		return errors.New("ragel: conflicting reference grammar")
	}
	b.reference = p
	return nil
}

// ReferencePoint is independent of the input and the scanner. It keeps
// the lexical offsets of the untrimmed spelling. A trimmed authority is a
// distinct, explicitly bounded interpretation at the same cursor.
type ReferencePoint struct {
	Facts  ReferenceFacts
	HostIP IPAuthorityFacts
}

type referenceToken struct {
	reader     ReferenceReader
	word       [512]byte
	firstColon int
}

func (t *referenceToken) reset(p *ReferencePlan) {
	t.reader = p.Start()
	t.reader.capture = &t.word
	t.firstColon = -1
}
func (t *referenceToken) push(b byte) {
	if b == ':' && t.firstColon < 0 {
		t.firstColon = t.reader.n
	}
	t.reader.advance(b)
}

// The grammar emits at most MaxAuthority bytes and never retains the
// source. Invalid and over-budget tokens cannot establish a valid host.
func (t *referenceToken) point(f ReferenceFacts) ReferencePoint {
	p := ReferencePoint{Facts: f}
	if f.Start >= 0 && f.End > f.Start && f.End-f.Start <= t.reader.plan.maxAuth {
		p.HostIP = classifyIPAuthorityBytes(t.word[max(0, f.At+1-f.Start) : f.End-f.Start])
	}
	return p
}
func (t *referenceToken) authority(p ReferencePoint, n int) (a AuthorityDiffFacts) {
	f := &p.Facts
	if n < 4 || t.firstColon < 2 || f.Status != 0 || f.Dirty || f.Start < 0 || f.End <= f.Start || f.End > n {
		return
	}
	a.HasMultiAuthority = f.At >= f.Start && f.At < f.End
	if p.HostIP.Valid {
		a.HostIPScope = p.HostIP.Scope
		a.HostObfuscated = p.HostIP.Obfuscated
	}
	return
}

// referenceLane retains the ordinary spelling and an optional second
// starting state only for a leading run of transport whitespace. Trailing
// whitespace takes a tentative EOF snapshot. It never has to be buffered
// or replayed if the next non-space cancels that boundary.
type referenceLane struct {
	fixed                    *ReferencePoint
	detail, inherit          *referenceLayoutState
	raw                      referenceToken
	left                     referenceToken
	point                    ReferencePoint
	decision                 AuthorityDiffFacts
	pos, leading             int
	alternate, space, closed bool
}

func (l *referenceLane) reset(p *ReferencePlan) {
	l.fixed = nil
	l.pos, l.leading = 0, 0
	l.alternate, l.space, l.closed = false, false, false
	l.decision = AuthorityDiffFacts{}
	l.raw.reset(p)
	l.inherit = nil
	if l.detail != nil {
		l.detail.reset()
	}
}

// Reject an unreachable scheme with the exact prefix transition from
// ReferenceReader. The bound is a launch optimization, never a syntax
// limit. A still-viable prefix resumes at its next event.
func (l *referenceLane) open(p *ReferencePlan, data []byte) {
	if l.detail != nil {
		l.launch(p, data)
		return
	}
	l.reset(p)
	if len(data) == 0 || !isAlphaASCII(data[0]) {
		return
	}
	r := &l.raw.reader
	for _, b := range data[:min(12, len(data))] {
		if b == ':' || b == '%' || b == '+' || b == '\\' {
			break
		}
		r.advance(b)
		if r.phase == referenceStop {
			l.pos = r.n
			l.finish()
			return
		}
		l.space = p.kinds[b]&refSpace != 0
	}
	l.pos = r.n
}

func (l *referenceLane) push(b byte) {
	if l.closed {
		return
	}
	space := b == ' ' || b >= '\t' && b <= '\r'
	leading := l.pos == l.leading && space
	t := &l.raw
	if leading {
		l.leading++
	} else if l.leading != 0 {
		if !l.alternate {
			l.left.reset(t.reader.plan)
			l.alternate = true
		}
		t = &l.left
	}
	if !leading && space && !l.space && t.firstColon >= 2 {
		// Only queue flush/EOF is tentative. The terminal prefix of the
		// operand remains valid even if this snapshot is superseded.
		r := t.reader
		r.Feed(nil, true)
		l.decision = t.authority(t.point(r.f), l.pos-l.leading)
	}
	if l.detail != nil {
		l.detail.before(&l.raw, l.pos, b)
	}
	l.raw.push(b)
	if l.detail != nil {
		l.detail.after(&l.raw, l.pos, b)
	}
	if l.alternate {
		t.push(b)
	}
	l.space = space
	l.pos++
	if l.raw.reader.phase == referenceStop && !leading && (!l.alternate || l.left.reader.phase == referenceStop) && (l.detail == nil || !l.detail.live(l.pos)) {
		l.finish()
	}
}
func (l *referenceLane) finish() {
	if l.closed {
		return
	}
	l.closed = true
	t := &l.raw
	t.reader.Feed(nil, true)
	l.point = t.point(t.reader.f)
	if l.detail != nil {
		l.detail.finish(t, l.point, l.pos)
	}
	if l.space {
		return
	}
	p := l.point
	if l.alternate {
		t = &l.left
		t.reader.Feed(nil, true)
		p = t.point(t.reader.f)
	}
	l.decision = t.authority(p, l.pos-l.leading)
}

type trackReferences struct {
	literal                        *referenceLane
	raw, decoded, percent, escaped referenceLane
}

func (p *ReferencePlan) column(o RegionOutput, k TrackKind) *referenceLane {
	sc := o.lane
	if p == nil || sc == nil || o.delivery == nil || o.delivery.activeLane != sc || sc.references == nil ||
		sc.Stats.BytesTotal != o.width || sc.Stats.ZeroSignalCertified || sc.Stats.FastScalarCertified || o.length(k) == 0 {
		return nil
	}
	s := &sc.references.raw
	switch k {
	case TrackRaw:
	case TrackDecoded:
		if !sc.Stats.HasDecoded {
			return nil
		}
		s = &sc.references.decoded
	default:
		return nil
	}
	if s.raw.reader.plan != p || !s.closed {
		return nil
	}
	return s
}

// Projection cannot engage the grammar or retrieve source bytes.
func (p *ReferencePlan) Projection(o RegionOutput, k TrackKind) (ReferencePoint, bool) {
	if lane := p.column(o, k); lane != nil {
		return lane.snapshot(), true
	}
	return ReferencePoint{}, false
}

// Authority reads the trimmed decision using the same width and grammar
// as the format plan. Absence is different from an unavailable track.
func (p *WireFormatPlan) Authority(o RegionOutput, k TrackKind) (AuthorityDiffFacts, bool) {
	if p != nil && o.length(k) >= 4 && o.length(k) <= p.spec.MaxBytes {
		if s := p.spec.Reference.column(o, k); s != nil {
			return s.decision, true
		}
	}
	return AuthorityDiffFacts{}, false
}

// fork starts a distinct interpretation at the byte that changes it.
// The recognizer and pending escape bytes are value states. Rebase the
// bounded authority capture so later delimiters cannot change a sibling.
func (l *referenceLane) fork(src *referenceLane) {
	l.inherit = nil
	l.fixed = src.fixed
	if src.closed {
		l.inherit = src.detail
		if src.inherit != nil {
			l.inherit = src.inherit
		}
		l.raw.reader.plan = src.raw.reader.plan
		l.closed = true
		if src.fixed == nil {
			l.point = src.point
		}
		l.decision = src.decision
		l.pos = src.pos
		return
	}
	if l.detail != nil {
		l.detail.fork(src.detail)
	}
	l.raw = src.raw
	l.raw.reader.capture = &l.raw.word
	if src.alternate {
		l.left = src.left
		l.left.reader.capture = &l.left.word
	}
	l.pos, l.leading = src.pos, src.leading
	l.alternate, l.space, l.closed = src.alternate, src.space, false
	l.decision = src.decision
}

// ObserveLiteralReference binds a second interpretation of an existing
// percent subscription. Escaped plus and percent bytes never fork the lane.
func (b *Builder) ObserveLiteralReference(literal *PercentPlan) error {
	if b.reference == nil || literal == nil || b.viewTerms.percent == nil {
		return errors.New("ragel: literal reference needs a reference and percent plan")
	}
	o := literal.options
	if o.PlusAsSpace {
		return errors.New("ragel: literal reference replaces plus")
	}
	o.PlusAsSpace = true
	if o != b.viewTerms.percent.options {
		return errors.New("ragel: literal reference has incompatible escape policy")
	}
	b.viewTerms.literalReference = literal
	return nil
}

// ViewProjection preserves the exact case and transform of one spelling.
// A committed identity view borrows the source projection. An undeclared
// or failed transform does not provide absence evidence.
func (p *ReferencePlan) ViewProjection(o RegionOutput, v ViewSpec) (ReferencePoint, bool) {
	if lane, _ := p.viewColumn(o, v); lane != nil {
		return lane.snapshot(), true
	}
	return ReferencePoint{}, false
}

func (p *ReferencePlan) viewColumn(o RegionOutput, v ViewSpec) (*referenceLane, int) {
	if v.Kind == ViewRaw || v.Kind == ViewDecoded {
		tr := TrackRaw
		if v.Kind == ViewDecoded {
			tr = TrackDecoded
		}
		if v.MaxBytes > 0 && o.length(tr) > v.MaxBytes {
			return nil, 0
		}
		return p.column(o, tr), o.length(tr)
	}
	if source := p.column(o, TrackRaw); source != nil {
		n := o.width
		sc := o.lane
		plan := &sc.rawTrack.prog.viewTerms
		if v.MaxBytes > 0 && n > v.MaxBytes {
			return nil, 0
		}
		switch v.Kind {
		case ViewJSON:
			if n > plan.jsonLimit {
				return nil, 0
			}
			if !sc.escaped.active && (!v.JSONStrict || sc.Stats.ValidUTF8) {
				return source, n
			}
		case ViewPercent:
			if n > plan.pctLimit {
				return nil, 0
			}
			if plan.literalReference != nil && v.Percent != nil && v.Percent.options == plan.literalReference.options {
				s := &sc.percentTerms
				if s.literal != nil {
					if s.literal.closed && s.sealed && !s.invalid && s.next == 0 && (!v.Percent.options.RequireUTF8 || s.utf8 == 0) {
						return s.literal, s.prefix + s.emitted
					}
					return nil, 0
				}
				// Before the first literal plus the subscriptions are identical.
				v.Percent = plan.percent
			}
			if !plan.samePercent(v.Percent, sc) {
				return nil, 0
			}
			if !sc.percentTerms.active && (!v.Percent.options.RequireUTF8 || sc.Stats.ValidUTF8) {
				return source, n
			}
		default:
			return nil, 0
		}
		lane, _, ok := plan.materialized(sc, v, n)
		if ok && lane != nil && lane.reference != nil && lane.reference.closed {
			return lane.reference, lane.prefix + lane.emitted
		}
	}
	return nil, 0
}
