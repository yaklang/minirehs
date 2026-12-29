package ragel

import "errors"

// ReferenceLayoutSpec binds component recognizers to the events of a
// ReferencePlan. Prefix, Keys, Host and Path classes are caller-owned. The
// same key machine handles outer assignments and keys in a nested query.
// No routing, origin or trust policy is part of a compiled layout.
type ReferenceLayoutSpec struct {
	EscapePrefixes                                                  uint64
	FramingPrefixes                                                 uint64
	Reference                                                       *ReferencePlan
	Prefix, Keys, Host, Segment, Dispatch                           *ASCIIClassifier
	PathPrefix, DirectPrefix                                        *ASCIIClassifier
	Terms, Framing, ValueTerms                                      *LiteralMask
	AssignmentKeys, ChildKeys, ExceptKeys                           uint64
	QueryKeys, AttributeKeys                                        uint64
	QueryPrefixes, AttributePrefixes, RepeatedPrefix, ChildPrefixes uint64
	Leading                                                         string
	Percent                                                         *PercentPlan
	Fold                                                            *FoldPlan
	Escape                                                          *EscapePlan
	MaxBytes, MaxNested, MaxRewrite, MaxEscape                      int
}

type ReferenceLayout struct {
	spec     ReferenceLayoutSpec
	starts   []referenceStart
	rejected [3]ReferencePoint
}

func CompileReferenceLayout(s ReferenceLayoutSpec) (*ReferenceLayout, error) {
	if s.Reference == nil || s.Reference.scheme == nil || s.MaxBytes < 1 || s.MaxBytes > viewScratchCap ||
		s.MaxNested < 1 || s.MaxNested > 1024 || s.MaxRewrite < 1 || s.MaxRewrite > s.MaxNested ||
		s.MaxEscape < 1 || s.MaxEscape > s.MaxRewrite || len(s.Leading) > 16 ||
		s.Percent == nil || s.Percent.options != (PercentOptions{RequireUTF8: true}) ||
		s.Fold == nil || s.Fold.limit > 1024 || s.Fold.words != nil || s.Escape == nil || !s.Escape.byteOnly || !s.Escape.keep {
		return nil, errors.New("ragel: invalid reference layout or bounded transforms")
	}
	for _, c := range []*ASCIIClassifier{s.Prefix, s.Keys, s.Host, s.Segment, s.Dispatch, s.PathPrefix, s.DirectPrefix} {
		if c == nil || len(c.next) < 2 {
			return nil, errors.New("ragel: invalid reference component classifier")
		}
	}
	for _, m := range []*LiteralMask{s.Terms, s.Framing, s.ValueTerms} {
		if m == nil || len(m.trans) == 0 {
			return nil, errors.New("ragel: invalid reference component vocabulary")
		}
	}
	plan := &ReferenceLayout{spec: s}
	plan.compileStart()
	return plan, nil
}

// ObserveReferenceLayout requests the same grammar for the physical,
// normalized and subscribed derived spellings. Conflicting bindings are
// rejected before the program is published.
func (b *Builder) ObserveReferenceLayout(p *ReferenceLayout) error {
	if p == nil || p.spec.Reference == nil || b.viewTerms.layout != nil && b.viewTerms.layout != p {
		return errors.New("ragel: missing or conflicting reference layout")
	}
	if b.reference != nil && b.reference != p.spec.Reference {
		return errors.New("ragel: conflicting reference plan")
	}
	old := b.reference
	b.reference = p.spec.Reference
	if err := b.ObserveLiteralReference(p.spec.Percent); err != nil {
		b.reference = old
		return err
	}
	b.viewTerms.layout = p
	return nil
}

// ReferenceNode is the reduced result of one syntactic child. A prefix
// or a bare domain may exist even when no full reference was recognized.
type ReferenceNode struct {
	HostHash, DomainHash, BareDomain                                          uint64
	IP                                                                        IPAuthorityFacts
	Scheme                                                                    uint64
	Qualified, Relative, Changed, Upper, Gapped, Prefix, Excluded, SamePrefix bool
	Count                                                                     uint8
}

const (
	ReferenceFold = iota
	ReferenceEscape
	ReferenceUnit
	ReferenceFoldedUnit
	ReferenceElidedZero
	ReferenceSlash
	ReferencePercent
	ReferencePercentTwice
	ReferenceAlternatives
)

// ReferenceSections contains no scanner, original text or authority
// spelling. The caller may retain a copy after the region is released.
type ReferenceSections struct {
	ReferencePoint
	ReferenceEdges
	Children     [12]ReferenceNode
	Alternatives [ReferenceAlternatives]ReferenceNode
}

// ReferenceEdges is the unranked component and prefix summary.
type ReferenceEdges struct {
	ViewLen                                              int
	HostHash, DomainHash, HostClasses                    uint64
	UserScopes                                           uint64
	UserColon, Bracket, Port, HexLabel                   bool
	Start, Assignment, Path, Direct, Segment             uint64
	Terms                                                [2]uint64
	Framing                                              uint64
	TailLen                                              int
	TailFirst                                            byte
	FragmentDomain, QueryDomain, DoubleDomain            uint64
	AtDomain, LeadingDomain, Paired, Attribute, Repeated bool
	RelativeChildren                                     bool
	ChildCount                                           uint8
}

// Sections only reads committed registers and checks lease and view
// identity. Detached copies are useful for projecting with more than
// one origin without invoking the grammar again.
func (p *ReferenceLayout) Sections(o RegionOutput, v ViewSpec) (ReferenceSections, bool) {
	if p == nil {
		return ReferenceSections{}, false
	}
	col, n := p.spec.Reference.viewColumn(o, v)
	if col == nil || n <= 0 || n > p.spec.MaxBytes || col.detail == nil || col.detail.plan != p {
		return ReferenceSections{}, false
	}
	if col.fixed != nil {
		return ReferenceSections{ReferencePoint: *col.fixed, ReferenceEdges: ReferenceEdges{ViewLen: n}}, true
	}
	d := col.detail
	z := d.fields
	if col.inherit != nil {
		d = col.inherit
		z = d.fields
	}
	z.ViewLen = n
	if z.Facts.End >= 0 && z.Facts.End <= n {
		z.TailLen = n - z.Facts.End
	}
	return z, true
}

// The live header is small. Large bounded child states are initialized
// only on the first event that needs them, never on a plain token.
type referenceLayoutState struct {
	plan                  *ReferenceLayout
	primary, alternatives bool
	fields                ReferenceSections
	head                  layoutHead
	extra                 referenceOverflow
	path                  layoutPath
	children              nestedReferences
	forms                 referenceTransforms
	envelope              referenceEnvelope
}

type layoutHead struct {
	prefix, key, assigned, frame                       uint16
	root                                               int
	high, spaced, transforms, tail, children, envelope bool
	primary, extended                                  bool
	last                                               [8]byte
}

func (d *referenceLayoutState) reset() {
	d.head = layoutHead{primary: d.primary, prefix: 1, key: 1, root: -1}
	// Only the slots up to ChildCount are read. Clear them at reset as
	// detached values must not retain a preceding field's observations.
	if count := d.fields.ChildCount; count != 0 {
		clear(d.fields.Children[:count])
	}
	if d.alternatives {
		clear(d.fields.Alternatives[:])
		d.alternatives = false
	}
	d.fields.ReferenceEdges = ReferenceEdges{}
}

func (d *referenceLayoutState) fork(src *referenceLayoutState) {
	if count := d.fields.ChildCount; count != 0 {
		clear(d.fields.Children[:count])
	}
	if d.alternatives {
		clear(d.fields.Alternatives[:])
	}
	d.fields.ReferenceEdges = src.fields.ReferenceEdges
	d.alternatives = false
	d.head = src.head
	d.head.primary = d.primary
	if d.head.extended {
		d.extra = src.extra
	}
	if d.head.tail {
		d.path = src.path
	}
	if d.head.envelope {
		d.envelope.clone(&src.envelope)
	}
	if d.head.children {
		d.children.clone(&src.children)
	}
	if d.head.transforms {
		d.forms.clone(&src.forms)
	}
}

func (d *referenceLayoutState) before(t *referenceToken, i int, b byte) {
	p := &d.plan.spec
	if i >= p.MaxBytes {
		return
	}
	h := &d.head
	z := &d.fields
	if h.prefix != 0 {
		h.prefix = p.Prefix.next[h.prefix][b]
		z.Start |= p.Prefix.output[h.prefix]
	}
	if h.key != 0 {
		if i > 16 || b == '=' {
			if b == '=' && i >= 2 && i <= 16 && p.Keys.output[h.key]&p.AssignmentKeys != 0 {
				h.assigned = 1
				h.root = i
			}
			h.key = 0
		} else {
			h.key = p.Keys.next[h.key][b]
		}
	} else if h.assigned != 0 {
		h.assigned = p.Prefix.next[h.assigned][b]
		z.Assignment |= p.Prefix.output[h.assigned]
	}
	if z.Start&(p.RepeatedPrefix|p.QueryPrefixes|p.AttributePrefixes) != 0 {
		if !h.envelope {
			d.envelope.reset(i)
			h.envelope = true
		} else {
			d.envelope.push(p, z, i, b)
		}
	}
	if i == 0 && b == '/' {
		d.children.reset(true)
		h.children = true
	}
	if h.children && d.children.local {
		d.children.feed(p, b)
		c := &d.children
		// A second path segment rules out a single-segment query.
		// Keep the independent path production until it too is dead.
		if c.secondSlash && (!c.pathStart || c.question >= 0 && c.question+6 < c.n) {
			h.children = false
		}
	}
	if i < p.MaxRewrite {
		if b >= 128 {
			h.high = true
		}
		if b <= 32 || b >= 127 {
			h.spaced = true
		}
		if !h.transforms && t.reader.phase != referenceStop && (b >= 128 || b == '%' || p.Fold.ascii[b] != 0 || i == 0 && (b == '\\' || len(p.Leading) > 0 && b == p.Leading[0])) {
			d.forms.reset()
			h.transforms = true
		}
		if h.transforms {
			d.forms.push(p, t, h, z, i, b)
		}
		if (h.frame != 0 || b == '%') && (p.FramingPrefixes == 0 || z.Start&p.FramingPrefixes != 0) {
			var hit uint64
			h.frame, hit, _ = p.Framing.Step(h.frame, b)
			z.Framing |= hit
		}
	}
}

func (d *referenceLayoutState) after(t *referenceToken, i int, b byte) {
	p := &d.plan.spec
	if i >= p.MaxBytes {
		return
	}
	h := &d.head
	z := &d.fields
	f := &t.reader.f
	h.last[i&7] = b
	if f.Status&Overflow != 0 {
		d.extend(t, i+1)
	}
	if f.Direct >= 0 && i >= f.Direct || f.End >= 0 && i >= f.End {
		if !h.tail {
			h.tail = true
			d.path = layoutPath{direct: 1, prefix: 1, first: 1}
		}
		l := &d.path
		// A tolerant relative delimiter can be committed two bytes
		// late. Only those two pending bytes are joined to this tail.
		if f.End >= 0 && f.End < i && f.End >= i-6 && l.count == 0 {
			for j := f.End; j < i; j++ {
				d.tail(p, f, j, h.last[j&7])
			}
		}
		if f.End >= 0 {
			d.tail(p, f, i, b)
		}
		if i >= f.Direct && f.Direct >= 0 && l.direct != 0 {
			l.direct = p.DirectPrefix.next[l.direct][b]
			z.Direct |= p.DirectPrefix.output[l.direct]
		}
		if f.Direct >= 0 && i >= f.Direct || f.End >= 0 && i >= f.End && (f.Direct < 0 || i < f.Direct) {
			var lo, hi uint64
			l.term, lo, hi = p.Terms.Step(l.term, b)
			z.Terms[0] |= lo
			z.Terms[1] |= hi
		}
	}

}

func (d *referenceLayoutState) live(i int) bool {
	if i >= d.plan.spec.MaxBytes {
		return false
	}
	h := &d.head
	return h.prefix != 0 || h.key != 0 || h.assigned != 0 || h.envelope || h.children ||
		h.transforms && i <= d.plan.spec.MaxRewrite && (d.forms.viable(&d.plan.spec, h, i) ||
			h.primary && (d.plan.spec.EscapePrefixes == 0 || d.fields.Start&d.plan.spec.EscapePrefixes != 0))
}

func (d *referenceLayoutState) finish(t *referenceToken, point ReferencePoint, n int) {
	p := &d.plan.spec
	h := &d.head
	z := &d.fields
	z.ReferencePoint = point
	if n > p.MaxBytes {
		return
	}
	if h.root < 0 || h.root+8 >= n {
		z.Assignment = 0
	}
	if z.Facts.Status&Overflow != 0 {
		d.extend(t, n)
	}
	d.authority(t, z)
	// A short, undecided separator prefix can become a path at EOF.
	if from := z.Facts.End; from >= 0 && from < n && n-from <= 6 && (!h.tail || d.path.count == 0) {
		if !h.tail {
			h.tail = true
			d.path = layoutPath{direct: 1, prefix: 1, first: 1}
		}
		for j := from; j < n; j++ {
			d.tail(p, &z.Facts, j, h.last[j&7])
		}
	}
	if h.tail {
		d.path.finish(p, z)
	}
	if h.children {
		d.children.finish(p, z)
	}
	if h.envelope {
		d.envelope.finish(p, z)
	}
	if h.transforms && n <= p.MaxRewrite {
		d.alternatives = true
		d.forms.finish(p, h, z, n)
	}
}

func (d *referenceLayoutState) authority(t *referenceToken, z *ReferenceSections) {
	f := &z.Facts
	if f.Start < 0 || f.End <= f.Start || f.End-f.Start > t.reader.plan.maxAuth && !d.head.extended {
		return
	}
	a := t.word[:min(f.End-f.Start, t.reader.plan.maxAuth)]
	if f.At >= f.Start && f.At < f.End {
		first := -1
		for j := 0; j < f.At-f.Start; j++ {
			if a[j] == ':' {
				first = j
				break
			}
		}
		z.UserColon = first > 0
		for i := f.Start; i < f.At; {
			j := f.NextAt(i)
			if j < i || j > f.At {
				break
			}
			if ip := classifyIPAuthorityBytes(a[i-f.Start : j-f.Start]); ip.Valid {
				z.UserScopes |= 1 << ip.Scope
			}
			i = j + 1
		}
		a = a[f.At-f.Start+1:]
	} else if f.LeadingDot && len(a) > 1 {
		a = a[1:]
		z.HostIP = classifyIPAuthorityBytes(a)
	}
	if d.head.extended {
		d.extra.publish(&d.plan.spec, z)
		return
	}
	z.HostHash, z.DomainHash = fnv1aHostDomainHashes(a)
	z.Bracket = len(a) > 2 && a[0] == '['
	z.Port = f.Host.Colon >= 0 || z.HostIP.HasPort
	if off := f.Host.Colon; off >= 0 && off < len(a) {
		a = a[:off]
	}
	if len(a) >= 4 {
		z.HostClasses = d.plan.spec.Host.Classify(a)
	}
	z.HexLabel = hasLeadingHexNonPublicLabel(a)
}
