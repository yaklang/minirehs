package ragel

// ResourceUse describes the owner of a single reference. ResourceLink
// describes a link element, ResourceNavigation describes an anchor.
// These are local grammar roles, independent of a browser's policy,
// support for a legacy construct, or the safety of a destination.
type ResourceUse uint8

const (
	ResourceUnknown ResourceUse = iota
	ResourceNavigation
	ResourceBase
	ResourceSubmission
	ResourceScript
	ResourceFrame
	ResourceEmbed
	ResourceLink
	ResourceMedia
	ResourceBackground
	ResourceCSSURL
	ResourceCSSExpression
	resourceUses
)

// ResourceKind describes the literal prefix of the value. No URL parser,
// character-reference expansion or additional percent decoding is used.
// ResourceHTTP includes HTTPS. ResourceExpression denotes the contents of
// a legacy CSS expression call, for which no URL scheme is inferred.
type ResourceKind uint8

const (
	ResourceEmpty ResourceKind = iota
	ResourceRelative
	ResourceFragment
	ResourceNetwork
	ResourceHTTP
	ResourceFile
	ResourceData
	ResourceScriptURI
	ResourceOtherScheme
	ResourceExpression
	resourceKinds
)

// ResourceSite describes the grammar that owns the reference.
type ResourceSite uint8

const (
	ResourceAttribute ResourceSite = iota
	ResourceInlineCSS
	ResourceStyleBody
	ResourceStandaloneCSS
	resourceSites
)

// ResourceSpan uses half-open coordinates in one syntax track. Name
// describes the attribute name or CSS function identifier. From and To
// enclose the first through last value token, excluding surrounding
// quotes. An empty value has From == To. Tag covers the opening tag,
// including its attributes. Standalone CSS has zero tag coordinates.
// A CSS call also records the owning property and the end of the call.
//
// SchemeTo includes the colon when present. Authority records two
// adjacent slashes, without validating the host. Ambiguous indicates
// a possible escape, unresolvable boundary or compound syntax. Recovered
// means the opening tag involved parser recovery. Neither field replaces
// the status of the entire track. DataScript is a type hint on the owner.
type ResourceSpan struct {
	TagFrom, TagTo, NameFrom, NameTo            uint32
	From, To, SchemeTo                          uint32
	PropertyFrom, PropertyTo, CallTo            uint32
	Use                                         ResourceUse
	Kind                                        ResourceKind
	Site                                        ResourceSite
	Quote                                       uint8
	Authority, Ambiguous, Recovered, DataScript bool
}

const MaxResourceSpans = 32

// ResourceRelationSet counts completed local references, retaining the
// first MaxResourceSpans. Seen includes started references in unfinished
// calls and tags. An attribute commits only when its opening tag ends.
// Style bodies and standalone CSS commit at the matching call delimiter.
// Summary counts continue beyond the retained sample. Bindings[u][k]
// counts the joint occurrences, so a scheme in one value cannot supply
// the destination of a different element or attribute.
type ResourceRelationSet struct {
	Seen, Count, Ambiguous, Recovered, Authorities uint16
	Uses                                           [resourceUses]uint16
	Kinds                                          [resourceKinds]uint16
	Sites                                          [resourceSites]uint16
	Bindings                                       [resourceUses][resourceKinds]uint16
	Spans                                          [MaxResourceSpans]ResourceSpan
}

func (r *ResourceRelationSet) add(x ResourceSpan) {
	if r.Count < MaxResourceSpans {
		r.Spans[r.Count] = x
	}
	r.Count++
	r.Uses[x.Use]++
	r.Kinds[x.Kind]++
	r.Sites[x.Site]++
	r.Bindings[x.Use][x.Kind]++
	if x.Ambiguous {
		r.Ambiguous++
	}
	if x.Authority {
		r.Authorities++
	}
}

type resourceState struct {
	out, pending   ResourceRelationSet
	value          resourceValue
	css            resourceCall
	tagFrom, tagTo uint32
	recoveries     uint16
}

func (r *resourceState) reset() {
	// Only completed attributes can populate the private pending set.
	// Committing a tag already clears the whole set. Always clear the
	// exposed result, including the tail of its borrowed span array.
	r.out = ResourceRelationSet{}
	if r.pending.Count != 0 {
		r.pending = ResourceRelationSet{}
	}
	r.value, r.css = resourceValue{}, resourceCall{}
	r.tagFrom, r.tagTo, r.recoveries = 0, 0, 0
}

func (r *resourceState) beginTag(from uint32, v *MarkupSyntax) {
	r.tagFrom, r.tagTo = from, 0
	r.recoveries = v.Recoveries
	r.value = resourceValue{}
	if r.pending.Count != 0 {
		r.pending = ResourceRelationSet{}
	}
}

func (r *resourceState) commit(p *markupParser, v *MarkupSyntax, end uint32) {
	r.tagTo = end
	dst, b := &r.out, &r.pending
	if b.Count == 0 {
		return
	}
	recovered := r.recoveries != v.Recoveries
	if recovered {
		dst.Recovered += b.Count
	}
	if dst.Count < MaxResourceSpans {
		for i := uint16(0); i < min(b.Count, MaxResourceSpans-dst.Count); i++ {
			x := b.Spans[i]
			x.TagTo, x.Recovered, x.DataScript = end, recovered, p.dataScript
			dst.Spans[dst.Count+i] = x
		}
	}
	dst.Count += b.Count
	dst.Ambiguous += b.Ambiguous
	dst.Authorities += b.Authorities
	for i, n := range b.Uses {
		dst.Uses[i] += n
		if n != 0 {
			for j, k := range b.Bindings[i] {
				dst.Bindings[i][j] += k
			}
		}
	}
	for i, n := range b.Kinds {
		dst.Kinds[i] += n
	}
	for i, n := range b.Sites {
		dst.Sites[i] += n
	}
	r.pending = ResourceRelationSet{}
}

func resourceUse(tag, attr uint64) ResourceUse {
	switch attr {
	case wordKey("href"):
		switch tag {
		case wordKey("a"), wordKey("area"):
			return ResourceNavigation
		case wordKey("base"):
			return ResourceBase
		case wordKey("link"):
			return ResourceLink
		case wordKey("image"), wordKey("use"):
			return ResourceMedia
		}
	case wordKey("src"):
		switch tag {
		case wordKey("script"):
			return ResourceScript
		case wordKey("frame"), wordKey("iframe"):
			return ResourceFrame
		case wordKey("embed"):
			return ResourceEmbed
		case wordKey("img"), wordKey("input"), wordKey("source"), wordKey("audio"),
			wordKey("video"), wordKey("track"):
			return ResourceMedia
		}
	case wordKey("data"):
		if tag == wordKey("object") {
			return ResourceEmbed
		}
	case wordKey("action"):
		if tag == wordKey("form") {
			return ResourceSubmission
		}
	case wordKey("formaction"):
		if tag == wordKey("input") || tag == wordKey("button") {
			return ResourceSubmission
		}
	case wordKey("poster"):
		if tag == wordKey("video") {
			return ResourceMedia
		}
	case wordKey("background"):
		switch tag {
		case wordKey("body"), wordKey("table"), wordKey("td"), wordKey("th"):
			return ResourceBackground
		}
	}
	return ResourceUnknown
}

func (r *resourceState) beginValue(p *markupParser, end uint32) {
	r.value = resourceValue{}
	if p.opaque || p.attr == 0 {
		return
	}
	u := resourceUse(p.tag, p.attr)
	if u == ResourceUnknown {
		return
	}
	r.out.Seen++
	r.value.span = ResourceSpan{TagFrom: p.from, NameFrom: p.attrFrom, NameTo: end,
		From: p.valueFrom, To: p.valueFrom, Use: u, Quote: p.quote}
}

type resourceValue struct {
	span ResourceSpan
	hint ResourceKind
	// Phase 0 at the start, 1 after the first word, 2 after the
	// scheme delimiter, 3 after one slash, 4 after the prefix.
	phase uint8
}

func schemeHint(t syntaxToken) ResourceKind {
	switch t.folded() {
	case wordKey("http"), wordKey("https"):
		return ResourceHTTP
	case wordKey("javascript"), wordKey("livescript"), wordKey("vbscript"):
		return ResourceScriptURI
	case wordKey("data"):
		return ResourceData
	case wordKey("file"):
		return ResourceFile
	}
	return ResourceOtherScheme
}

func (v *resourceValue) token(t syntaxToken) {
	x := &v.span
	if x.Use == ResourceUnknown {
		return
	}
	if t.key == '\n' || t.key == '\r' {
		x.Ambiguous = true
		return
	}
	if x.Use == ResourceCSSExpression {
		if x.Kind == ResourceEmpty {
			x.From = t.from
		}
		x.Kind, x.To = ResourceExpression, t.to
		return
	}
	if x.Kind != ResourceEmpty && t.from != x.To {
		x.Ambiguous = true
		v.phase = 4
	}
	if t.key == '\\' || t.key == 0 || (t.key == '&' && v.phase < 2) {
		x.Ambiguous = true
	}
	x.To = t.to
	switch v.phase {
	case 0:
		x.From, x.Kind = t.from, ResourceRelative
		switch {
		case t.key == '#':
			x.Kind = ResourceFragment
		case t.key == '/':
			v.phase = 3
			return
		case t.name():
			v.hint = schemeHint(t)
			v.phase = 1
			return
		}
	case 1:
		if t.key == ':' {
			x.Kind, x.SchemeTo, v.phase = v.hint, t.to, 2
			return
		}
	case 2:
		if t.key == '/' {
			v.phase = 3
			return
		}
	case 3:
		if t.key == '/' {
			x.Authority = true
			if x.SchemeTo == 0 {
				x.Kind = ResourceNetwork
			}
		}
	}
	v.phase = 4
}

func (r *resourceState) endValue() {
	if x := r.value.span; x.Use != ResourceUnknown {
		r.pending.add(x)
	}
	r.value = resourceValue{}
}

// ResourceRelations borrows a completed track until the next reset.
func (s *SyntaxState) ResourceRelations() *ResourceRelationSet {
	if s == nil || !s.done || !s.opts.ResourceRelations {
		return nil
	}
	return &s.resources.out
}

// ResourceRelations has the lifetime and coordinates of TrackSyntax.
func (sc *Scratch) ResourceRelations(track TrackKind) *ResourceRelationSet {
	if sc.TrackSyntax(track) == nil {
		return nil
	}
	return sc.trackPtr(track).grammar.ResourceRelations()
}

// FieldResourceRelations uses the coordinates of the declared field.
// FieldSyntax.RawRange maps retained evidence to the original bytes.
func (s *SyntaxState) FieldResourceRelations() *ResourceRelationSet {
	f := s.FieldSyntax()
	if f == nil || f.Summary == nil {
		return nil
	}
	if f.Summary == &s.out {
		return s.ResourceRelations()
	}
	return s.fieldTarget().ResourceRelations()
}

// FieldResourceRelations borrows the declared field until reset.
func (sc *Scratch) FieldResourceRelations() *ResourceRelationSet {
	if sc.FieldSyntax() == nil {
		return nil
	}
	return sc.rawTrack.grammar.FieldResourceRelations()
}
