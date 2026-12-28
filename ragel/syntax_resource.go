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
	NameVocab, PropertyVocab                    uint16
	SchemeVocab, Suffix4Vocab                   uint16
	AssignOwnerVocab                            uint16
	Use                                         ResourceUse
	Kind                                        ResourceKind
	Site                                        ResourceSite
	Quote                                       uint8
	Authority, Ambiguous, Recovered, DataScript bool
	RemoteHostRawOK, MemberAssignLiteral        bool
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
	outHost        [MaxResourceSpans]uint32
	pendingHost    [MaxResourceSpans]uint32
	value          resourceValue
	css            resourceCall
	tagFrom, tagTo uint32
	recoveries     uint16

	attrBuf   [24]byte
	attrLen   uint8
	attrOver  bool
	attrEnd   uint32
	propBuf   [24]byte
	propLen   uint8
	propBad   bool
	propEnd   uint32
	propVocab uint16
}

func (r *resourceState) reset() {
	// Only completed attributes can populate the private pending set.
	// Committing a tag already clears the whole set. Always clear the
	// exposed result, including the tail of its borrowed span array.
	r.out = ResourceRelationSet{}
	clear(r.outHost[:])
	if r.pending.Count != 0 {
		r.pending = ResourceRelationSet{}
		clear(r.pendingHost[:])
	}
	r.value, r.css = resourceValue{}, resourceCall{}
	r.tagFrom, r.tagTo, r.recoveries = 0, 0, 0
	r.attrLen, r.attrOver, r.attrEnd = 0, false, 0
	r.propLen, r.propBad, r.propEnd, r.propVocab = 0, false, 0, 0
}

func (r *resourceState) beginAttr(s *SyntaxState, t syntaxToken) {
	tb, ok := s.curTokenBytes(t)
	r.attrEnd = t.to
	if !ok || len(tb) > len(r.attrBuf) {
		r.attrLen, r.attrOver = 0, true
		return
	}
	r.attrLen = uint8(copy(r.attrBuf[:], tb))
	r.attrOver = false
}

func (r *resourceState) contAttr(s *SyntaxState, t syntaxToken) {
	r.attrEnd = t.to
	if r.attrOver {
		return
	}
	tb, ok := s.curTokenBytes(t)
	if !ok || int(r.attrLen)+len(tb) > len(r.attrBuf) {
		r.attrOver = true
		return
	}
	r.attrLen += uint8(copy(r.attrBuf[r.attrLen:], tb))
}

func (r *resourceState) beginTag(from uint32, v *MarkupSyntax) {
	r.tagFrom, r.tagTo = from, 0
	r.recoveries = v.Recoveries
	r.value = resourceValue{}
	if r.pending.Count != 0 {
		r.pending = ResourceRelationSet{}
		clear(r.pendingHost[:])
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
			r.outHost[dst.Count+i] = r.pendingHost[i]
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

func (r *resourceState) beginValue(s *SyntaxState, p *markupParser, end uint32) {
	r.value = resourceValue{}
	if p.opaque || p.attr == 0 {
		return
	}
	u := resourceUse(p.tag, p.attr)
	if u == ResourceUnknown {
		return
	}
	var nameVocab uint16
	if !r.attrOver && r.attrLen > 0 && s.opts.Vocabulary != nil {
		nameVocab = s.opts.Vocabulary.lookupFold(r.attrBuf[:r.attrLen])
	}
	r.out.Seen++
	r.value.span = ResourceSpan{TagFrom: p.from, NameFrom: p.attrFrom, NameTo: end,
		NameVocab: nameVocab,
		From:      p.valueFrom, To: p.valueFrom, Use: u, Quote: p.quote}
}

type resourceValue struct {
	span ResourceSpan
	hint ResourceKind
	// Phase 0 at the start, 1 after the first word, 2 after the
	// scheme delimiter, 3 after one slash, 4 after the prefix.
	phase uint8

	schemeBuf [24]byte
	schemeLen uint8
	schemeEnd uint32

	last4    [4]byte
	last4Len uint8
	prevTo   uint32

	needHostAt uint32
	hostPos    uint32

	assignState      uint8
	assignEnd        uint32
	assignOwnerVocab uint16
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

func (v *resourceValue) pushSuffix(b byte) {
	if v.last4Len < 4 {
		v.last4[v.last4Len] = b
		v.last4Len++
		return
	}
	v.last4[0], v.last4[1], v.last4[2], v.last4[3] = v.last4[1], v.last4[2], v.last4[3], b
}

func (v *resourceValue) stepAssign(s *SyntaxState, t syntaxToken, vocab *SyntaxVocabulary) {
	if v.assignState == 9 || v.span.Use == ResourceCSSURL || v.span.Use == ResourceCSSExpression {
		v.assignState = 9
		return
	}
	tb, haveBytes := s.curTokenBytes(t)
	switch v.assignState {
	case 0:
		if (t.name() || haveBytes) && haveBytes && len(tb) > 0 && len(tb) <= 24 {
			v.assignOwnerVocab = vocab.lookupExact(tb)
			v.assignEnd = t.to
			v.assignState = 1
		} else {
			v.assignState = 9
		}
	case 1:
		if t.key == '.' && t.from == v.assignEnd {
			v.assignEnd = t.to
			v.assignState = 2
		} else {
			v.assignState = 9
		}
	case 2:
		if t.from != v.assignEnd || !haveBytes || len(tb) == 0 || !isASCIILetterByte(tb[0]) {
			v.assignState = 9
			return
		}
		for i := 1; i < len(tb); i++ {
			if !isJSIdentPart(tb[i]) {
				v.assignState = 9
				return
			}
		}
		v.assignEnd = t.to
		v.assignState = 3
	case 3:
		if t.key == '=' {
			v.assignEnd = t.to
			v.assignState = 4
			return
		}
		if t.from != v.assignEnd {
			v.assignState = 9
			return
		}
		if SyntaxToken(t).ASCIIIdentifier() {
			v.assignEnd = t.to
			return
		}
		if !haveBytes {
			v.assignState = 9
			return
		}
		for i := 0; i < len(tb); i++ {
			if !isJSIdentPart(tb[i]) {
				v.assignState = 9
				return
			}
		}
		v.assignEnd = t.to
	case 4:
		if t.number() {
			v.assignEnd = t.to
			v.assignState = 5
			return
		}
		if haveBytes && (string(tb) == "true" || string(tb) == "false") {
			v.assignEnd = t.to
			v.assignState = 5
			return
		}
		v.assignState = 9
	case 5:
		if t.key == ';' {
			v.assignEnd = t.to
			v.assignState = 6
			return
		}
		v.assignState = 9
	default:
		v.assignState = 9
	}
}

func isASCIILetterByte(b byte) bool {
	return (b|32)-'a' < 26
}

func isJSIdentPart(b byte) bool {
	return isASCIILetterByte(b) || (b >= '0' && b <= '9') || b == '_' || b == '$'
}

func (v *resourceValue) token(s *SyntaxState, t syntaxToken, vocab *SyntaxVocabulary) {
	x := &v.span
	if x.Use == ResourceUnknown {
		return
	}
	if t.key == '\n' || t.key == '\r' {
		x.Ambiguous = true
		return
	}
	if v.needHostAt != 0 {
		if t.from == v.needHostAt {
			if fb, ok := t.firstByte(); ok && isAuthorityLeadByte(fb) {
				v.hostPos = t.from
				x.RemoteHostRawOK = true
			}
		}
		v.needHostAt = 0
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
	if vocab != nil {
		if tb, ok := s.curTokenBytes(t); ok {
			if v.prevTo != 0 && t.from > v.prevTo {
				v.pushSuffix(' ')
			}
			if len(tb) >= 4 {
				copy(v.last4[:], tb[len(tb)-4:])
				v.last4Len = 4
			} else {
				for i := 0; i < len(tb); i++ {
					v.pushSuffix(tb[i])
				}
			}
			v.prevTo = t.to
		} else {
			v.last4Len = 0
			v.prevTo = t.to
		}
	}
	x.To = t.to
	prevPhase := v.phase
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
			if tb, ok := s.curTokenBytes(t); ok && len(tb) <= len(v.schemeBuf) {
				v.schemeLen = uint8(copy(v.schemeBuf[:], tb))
				v.schemeEnd = t.to
			}
			v.phase = 1
			return
		}
	case 1:
		if t.key == ':' {
			x.Kind, x.SchemeTo, v.phase = v.hint, t.to, 2
			if v.schemeLen > 0 && t.from == v.schemeEnd && vocab != nil {
				x.SchemeVocab = vocab.lookupFold(v.schemeBuf[:v.schemeLen])
			}
			return
		}
	case 2:
		if prevPhase == 2 && x.SchemeTo != 0 {
			v.stepAssign(s, t, vocab)
		}
		if t.key == '/' && v.assignState == 9 {
			v.phase = 3
			return
		}
		if t.key == '/' && v.assignState <= 1 {
			v.phase = 3
			return
		}
		return
	case 3:
		if t.key == '/' {
			x.Authority = true
			if x.SchemeTo == 0 {
				x.Kind = ResourceNetwork
			} else {
				v.needHostAt = x.SchemeTo + 2
			}
		}
	}
	if v.phase >= 2 && x.SchemeTo != 0 && vocab != nil {
		v.stepAssign(s, t, vocab)
	} else {
		v.phase = 4
	}
}

func (r *resourceState) endValue(s *SyntaxState) {
	if x := r.value.span; x.Use != ResourceUnknown {
		if r.value.last4Len == 4 && s.opts.Vocabulary != nil {
			x.Suffix4Vocab = s.opts.Vocabulary.lookupFold(r.value.last4[:])
		}
		if r.value.assignState == 5 || r.value.assignState == 6 {
			x.MemberAssignLiteral = true
			x.AssignOwnerVocab = r.value.assignOwnerVocab
		}
		if r.pending.Count < MaxResourceSpans {
			r.pendingHost[r.pending.Count] = r.value.hostPos
		}
		r.pending.add(x)
	}
	r.value = resourceValue{}
}

func (r *resourceState) finish(s *SyntaxState) {}

func (r *resourceState) resolveRaw(f *FieldSyntax) {
	if f == nil {
		return
	}
	for i := 0; i < min(int(r.out.Count), MaxResourceSpans); i++ {
		if r.out.Spans[i].RemoteHostRawOK {
			pos := r.outHost[i]
			rf, rt, ok := f.RawRange(pos, pos+1)
			r.out.Spans[i].RemoteHostRawOK = ok && rt-rf == 1
		}
	}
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
