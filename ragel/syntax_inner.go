package ragel

// InnerKind identifies the immediate carrier of a local language.
// This is a relationship between syntax scopes, not an execution hint.
type InnerKind uint8

const (
	InnerJSONString InnerKind = iota + 1
	InnerCDATA
	InnerCodeText
	InnerCodeFence
	// InnerXMLText is a direct text leaf in an explicit XML container.
	InnerXMLText
	// InnerXMLAttribute is a quoted value in an explicit XML container.
	InnerXMLAttribute
)

const MaxInnerEvidence = 4

// XMLAttributeSpan locates the opening '<', the attribute name and its
// quoted contents on one enclosing track. Both ranges are half open,
// excluding quotes. Depth starts at 1. A completed quote establishes a
// lexical boundary only. It does not certify the tag or the document.
type XMLAttributeSpan struct {
	TagFrom, NameFrom, NameTo uint32
	From, To                  uint32
	Depth                     uint8
}

// XMLAttributeSet records quoted fields even when they have no detected
// language. Keep the first three and most recent at capacity. Count is
// the total number of closed values, including empty ones.
type XMLAttributeSet struct {
	Count uint16
	Spans [MaxInnerEvidence]XMLAttributeSpan
}

// InnerSpan covers [From,To) on the enclosing track, excluding the
// container delimiters and retaining every escape in its original
// spelling. Status includes local partial parses even when the outer
// container closed correctly.
type InnerSpan struct {
	From, To                     uint32
	Kind                         InnerKind
	Languages, Alternatives      SyntaxLanguage
	Depth                        uint8
	Status                       SyntaxStatus
	Tokens, Escapes              uint16
	Relations, Calls, Statements uint32
}

// InnerSummary keeps claims about contained text separate from the host.
// Only closed, representable regions contribute to Languages. Partial
// counts incomplete or unsupported containers, not all local grammar
// ambiguities. Unsupported is a subset of Partial. Evidence keeps
// the first matched regions and the most recent one when capacity is hit.
// Counters include every region, including ones without retained evidence.
type InnerSummary struct {
	Languages, Alternatives SyntaxLanguage
	Depth, Retained         uint8
	// Carriers records every matched kind, including evicted spans.
	// Test bit 1<<kind with a nonzero InnerKind.
	Carriers                                             uint8
	Status                                               SyntaxStatus
	Regions, Matched, Partial, Unsupported               uint16
	Bytes, Tokens, Escapes, Relations, Calls, Statements uint32
	Evidence                                             [MaxInnerEvidence]InnerSpan
	Attributes                                           XMLAttributeSet
}

// innerState has one reusable non-recursive child for all regions on a
// track. It consumes committed tokens, never a second copy of the input.
type innerState struct {
	fence      innerFence
	first      syntaxToken
	reference  [3]syntaxToken
	held       uint8
	brackets   uint8
	bracketEnd uint32
	xmlEnd     uint32
	leaves     uint16
	recoveries uint16
	attribute  XMLAttributeSpan
	child      SyntaxState
	summary    InnerSummary
	kind       InnerKind
	start      uint32
	escapes    uint16
	lossy      bool
	active     bool
}

func (s *SyntaxState) prepareObservers(opts SyntaxOptions) {
	if opts.Footprint && opts.Languages != 0 && s.footprint == nil {
		s.footprint = new(SyntaxFootprint)
	}
	if opts.Sequence && opts.Languages != 0 && s.sequence == nil {
		s.sequence = new(sequenceState)
	}
	if opts.SQLRelations && opts.Languages&SyntaxSQL != 0 && s.relations == nil {
		s.relations = new(sqlRelationState)
	}
	if opts.XMLContent && opts.Languages == SyntaxXML && s.xmlContent == nil {
		s.xmlContent = new(xmlContentState)
	}
	if opts.HTMLAttributes && opts.Languages&SyntaxHTML != 0 && s.htmlAttributes == nil {
		s.htmlAttributes = new(htmlAttributeState)
	}
	if opts.ResourceRelations && opts.Languages&(SyntaxHTML|SyntaxCSS) != 0 && s.resources == nil {
		s.resources = new(resourceState)
	}
	if opts.MarkupRelations && opts.Languages&(SyntaxHTML|SyntaxXML) != 0 && s.markupRelations == nil {
		s.markupRelations = new(markupRelationState)
	}
	if opts.JavaScriptRelations && opts.Languages&SyntaxJavaScript != 0 {
		if s.scriptRelations == nil {
			s.scriptRelations = new(scriptRelationState)
		}
		if s.scriptBranch == nil {
			s.scriptBranch = new(scriptBranch)
		}
	}
	if opts.InnerLanguages == 0 || opts.Languages == 0 {
		return
	}
	if s.inner == nil {
		s.inner = new(innerState)
	}
	opts.Languages, opts.InnerLanguages = opts.InnerLanguages, 0
	opts.Field, opts.IncludeBase64, opts.XMLAttributes = FieldIdentity, false, false
	opts.SQLRelations = false
	opts.XMLContent = false
	opts.HTMLAttributes = false
	opts.ResourceRelations = false
	opts.MarkupRelations = false
	opts.JavaScriptRelations = false
	opts.Sequence = false
	opts.FieldProfile = false
	opts.FieldGrams = false
	opts.FieldAlternatives = 0
	opts.SuffixStart = 0
	opts.Footprint = false
	s.inner.child.opts = opts
}

func (x *innerState) reset() {
	x.fence = innerFence{}
	x.summary = InnerSummary{}
	x.kind = 0
}

// InnerSyntax borrows this observation until Reset. It is available
// after Finish when InnerLanguages was selected. The observer handles
// JSON string values, XML CDATA, direct text leaves when Languages
// is SyntaxXML, optionally quoted XML attributes, text in code elements
// and fenced blocks.
// A fence's language label never selects a grammar.
// It uses the parent token stream and never expands external entities.
func (s *SyntaxState) InnerSyntax() *InnerSummary {
	if s == nil || !s.done || s.opts.InnerLanguages == 0 || s.inner == nil {
		return nil
	}
	return &s.inner.summary
}

// InnerSyntax returns the child view on the selected track under the
// same lifetime and availability rules as TrackSyntax.
func (sc *Scratch) InnerSyntax(track TrackKind) *InnerSummary {
	if sc.TrackSyntax(track) == nil {
		return nil
	}
	return sc.trackPtr(track).grammar.InnerSyntax()
}

// FieldInnerSyntax uses FieldSyntax coordinates. It shares the parent
// result if the field decoder did not change the input.
func (s *SyntaxState) FieldInnerSyntax() *InnerSummary {
	f := s.FieldSyntax()
	if f == nil || f.Summary == nil {
		return nil
	}
	if f.Summary == &s.out {
		return s.InnerSyntax()
	}
	return s.fieldTarget().InnerSyntax()
}

func (sc *Scratch) FieldInnerSyntax() *InnerSummary {
	if sc.FieldSyntax() == nil {
		return nil
	}
	return sc.rawTrack.grammar.FieldInnerSyntax()
}

func (x *innerState) begin(kind InnerKind, start uint32) {
	x.brackets = 0
	x.held = 0
	x.start, x.kind, x.escapes, x.lossy = start, kind, 0, false
	x.active, x.first.key = false, 0
}

// A container often holds only a scalar. Buffer one word so an empty
// value or ordinary identifier need not initialize a full child state.
func (x *innerState) activate() {
	x.child.Reset()
	x.active = true
	if x.first.key != 0 {
		x.child.token(x.first)
	}
}

// Rebase tokens to the current region. Offset gaps still describe
// whitespace or the original escape width, not decoded byte lengths.
func (x *innerState) push(t syntaxToken) {
	if x.lossy {
		return
	}
	if t.from < x.start || t.to <= t.from {
		x.lossy = true
		return
	}
	t.from -= x.start
	t.to -= x.start
	if !x.active {
		if x.first.key == 0 && t.key&lexWord != 0 {
			x.first = t
			return
		}
		x.activate()
	}
	if t.from < x.child.out.Processed {
		x.lossy = true
		return
	}
	x.child.token(t)
}

func (x *innerState) close(end uint32, complete bool) {
	if x.kind == 0 {
		return
	}
	kind := x.kind
	x.kind = 0
	if end < x.start {
		x.summary.Status |= SyntaxPartial | SyntaxError
		return
	}
	n := end - x.start
	v := &x.summary
	v.Regions++
	v.Bytes += n
	v.Escapes += uint32(x.escapes)
	if x.lossy {
		v.Unsupported++
		complete = false
	}
	if !complete {
		v.Partial++
		v.Status |= SyntaxPartial
	}
	if !x.active {
		if x.first.key == 0 {
			return
		}
		// Explicit JSON also diagnoses an isolated scalar. Keywords
		// and incomplete input can carry status or alternatives.
		mask := x.child.opts.Languages
		if complete && mask != SyntaxJSON &&
			(mask&SyntaxSQL == 0 || lookupKeyword(x.first.folded()).sql == 0) &&
			(mask&SyntaxJavaScript == 0 || lookupKeyword(x.first.key).js == jsName) {
			v.Tokens++
			return
		}
		x.activate()
	}
	p := x.child.finish(&x.child.lex, uint64(n), !complete)
	// The child shares the parent's bounded token supply and never
	// observes a token outside the container.
	v.Tokens += uint32(p.Tokens)
	v.Status |= p.Status
	v.Depth = max(v.Depth, p.Depth)
	hit := x.supported(p)
	alt := p.Alternatives | (p.Languages &^ hit)
	if alt != 0 {
		v.Status |= SyntaxAmbiguous
	}
	if !complete || p.Status.Incomplete() {
		alt |= hit
		hit = 0
	}
	v.Languages |= hit
	v.Alternatives = (v.Alternatives | alt) &^ v.Languages
	if hit == 0 {
		return
	}
	v.Matched++
	v.Carriers |= 1 << kind
	rel := p.Roles[RoleExpression] + p.Roles[RoleClause] + p.Roles[RolePair] + p.Roles[RoleDeclaration] + p.Roles[RoleElement]
	calls, statements := p.Roles[RoleCall], p.Roles[RoleStatement]
	v.Relations += rel
	v.Calls += calls
	v.Statements += statements
	i := min(v.Retained, MaxInnerEvidence-1)
	v.Evidence[i] = InnerSpan{From: x.start, To: end, Kind: kind, Languages: hit, Alternatives: alt,
		Status: p.Status, Depth: p.Depth, Tokens: p.Tokens, Escapes: x.escapes, Relations: rel, Calls: calls, Statements: statements}
	v.Retained = min(v.Retained+1, MaxInnerEvidence)
}

func (x *innerState) finish(s *SyntaxState) {
	if x.kind == InnerXMLText && x.xmlEnd != 0 {
		x.closeXML(s)
	}
	if x.kind == 0 && s.markup.mode == markCDATA {
		x.begin(InnerCDATA, s.markup.last)
	}
	if x.kind == InnerCodeFence {
		if !s.cut() && x.fence.count >= x.fence.width {
			x.close(x.fence.line, true)
		} else {
			x.flushMarks()
		}
	}
	x.fence = innerFence{line: s.out.Processed}
	if x.kind == InnerCodeText || x.kind == InnerXMLText || x.kind == InnerXMLAttribute {
		x.flushReference()
	}
	if x.kind == InnerCDATA {
		for x.brackets > 0 {
			from := x.bracketEnd - uint32(x.brackets)
			x.push(syntaxToken{key: ']', from: from, to: from + 1})
			x.brackets--
		}
	}
	x.close(s.out.Processed, false)
	if s.cut() {
		x.summary.Status |= s.out.Status&(SyntaxTruncated|SyntaxTokenLimit|SyntaxByteLimit) | SyntaxPartial
	}
}
