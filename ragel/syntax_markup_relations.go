package ragel

// MarkupFeatures describe the opening tag and the enclosing syntax
// selected by the parser. They say nothing about execution or intent.
// A handler is a name hint. A resource is an attribute in a URL position.
// ScriptURI requires the additional scheme delimiter in that same value.
type MarkupFeatures uint16

const (
	MarkupVoid MarkupFeatures = 1 << iota
	MarkupSelfClosing
	MarkupScript
	MarkupDataScript
	MarkupStyle
	MarkupRawText
	MarkupHandler
	MarkupInlineStyle
	MarkupResource
	MarkupScriptURI
)

// MarkupElement records one completed start tag. All byte coordinates
// are half-open on a single syntax track. The opening is [From,OpenTo),
// including the name [From+1,NameTo). A matched nonempty element has
// content [OpenTo,CloseFrom) and end tag [CloseFrom,To). For an empty
// element both ends equal OpenTo. For a missing end both stay zero.
//
// Parent and Previous are one-based ordinals in MarkupRelationSet.Spans.
// Zero means no enclosing element or no completed previous sibling.
// Depth includes this element. TextRuns counts direct text only. It
// excludes raw bodies, comments and nested elements. Calls in attributes
// and raw bodies are counted separately and only for ended child views.
// Ambiguous denotes an opaque tag name. Recovered includes grammar
// recovery during the opening tag or before its matching close. Consult
// the track status separately, including for a complete local element.
type MarkupElement struct {
	From, NameTo, OpenTo, CloseFrom, To uint32
	Parent, Previous                    uint16
	Children, TextRuns                  uint16
	Attributes, Valued, Quoted          uint16
	AttributeCalls, BodyCalls           uint16
	Features                            MarkupFeatures
	Language, BodyLanguage              SyntaxLanguage
	Depth                               uint8
	Ambiguous, Recovered                bool
}

// MaxMarkupElements bounds the optional containment sample. Keeping a
// prefix in opening order makes all its back-references self-contained.
const MaxMarkupElements = 32

// MarkupText spans the first through last token of a direct text run.
// Line breaks can be tokens. Interior whitespace is retained. Parent
// is a one-based element ordinal. Character references and child tags
// can split runs in the same parent.
type MarkupText struct {
	From, To uint32
	Parent   uint16
}

const MaxMarkupTextRuns = 32

// MarkupDistance records edge lengths in bytes. Parent distances start
// at the end of the parent's opening tag. Sibling distances start at the
// preceding sibling's end. A contiguous pair contributes a zero distance.
type MarkupDistance struct {
	Sum, Squares    uint64
	Max             uint32
	Count, Adjacent uint16
}

func (d *MarkupDistance) add(n uint32) {
	d.Count++
	if n == 0 {
		d.Adjacent++
	}
	d.Max = max(d.Max, n)
	d.Sum += uint64(n)
	d.Squares += uint64(n) * uint64(n)
}

// MarkupRelationSet counts the entire observed prefix, including elements
// beyond the retained sample. Count includes void, recovered and unclosed
// elements. Complete includes void and explicit empty elements. Parent,
// Sibling and Grandchildren describe links between start tags. Siblings
// can include separate roots. RepeatedSiblings compares only nonopaque
// names under the current dialect. No optional closing tag is inferred.
// Text retains the first TextCount runs owned by sampled elements.
// TextRuns includes unsampled runs and elements.
type MarkupRelationSet struct {
	Count, Complete, Empty, Roots, Grandchildren      uint16
	Recovered, Ambiguous, RepeatedSiblings            uint16
	WithChildren, WithText, Mixed, MaxChildren        uint16
	WithValues, WithHandlers, WithStyle, WithResource uint16
	WithScriptURI, WithAttributeCalls, WithBodyCalls  uint16
	RawBodies, DataScripts, TextRuns                  uint16
	TextBytes, RawBytes                               uint32
	Parent, Sibling                                   MarkupDistance
	Spans                                             [MaxMarkupElements]MarkupElement
	Text                                              [MaxMarkupTextRuns]MarkupText
	TextCount                                         uint16
}

type markupOwner struct {
	name                            uint64
	start, end                      uint32
	id, recoveries, children, texts uint16
	opaque, recovered               bool
}

type markupRelationState struct {
	out                                             MarkupRelationSet
	level                                           [MaxSyntaxDepth + 1]markupOwner
	pending                                         MarkupElement
	recoveries, attributes, valued, quoted, scripts uint16
}

func (m *markupRelationState) reset() {
	// Every sampled span and text run has an owning element.
	if m.out.Count != 0 {
		m.out = MarkupRelationSet{}
	}
	m.level[0] = markupOwner{}
}

func (m *markupRelationState) begin(p *markupParser, v *MarkupSyntax) {
	m.pending = MarkupElement{From: p.from, NameTo: p.last, Depth: p.depth + 1, Ambiguous: p.opaque}
	m.attributes, m.valued, m.quoted = v.Attributes, v.Valued, v.Quoted
	m.scripts, m.recoveries = v.ScriptURIs, v.Recoveries
}

func (m *markupRelationState) value(p *markupParser) {
	x := &m.pending
	x.AttributeCalls += p.childCalls
	switch p.attrKind {
	case attrHandler:
		x.Features |= MarkupHandler
	case attrStyle:
		x.Features |= MarkupInlineStyle
	case attrResource:
		x.Features |= MarkupResource
	}
}

func (m *markupRelationState) open(p *markupParser, v *MarkupSyntax, end uint32) {
	x, r := &m.pending, &m.out
	x.OpenTo, x.Language = end, v.Language
	x.Attributes, x.Valued, x.Quoted = v.Attributes-m.attributes, v.Valued-m.valued, v.Quoted-m.quoted
	x.Recovered = v.Recoveries != m.recoveries
	if x.Recovered {
		r.Recovered++
	}
	if x.Ambiguous {
		r.Ambiguous++
	}
	if x.Valued != 0 {
		r.WithValues++
	}
	if x.Features&MarkupHandler != 0 {
		r.WithHandlers++
	}
	if x.Features&MarkupInlineStyle != 0 {
		r.WithStyle++
	}
	if x.Features&MarkupResource != 0 {
		r.WithResource++
	}
	if v.ScriptURIs != m.scripts {
		x.Features |= MarkupScriptURI
		r.WithScriptURI++
	}
	if x.AttributeCalls != 0 {
		r.WithAttributeCalls++
	}
	switch p.tagKind {
	case htmlVoid:
		x.Features |= MarkupVoid
	case htmlScript:
		if p.dataScript {
			x.Features |= MarkupDataScript
			r.DataScripts++
		} else {
			x.Features |= MarkupScript
		}
	case htmlStyle:
		x.Features |= MarkupStyle
	case htmlText:
		x.Features |= MarkupRawText
	}
	if p.self {
		x.Features |= MarkupSelfClosing
	}

	r.Count++
	if p.depth == 0 {
		r.Roots++
	} else {
		parent := &m.level[p.depth-1]
		x.Parent = parent.id
		r.Parent.add(p.from - parent.start)
		if p.depth > 1 {
			r.Grandchildren++
		}
		parent.children++
		r.MaxChildren = max(r.MaxChildren, parent.children)
		if parent.children == 1 {
			r.WithChildren++
			if parent.texts != 0 {
				r.Mixed++
			}
		}
		if parent.id <= MaxMarkupElements {
			r.Spans[parent.id-1].Children++
		}
	}
	owner := &m.level[p.depth]
	if owner.end != 0 {
		x.Previous = owner.id
		r.Sibling.add(p.from - owner.end)
		if !p.opaque && !owner.opaque && owner.name == p.tag {
			r.RepeatedSiblings++
		}
	}
	*owner = markupOwner{id: r.Count, name: p.tag, start: end, opaque: p.opaque, recoveries: v.Recoveries, recovered: x.Recovered}
	if p.self || p.tagKind == htmlVoid {
		r.Empty++
		r.Complete++
		x.CloseFrom, x.To, owner.end = end, end, end
	} else if p.depth < MaxSyntaxDepth {
		// A different parent invalidates the previous sibling chain.
		m.level[p.depth+1] = markupOwner{}
	}
	if r.Count <= MaxMarkupElements {
		r.Spans[r.Count-1] = *x
	}
}

func (m *markupRelationState) text(depth uint8, from, to uint32) {
	r, parent := &m.out, &m.level[depth-1]
	r.TextRuns++
	r.TextBytes += to - from
	parent.texts++
	if parent.texts == 1 {
		r.WithText++
		if parent.children != 0 {
			r.Mixed++
		}
	}
	if parent.id <= MaxMarkupElements {
		r.Spans[parent.id-1].TextRuns++
		if r.TextCount < MaxMarkupTextRuns {
			r.Text[r.TextCount] = MarkupText{From: from, To: to, Parent: parent.id}
			r.TextCount++
		}
	}
}

func (m *markupRelationState) rawBody(p *markupParser, end uint32) {
	r, parent := &m.out, &m.level[p.depth-1]
	r.RawBodies++
	r.RawBytes += end - p.childFrom
	if p.childCalls != 0 {
		r.WithBodyCalls++
	}
	if parent.id <= MaxMarkupElements {
		x := &r.Spans[parent.id-1]
		x.BodyLanguage, x.BodyCalls = p.child, p.childCalls
	}
}

func (m *markupRelationState) close(p *markupParser, v *MarkupSyntax, end uint32) {
	r, owner := &m.out, &m.level[p.depth]
	r.Complete++
	owner.end = end
	if !owner.recovered && owner.recoveries != v.Recoveries {
		r.Recovered++
		owner.recovered = true
	}
	if owner.id <= MaxMarkupElements {
		x := &r.Spans[owner.id-1]
		x.CloseFrom, x.To = p.from, end
		x.Recovered = owner.recovered
	}
}

// MarkupRelations borrows the single-track observation until Reset.
// Disabled observations and unfinished streams return nil.
func (s *SyntaxState) MarkupRelations() *MarkupRelationSet {
	if s == nil || !s.done || !s.opts.MarkupRelations || s.markupRelations == nil {
		return nil
	}
	return &s.markupRelations.out
}

// MarkupRelations uses the same coordinates and lifetime as TrackSyntax.
func (sc *Scratch) MarkupRelations(track TrackKind) *MarkupRelationSet {
	if sc.TrackSyntax(track) == nil {
		return nil
	}
	return sc.trackPtr(track).grammar.MarkupRelations()
}

// FieldMarkupRelations uses the coordinates of the declared field view.
func (s *SyntaxState) FieldMarkupRelations() *MarkupRelationSet {
	f := s.FieldSyntax()
	if f == nil || f.Summary == nil {
		return nil
	}
	if f.Summary == &s.out {
		return s.MarkupRelations()
	}
	return s.fieldTarget().MarkupRelations()
}

// FieldMarkupRelations borrows the declared field observation until reset.
func (sc *Scratch) FieldMarkupRelations() *MarkupRelationSet {
	if sc.FieldSyntax() == nil {
		return nil
	}
	return sc.rawTrack.grammar.FieldMarkupRelations()
}
