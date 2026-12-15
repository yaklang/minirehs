package ragel

// HTMLAttributeKind describes the local grammar of a valued attribute.
// Handler is a candidate based on the name. ScriptURI requires the
// resource scheme and colon observed by the markup parser. Neither
// implies the browser executes anything.
type HTMLAttributeKind uint8

const (
	HTMLAttributeOther HTMLAttributeKind = iota
	HTMLAttributeHandler
	HTMLAttributeStyle
	HTMLAttributeResource
	HTMLAttributeType
	HTMLAttributeScriptURI
)

// HTMLAttributeSpan links one attribute to its start tag. All offsets are
// half-open in a single syntax track. TagFrom points to '<', NameFrom
// starts the attribute name. From and To exclude any surrounding quotes.
// Depth starts at 1. Language and ChildFrom are zero if no child parser
// ran. A script URI child starts after its colon. FirstCall is the first
// completed child invocation, which may be nested. Calls counts all
// completed invocations in this value, including CSS functions.
//
// AmbiguousName marks a compound or hashed name. Recovered marks local
// recovery within the opening tag. Neither flag certifies document or
// language validity. Check the track and child statuses independently.
// Character references are retained exactly as spelled in this track.
type HTMLAttributeSpan struct {
	TagFrom, TagNameTo, TagTo  uint32
	NameFrom, NameTo, From, To uint32
	ChildFrom                  uint32
	FirstCall                  CallSite
	Calls                      uint16
	Language                   SyntaxLanguage
	Kind                       HTMLAttributeKind
	Depth, Quote               uint8
	AmbiguousName, Recovered   bool
}

// MaxHTMLAttributes bounds the optional value sample per syntax track.
const MaxHTMLAttributes = 32

// Priority is a retention hint for local evidence, never a risk score.
// A completed child call provides a more specific coordinate than a
// name alone. A recovered start tag cannot outrank an intact peer.
func (s *HTMLAttributeSpan) Priority() uint8 {
	var rank uint8
	switch s.Kind {
	case HTMLAttributeHandler, HTMLAttributeScriptURI, HTMLAttributeStyle:
		rank = 4
	case HTMLAttributeResource:
		rank = 2
	}
	if s.Calls != 0 {
		rank += 8
	}
	if !s.Recovered {
		rank++
	}
	return rank
}

// HTMLAttributeSet counts valued attributes begun (Seen) and committed
// when a start tag ends (Count). The excess of Seen over Count belongs
// to unfinished or abandoned tags. Retain MaxHTMLAttributes spans in input
// order by Priority. On ties keep the earliest spans and the latest.
// Repeated names remain separate. Valueless attributes and closing
// tags do not contribute.
type HTMLAttributeSet struct {
	Seen, Count uint16
	Spans       [MaxHTMLAttributes]HTMLAttributeSpan
}

type htmlAttributeState struct {
	out               HTMLAttributeSet
	pending           [MaxHTMLAttributes]HTMLAttributeSpan
	current           HTMLAttributeSpan
	tagNameTo         uint32
	count, recoveries uint16
}

func (a *htmlAttributeState) reset() {
	// Do not clear dormant slots for every small or non-markup field.
	clear(a.out.Spans[:min(a.out.Count, MaxHTMLAttributes)])
	a.out.Seen, a.out.Count = 0, 0
	a.count = 0
}

func (a *htmlAttributeState) beginTag(p *markupParser, v *MarkupSyntax) {
	a.count = 0
	a.recoveries = v.Recoveries
	a.tagNameTo = p.last
}
func (a *htmlAttributeState) beginValue(p *markupParser, nameEnd uint32) {
	a.out.Seen++
	a.current = HTMLAttributeSpan{
		TagFrom: p.from, TagNameTo: a.tagNameTo,
		NameFrom: p.attrFrom, NameTo: nameEnd,
		Depth: p.depth + 1, AmbiguousName: p.opaque || p.attr == 0 || p.attr&lexNumber != 0,
	}
	switch p.attrKind {
	case attrHandler:
		a.current.Kind = HTMLAttributeHandler
	case attrResource:
		a.current.Kind = HTMLAttributeResource
	case attrStyle:
		a.current.Kind = HTMLAttributeStyle
	case attrType:
		a.current.Kind = HTMLAttributeType
	}
}

func (a *htmlAttributeState) endValue(p *markupParser, end uint32) {
	x := &a.current
	x.From, x.To, x.Quote = p.valueFrom, end, p.quote
	if p.child != 0 {
		x.Language, x.ChildFrom, x.Calls = p.child, p.childFrom, p.childCalls
	}
	retainHTMLAttribute(&a.pending, a.count, x)
	a.count++
}

func retainHTMLAttribute(spans *[MaxHTMLAttributes]HTMLAttributeSpan, n uint16, x *HTMLAttributeSpan) {
	if n < MaxHTMLAttributes {
		spans[n] = *x
		return
	}
	// The least informative entry is also the most recent on ties.
	// Only overflowing tags or documents take this bounded slow path.
	worst, low := -1, x.Priority()
	for i := range spans {
		if v := spans[i].Priority(); v <= low {
			worst, low = i, v
		}
	}
	if worst >= 0 {
		copy(spans[worst:], spans[worst+1:])
		spans[MaxHTMLAttributes-1] = *x
	}
}

func (a *htmlAttributeState) finishTag(v *MarkupSyntax, end uint32) {
	if a.count == 0 {
		return
	}
	out := &a.out
	// Commit at the tag boundary. An abandoned tag cannot evict a
	// previously committed span, even when the output is already full.
	for j := uint16(0); j < min(a.count, MaxHTMLAttributes); j++ {
		x := a.pending[j]
		x.TagTo = end
		x.Recovered = v.Recoveries != a.recoveries
		retainHTMLAttribute(&out.Spans, out.Count+j, &x)
	}
	out.Count += a.count
	a.count = 0
}

// HTMLAttributes borrows the committed value ranges until Reset.
// Before Finish or with the observer disabled it returns nil.
func (s *SyntaxState) HTMLAttributes() *HTMLAttributeSet {
	if s == nil || !s.done || !s.opts.HTMLAttributes || s.htmlAttributes == nil {
		return nil
	}
	return &s.htmlAttributes.out
}

// HTMLAttributes has the coordinates and lifetime of TrackSyntax.
func (sc *Scratch) HTMLAttributes(track TrackKind) *HTMLAttributeSet {
	if sc.TrackSyntax(track) == nil {
		return nil
	}
	return sc.trackPtr(track).grammar.HTMLAttributes()
}

// FieldHTMLAttributes returns field-decoded coordinates. FieldSyntax.RawRange
// can project them to the original field.
func (s *SyntaxState) FieldHTMLAttributes() *HTMLAttributeSet {
	f := s.FieldSyntax()
	if f == nil || f.Summary == nil {
		return nil
	}
	if f.Summary == &s.out {
		return s.HTMLAttributes()
	}
	return s.fieldTarget().HTMLAttributes()
}

// FieldHTMLAttributes borrows the valued attributes in FieldSyntax.
func (sc *Scratch) FieldHTMLAttributes() *HTMLAttributeSet {
	if sc.FieldSyntax() == nil {
		return nil
	}
	return sc.rawTrack.grammar.FieldHTMLAttributes()
}
