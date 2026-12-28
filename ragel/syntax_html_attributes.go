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
	NameVocab, ValueVocab      uint16
	Language                   SyntaxLanguage
	Kind                       HTMLAttributeKind
	Depth, Quote               uint8
	AmbiguousName, Recovered   bool
	RemoteHostOK               bool
	RemoteHostRawOK            bool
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
	Seen, Count      uint16
	RootTagVocab     uint16
	RootTagEnd       uint32
	RootClosed       bool
	RootMatchedClose bool
	RootInertTail    bool
	RootLeadGapClean bool
	Spans            [MaxHTMLAttributes]HTMLAttributeSpan
}

type htmlAttributeState struct {
	out               HTMLAttributeSet
	pending           [MaxHTMLAttributes]HTMLAttributeSpan
	hostPos           [MaxHTMLAttributes]uint32
	pendingHostPos    [MaxHTMLAttributes]uint32
	current           HTMLAttributeSpan
	curHostPos        uint32
	tagNameTo         uint32
	count, recoveries uint16

	curName     [24]byte
	curNameLen  uint8
	curNameOver bool
	curNameEnd  uint32

	curVal     [24]byte
	curValLen  uint8
	curValOver bool
	curValGap  bool
	curValEnd  uint32
	hostNeedAt uint32

	rootBuf       [24]byte
	rootLen       uint8
	rootOver      bool
	rootStartSeen bool
	rootFirstAttr bool
	rootGapDirty  bool
	rootPlusCount uint8
	rootPlus      [16]uint32
	tailState     uint8
	tailCloseEnd  uint32
}

func (a *htmlAttributeState) reset() {
	// Do not clear dormant slots for every small or non-markup field.
	n := min(int(a.out.Count), MaxHTMLAttributes)
	clear(a.out.Spans[:n])
	clear(a.hostPos[:n])
	clear(a.pendingHostPos[:min(int(a.count), MaxHTMLAttributes)])
	a.out.Seen, a.out.Count = 0, 0
	a.out.RootTagVocab, a.out.RootTagEnd = 0, 0
	a.out.RootClosed, a.out.RootMatchedClose = false, false
	a.out.RootInertTail, a.out.RootLeadGapClean = false, false
	a.count = 0
	a.curNameLen, a.curNameOver, a.curNameEnd = 0, false, 0
	a.curValLen, a.curValOver, a.curValGap, a.curValEnd = 0, false, false, 0
	a.curHostPos, a.hostNeedAt = 0, 0
	a.rootLen, a.rootOver = 0, false
	a.rootStartSeen, a.rootFirstAttr, a.rootGapDirty = false, false, false
	a.rootPlusCount, a.tailState, a.tailCloseEnd = 0, 0, 0
}

func (a *htmlAttributeState) startRootTag(s *SyntaxState, t syntaxToken) {
	if a.rootStartSeen || a.out.RootClosed || t.from != 0 && t.from != 1 {
		return
	}
	tb, ok := s.curTokenBytes(t)
	if !ok || len(tb) > len(a.rootBuf) {
		a.rootOver = true
		return
	}
	a.rootLen = uint8(copy(a.rootBuf[:], tb))
	a.rootOver = false
}

func (a *htmlAttributeState) contRootTag(s *SyntaxState, t syntaxToken) {
	if a.rootStartSeen || a.rootOver {
		return
	}
	tb, ok := s.curTokenBytes(t)
	if !ok || int(a.rootLen)+len(tb) > len(a.rootBuf) {
		a.rootOver = true
		return
	}
	a.rootLen += uint8(copy(a.rootBuf[a.rootLen:], tb))
}

func (a *htmlAttributeState) beginAttr(s *SyntaxState, t syntaxToken) {
	tb, ok := s.curTokenBytes(t)
	a.curNameEnd = t.to
	if !ok || len(tb) > len(a.curName) {
		a.curNameLen, a.curNameOver = 0, true
		return
	}
	a.curNameLen = uint8(copy(a.curName[:], tb))
	a.curNameOver = false
}

func (a *htmlAttributeState) contAttr(s *SyntaxState, t syntaxToken) {
	a.curNameEnd = t.to
	if a.curNameOver {
		return
	}
	tb, ok := s.curTokenBytes(t)
	if !ok || int(a.curNameLen)+len(tb) > len(a.curName) {
		a.curNameOver = true
		return
	}
	a.curNameLen += uint8(copy(a.curName[a.curNameLen:], tb))
}

func (a *htmlAttributeState) rootGapToken(t syntaxToken) {
	if t.key == '+' && int(a.rootPlusCount) < len(a.rootPlus) {
		a.rootPlus[a.rootPlusCount] = t.from
		a.rootPlusCount++
		return
	}
	a.rootGapDirty = true
}

func (a *htmlAttributeState) beginTag(s *SyntaxState, p *markupParser, v *MarkupSyntax) {
	a.count = 0
	a.recoveries = v.Recoveries
	a.tagNameTo = p.last
	if !a.rootStartSeen && p.from == 0 {
		a.rootStartSeen = true
		if !a.rootOver && a.rootLen > 0 && s.opts.Vocabulary != nil {
			a.out.RootTagVocab = s.opts.Vocabulary.lookupFold(a.rootBuf[:a.rootLen])
		}
	}
}

func (a *htmlAttributeState) beginValue(s *SyntaxState, p *markupParser, nameEnd uint32, from uint32) {
	a.out.Seen++
	if a.rootStartSeen && p.from == 0 && !a.rootFirstAttr {
		a.rootFirstAttr = true
	}
	var nameVocab uint16
	if !a.curNameOver && a.curNameLen > 0 && s.opts.Vocabulary != nil {
		nameVocab = s.opts.Vocabulary.lookupFold(a.curName[:a.curNameLen])
	}
	a.curValLen, a.curValOver, a.curValGap, a.curValEnd = 0, false, false, from
	a.hostNeedAt, a.curHostPos = 0, 0
	a.current = HTMLAttributeSpan{
		TagFrom: p.from, TagNameTo: a.tagNameTo,
		NameFrom: p.attrFrom, NameTo: nameEnd,
		NameVocab:     nameVocab,
		Depth:         p.depth + 1,
		AmbiguousName: p.opaque || p.attr == 0 || p.attr&lexNumber != 0,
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

func (a *htmlAttributeState) valueToken(s *SyntaxState, p *markupParser, t syntaxToken) {
	if a.hostNeedAt != 0 {
		if t.from == a.hostNeedAt {
			if fb, ok := t.firstByte(); ok && isAuthorityLeadByte(fb) {
				a.current.RemoteHostOK = true
				a.curHostPos = t.from
			}
		}
		a.hostNeedAt = 0
	}
	if t.from > a.curValEnd {
		a.curValGap = true
	}
	a.curValEnd = t.to
	if a.curValOver {
		return
	}
	tb, ok := s.curTokenBytes(t)
	if !ok || int(a.curValLen)+len(tb) > len(a.curVal) {
		a.curValOver = true
		return
	}
	a.curValLen += uint8(copy(a.curVal[a.curValLen:], tb))
	if !a.curValGap {
		if a.curValLen == 7 && matchFoldASCII(a.curVal[:7], "http://") {
			a.hostNeedAt = p.valueFrom + 7
		} else if a.curValLen == 8 && matchFoldASCII(a.curVal[:8], "https://") {
			a.hostNeedAt = p.valueFrom + 8
		}
	}
}

func (a *htmlAttributeState) endValue(s *SyntaxState, p *markupParser, end uint32) {
	x := &a.current
	x.From, x.To, x.Quote = p.valueFrom, end, p.quote
	if p.child != 0 {
		x.Language, x.ChildFrom, x.Calls = p.child, p.childFrom, p.childCalls
	}
	if !a.curValOver && !a.curValGap && a.curValLen > 0 && p.valueEnd == end && s.opts.Vocabulary != nil {
		x.ValueVocab = s.opts.Vocabulary.lookupFold(a.curVal[:a.curValLen])
	}
	retainHTMLAttribute(&a.pending, &a.pendingHostPos, a.count, x, a.curHostPos)
	a.count++
}

func retainHTMLAttribute(spans *[MaxHTMLAttributes]HTMLAttributeSpan, hosts *[MaxHTMLAttributes]uint32, n uint16, x *HTMLAttributeSpan, hostPos uint32) {
	if n < MaxHTMLAttributes {
		spans[n] = *x
		hosts[n] = hostPos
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
		copy(hosts[worst:], hosts[worst+1:])
		spans[MaxHTMLAttributes-1] = *x
		hosts[MaxHTMLAttributes-1] = hostPos
	}
}

func (a *htmlAttributeState) finishTag(p *markupParser, v *MarkupSyntax, end uint32) {
	if a.rootStartSeen && p.from == 0 && !a.out.RootClosed {
		a.out.RootClosed = true
		a.out.RootTagEnd = end
		a.out.RootInertTail = true
	}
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
		retainHTMLAttribute(&out.Spans, &a.hostPos, out.Count+j, &x, a.pendingHostPos[j])
	}
	out.Count += a.count
	a.count = 0
}

func (a *htmlAttributeState) observeTail(s *SyntaxState, t syntaxToken) {
	end := a.out.RootTagEnd
	if a.out.RootInertTail && t.key != '.' && t.key != ',' && t.key != '!' && t.key != '?' {
		a.out.RootInertTail = false
	}
	switch a.tailState {
	case 0:
		if t.key == '<' && t.from == end {
			a.tailState = 1
		} else {
			a.tailState = 5
		}
	case 1:
		if t.key == '/' && t.from == end+1 {
			a.tailState = 2
		} else {
			a.tailState = 5
		}
	case 2:
		if tb, ok := s.curTokenBytes(t); ok && !a.rootOver && a.rootLen > 0 &&
			t.from == end+2 && len(tb) == int(a.rootLen) && matchFoldBytes(tb, a.rootBuf[:a.rootLen]) {
			a.tailState = 3
			a.tailCloseEnd = t.to
		} else {
			a.tailState = 5
		}
	case 3:
		if t.key == '>' && t.from == a.tailCloseEnd {
			a.tailState = 4
			a.tailCloseEnd = t.to
		} else {
			a.tailState = 5
		}
	default:
		a.tailState = 5
	}
}

func (a *htmlAttributeState) finish(s *SyntaxState) {
	if a.out.RootClosed && a.tailState == 4 && a.tailCloseEnd == s.out.Processed {
		a.out.RootMatchedClose = true
	}
	if a.rootStartSeen {
		a.out.RootLeadGapClean = !a.rootGapDirty && a.rootPlusCount == 0
	}
	for i := 0; i < min(int(a.out.Count), MaxHTMLAttributes); i++ {
		a.out.Spans[i].RemoteHostRawOK = a.out.Spans[i].RemoteHostOK
	}
}

func (a *htmlAttributeState) resolveRaw(f *FieldSyntax) {
	if !a.rootGapDirty && a.rootPlusCount > 0 {
		ok := f != nil && f.Encoding == FieldPercent
		if ok {
			for i := 0; i < int(a.rootPlusCount); i++ {
				pos := a.rootPlus[i]
				rf, rt, rok := f.RawRange(pos, pos+1)
				if !rok || rt-rf != 1 {
					ok = false
					break
				}
			}
		}
		a.out.RootLeadGapClean = ok
	}
	if f == nil {
		return
	}
	for i := 0; i < min(int(a.out.Count), MaxHTMLAttributes); i++ {
		if a.out.Spans[i].RemoteHostOK {
			pos := a.hostPos[i]
			rf, rt, ok := f.RawRange(pos, pos+1)
			a.out.Spans[i].RemoteHostRawOK = ok && rt-rf == 1
		}
	}
}

func isAuthorityLeadByte(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b == '['
}

func matchFoldASCII(b []byte, lower string) bool {
	if len(b) != len(lower) {
		return false
	}
	for i := 0; i < len(lower); i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

func matchFoldBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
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
