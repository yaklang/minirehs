package ragel

// XMLContentSpan locates a nonempty direct text leaf or a CDATA section
// in its enclosing element. Ranges are half-open. TagFrom points at
// the opening '<', NameTo ends its name and Depth starts at 1.
// Character references keep their original spelling. CDATA delimiters
// are excluded. AmbiguousName marks a compound or hashed name for which
// the bounded parser cannot guarantee exact name identity.
type XMLContentSpan struct {
	TagFrom, NameTo, From, To uint32
	Kind                      InnerKind
	Depth                     uint8
	AmbiguousName             bool
}

// XMLContentSet counts observed ranges and retains the first three
// and latest one. An element with nested markup or a comment does not
// contribute one combined text field. A closed CDATA section can still
// have an unfinished ancestor. Consult the track's Markup.Status and
// Status for recovery and budget limits. No entities are resolved.
type XMLContentSet struct {
	Count uint16
	Spans [MaxInnerEvidence]XMLContentSpan
}

type xmlContentFrame struct {
	nameEnd          uint32
	recoveries       uint16
	mixed, ambiguous bool
}

type xmlContentState struct {
	out    XMLContentSet
	frames [MaxSyntaxDepth]xmlContentFrame
	cdata  bool
}

func (x *xmlContentState) record(s *SyntaxState, level uint8, kind InnerKind, start, end uint32) {
	f, elem := &x.frames[level], &s.elements[level]
	if f.recoveries != s.out.Markup.Recoveries || f.nameEnd <= elem.from+1 || f.nameEnd >= elem.body ||
		elem.body > start || end < start {
		return
	}
	v := &x.out
	v.Spans[min(v.Count, MaxInnerEvidence-1)] = XMLContentSpan{
		TagFrom: elem.from, NameTo: f.nameEnd, From: start, To: end, Kind: kind, Depth: level + 1, AmbiguousName: f.ambiguous,
	}
	v.Count++
}

// XMLContent borrows ranges for an explicit XML track until Reset.
// It returns nil before Finish or when collection was not enabled.
func (s *SyntaxState) XMLContent() *XMLContentSet {
	if s == nil || !s.done || !s.opts.XMLContent || s.xmlContent == nil {
		return nil
	}
	return &s.xmlContent.out
}

// XMLContent has the coordinates and lifetime of TrackSyntax.
func (sc *Scratch) XMLContent(track TrackKind) *XMLContentSet {
	if sc.TrackSyntax(track) == nil {
		return nil
	}
	return sc.trackPtr(track).grammar.XMLContent()
}

// FieldXMLContent uses FieldSyntax coordinates. Use FieldSyntax.RawRange
// to map them back to the original field.
func (s *SyntaxState) FieldXMLContent() *XMLContentSet {
	f := s.FieldSyntax()
	if f == nil || f.Summary == nil {
		return nil
	}
	if f.Summary == &s.out {
		return s.XMLContent()
	}
	return s.fieldTarget().XMLContent()
}

// FieldXMLContent borrows the XML content ranges for FieldSyntax.
func (sc *Scratch) FieldXMLContent() *XMLContentSet {
	if sc.FieldSyntax() == nil {
		return nil
	}
	return sc.rawTrack.grammar.FieldXMLContent()
}
