package ragel

import "errors"

// RequestRecordSpec extends the physical record cursor for request-log
// excerpts. Extra is a fallback vocabulary for undeclared field names.
// Inline accepts fields immediately after one of the equal-width markers.
// Path projects whole-path facts on an unversioned or versioned target,
// or on the most recent exact :path field.
type RequestRecordSpec struct {
	Records *RecordHTTPPlan
	// A non-nil Fields selects a request-only projection. Reuse the
	// record's start, header and pseudo vocabularies, replacing its
	// optional head, target and field consumers with Head, Path and Fields.
	Fields        []RecordHTTPField
	Head          *LiteralMask
	Extra, Inline *PropertyPlan
	Markers       []string
	MarkerOffset  int
	Continuation  *LiteralMask
	Path          *PathPlan
}

type RequestRecordPlan struct {
	records       *RecordHTTPPlan
	extra, inline *PropertyPlan
	markers, fold *LiteralMask
	firstHit      int
	path          *PathPlan
	pseudoPath    uint16
	selected      bool
}

func CompileRequestRecordPlan(s RequestRecordSpec) (*RequestRecordPlan, error) {
	if s.Records == nil || s.Records.strict || s.Records.headers == nil || s.Records.pseudo == nil || s.Path == nil ||
		s.MarkerOffset < 0 || (len(s.Markers) == 0) != (s.Inline == nil) || s.Inline != nil && s.Inline.keys == nil ||
		s.Extra != nil && s.Extra.keys == nil {
		return nil, errors.New("ragel: invalid request record declaration")
	}
	p := &RequestRecordPlan{records: s.Records, extra: s.Extra, inline: s.Inline, fold: s.Continuation, path: s.Path,
		pseudoPath: s.Records.pseudo.Identify([]byte("path")).ID}
	if s.Fields != nil {
		var err error
		p.records, err = CompileRecordHTTPPlan(RecordHTTPSpec{
			Start: s.Records.start, Headers: s.Records.headers, Pseudo: s.Records.pseudo,
			Head: s.Head, Fields: s.Fields,
		})
		if err != nil {
			return nil, err
		}
		p.selected = true
	} else if s.Head != nil {
		return nil, errors.New("ragel: request head requires field selection")
	}
	if len(s.Markers) > 0 {
		width := len(s.Markers[0])
		if s.MarkerOffset > startUnset-width {
			return nil, errGrammarOffset
		}
		terms := make([]LiteralBit, len(s.Markers))
		for i, m := range s.Markers {
			if len(m) != width {
				return nil, errors.New("ragel: inconsistent inline marker width")
			}
			terms[i] = LiteralBit{0, m}
		}
		var err error
		p.markers, err = CompileLiteralMask(terms)
		if err != nil {
			return nil, err
		}
		p.firstHit = s.MarkerOffset + width
	}
	return p, nil
}

// RequestRecordMode sets the ownership of the first physical line.
// RequestFields uses the first CRLF CRLF or LF LF. The request modes
// commit at the first physically empty line, even with mixed endings.
type RequestRecordMode uint8

const (
	RequestLine RequestRecordMode = iota
	RequestPseudo
	RequestFields
)

// RequestRecordFacts adds absolute, half-open offsets. Query is the
// first '?' or -1. Version is the first 'H' of a final literal " HTTP/"
// word or -1. LineEnd is right-trimmed. Fields begin at Headers in the
// supplied table, even if the capture grammar treated a versionless
// request line as a field. Path covers the target before Query.
// In a selected pseudo or fields profile First holds only physical
// offsets and termination. No HTTP/1 start grammar is active there.
type RequestRecordFacts struct {
	RecordHTTPFacts
	Path                                                     PathFacts
	TargetStart, TargetEnd, Query, Version, LineEnd, Headers int
	Inline, InteriorCR                                       bool
}

type requestRecordState struct {
	p                             *RequestRecordPlan
	mode                          RequestRecordMode
	f                             RequestRecordFacts
	path                          PathReader
	pad, beforeSpace, versionPath PathFacts
	space, word, cr               int
	inline                        nestedProperty
	inlineState, foldState        uint16
	padded, inlineActive          bool
}

func (x *requestRecordState) reset(p *RequestRecordPlan, base int, mode RequestRecordMode) {
	*x = requestRecordState{p: p, mode: mode, space: -1, word: -1, cr: -1}
	x.f.Version, x.f.Query, x.f.LineEnd = -1, -1, base
}

func (x *requestRecordState) beginTarget(pos int) {
	x.f.TargetStart, x.f.TargetEnd, x.f.Query = pos, pos, -1
	x.padded = false
	_ = x.path.Reset(x.p.path, pos)
}

// A single checkpoint before trailing whitespace handles an arbitrary
// run. The last literal space has a distinct meaning for a version suffix.
func (x *requestRecordState) target(pos int, c byte) {
	if recordHTTPSpace(c) {
		if !x.padded {
			x.pad = x.path.facts
		}
		x.padded = true
		if c == ' ' && x.mode == RequestLine {
			x.beforeSpace = x.path.facts
			x.space = pos
		}
	} else {
		x.f.TargetEnd = pos + 1
		if x.space >= 0 {
			x.word = x.space
			x.versionPath = x.beforeSpace
			x.space = -1
		}
		x.padded = false
	}
	if x.f.Query < 0 {
		if c == '?' {
			x.f.Query = pos
		} else {
			x.path.put(c, nil)
		}
	}
}

// A captured target can have different separators from the request
// excerpt. Only an identical pre-query prefix has the same DFA state.
func (x *requestRecordState) sharedPath(m *LiteralMask, start, pos int) bool {
	return x != nil && x.mode == RequestLine && x.p.path.mask == m &&
		x.f.Query < 0 && x.f.TargetStart == start && x.path.facts.Bytes == pos-start+1
}

func (x *requestRecordState) endTarget() {
	x.f.Path = x.path.facts
	if x.padded {
		x.f.Path = x.pad
	}
}

func (x *requestRecordState) start(r *RowReader, pos int, c byte) {
	if x.mode != RequestLine {
		return
	}
	if !recordHTTPSpace(c) {
		x.f.LineEnd = pos + 1
	}
	if c == '\r' && x.cr < 0 {
		x.cr = pos
	}
	switch i := pos - r.facts.Start; {
	case i == r.facts.Primary.HeadEnd:
		x.beginTarget(pos + 1)
	case i > r.facts.Primary.HeadEnd:
		x.target(pos, c)
	}
	if x.p.markers == nil || x.f.Inline {
		return
	}
	if x.inlineActive {
		h := &x.inline
		if h.Start == pos && (c == ' ' || c == '\t') {
			h.begin(pos + 1)
		} else {
			h.put(x.p.inline, pos, c, recordHTTPSpace(c))
			if h.Delimiter >= 0 {
				x.inlineActive = h.Valid && h.ID != 0
				x.f.Inline = x.inlineActive && h.ValueEnd > h.ValueStart
			}
		}
	}
	var hit uint64
	x.inlineState, hit, _ = x.p.markers.Step(x.inlineState, c)
	if hit != 0 && pos-r.facts.Start+1 >= x.p.firstHit {
		x.inline.begin(pos + 1)
		x.inlineActive = true
	}
}

func (x *requestRecordState) endStart(r *RowReader) {
	if x.mode != RequestLine {
		return
	}
	x.endTarget()
	x.f.InteriorCR = x.cr >= 0 && x.cr < x.f.LineEnd
	if x.word >= 0 && x.word-r.facts.Start == r.facts.Mark {
		x.f.Version = x.word + 1
		x.f.TargetEnd = x.word
		x.f.Path = x.versionPath
	}
	if !x.p.selected && !r.facts.Matched {
		x.f.Headers = 1
	}
}

// Only the request profile already knows that the first physical
// line is a request. Capture mode may still need that line as a field.
func (x *requestRecordState) ownsStart() bool {
	return x != nil && x.p.selected && x.mode == RequestLine
}

func (x *requestRecordState) fieldsFirst() bool {
	return x != nil && x.p.selected && x.mode != RequestLine
}

func (x *requestRecordState) field(v *recordHTTPFieldReader, pos int, c byte) {
	h, e := &v.h, &v.out
	if pos == h.Start {
		x.foldState = 0
		e.CompactName = e.Continuation
	}
	if e.CompactName && h.Delimiter < 0 && !recordHTTPSpace(c) && (c == '_' || pos == h.NameStart && !isAlphaASCII(c)) {
		e.CompactName = false
	}
	if e.Continuation && !e.FoldContent && !recordHTTPSpace(c) {
		e.FoldFirst, e.FoldContent = c, true
	}
	if e.Continuation && x.p.fold != nil && !e.FoldHit {
		var lo, hi uint64
		x.foldState, lo, hi = x.p.fold.Step(x.foldState, c)
		e.FoldHit = lo|hi != 0
	}
	if h.Delimiter == pos && h.ID == 0 && x.p.extra != nil {
		if n := h.NameEnd - h.NameStart; n > 0 && n <= len(h.name) {
			e.ExtraID = x.p.extra.Identify(h.name[:n]).ID
		}
	}
	if x.mode != RequestPseudo || h.Delimiter != h.Start || pos == h.Start {
		return
	}
	p := &v.pseudo
	if p.Delimiter < 0 {
		return
	}
	if p.Delimiter == pos {
		e.PseudoExact = p.Valid
		e.PseudoStart = pos + 1
		return
	}
	if e.PseudoStart == pos {
		if recordHTTPSpace(c) {
			e.PseudoStart++
			return
		}
		if e.PseudoExact && e.PseudoID != 0 && e.PseudoID == x.p.pseudoPath {
			x.beginTarget(pos)
		}
	}
	if e.PseudoExact && e.PseudoID != 0 && e.PseudoID == x.p.pseudoPath {
		x.target(pos, c)
	}
}

// RequestRecordReader keeps only projection state. It borrows caller
// tables with the same lifetime and hard limits as RecordHTTPReader.
type RequestRecordReader struct {
	reader RecordHTTPReader
	state  requestRecordState
}

func (r *RequestRecordReader) Reset(p *RequestRecordPlan, base int, mode RequestRecordMode, lines []RecordHTTPLine, members []RecordHTTPMember) error {
	if p == nil || mode > RequestFields {
		return errGrammarLifecycle
	}
	if err := r.reader.Reset(p.records, base, false, lines, members); err != nil {
		return err
	}
	r.state.reset(p, base, mode)
	return nil
}

func (r *RequestRecordReader) Done() bool            { return r.reader.Done() }
func (r *RequestRecordReader) Status() GrammarStatus { return r.reader.Status() }
func (r *RequestRecordReader) Feed(src []byte, final bool) (int, error) {
	out := r.reader.out
	out.request = &r.state
	return r.reader.feed(src, final, &out)
}
func (r *RequestRecordReader) Facts() RequestRecordFacts {
	f := r.state.f
	f.RecordHTTPFacts = r.reader.Facts()
	f.Headers = min(f.Headers, f.Lines)
	return f
}

func (p *RequestRecordPlan) Read(src []byte, mode RequestRecordMode, lines []RecordHTTPLine, members []RecordHTTPMember) RequestRecordFacts {
	if p == nil || mode > RequestFields {
		return RequestRecordFacts{RecordHTTPFacts: RecordHTTPFacts{Status: Invalid}, Query: -1, Version: -1}
	}
	var r RecordHTTPReader
	var x requestRecordState
	x.reset(p, 0, mode)
	_ = r.Reset(p.records, 0, false, nil, nil)
	out := recordTables{lines: lines, members: members, request: &x}
	_, _ = r.feed(src, true, &out)
	x.f.RecordHTTPFacts = r.f
	x.f.Headers = min(x.f.Headers, x.f.Lines)
	return x.f
}

// Field consumes a single isolated physical field without splitting
// another record. It uses the same continuation and compact-name rules.
func (p *RequestRecordPlan) Field(src []byte) RecordHTTPLine {
	x := requestRecordState{p: p, mode: RequestFields}
	r := RecordHTTPReader{p: p.records, first: true}
	out := recordTables{request: &x}
	r.field.begin(0)
	for i, c := range src {
		r.field.put(&r, &out, i, c)
		x.field(&r.field, i, c)
	}
	return r.field.finish(&r, &out, len(src), len(src), false)
}

func (p *RequestRecordPlan) Names(key []byte) (main, extra PropertyIdentity) {
	main = p.records.headers.Identify(key)
	if main.ID == 0 && p.extra != nil {
		extra = p.extra.Identify(key)
	}
	return
}
func (p *RequestRecordPlan) PseudoName(id uint16) string { return p.records.pseudo.Name(id) }
