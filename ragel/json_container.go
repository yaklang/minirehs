package ragel

import (
	"encoding/binary"
	"errors"
)

// JSONRecords controls recognition of a second root. JSONTextLines also
// emits intervening plain text until a line boundary or an object opener.
type JSONRecords uint8

const (
	JSONSingle JSONRecords = iota
	JSONLines
	JSONTextLines
	JSONContainers
	// JSONQuotedRecord is an embedded document whose string delimiters
	// are backslash-quote pairs on the enclosing wire. Its only space
	// is ASCII space. Other escapes belong to the enclosing decoder.
	JSONQuotedRecord
)

// JSONContainerSpec binds the lexical projections to the container grammar.
// Keys and Strings default to plain JSON strings. MaxKeyBytes and
// MaxStringBytes bound optional decoded copies (0 disables, maximum 256).
// They are independent of name matching and of the decimal projection.
// Limits bound nesting (default 32, maximum 128), delivered events and
// total copied bytes (defaults 65536 and 128 KiB). No input is retained.
type JSONContainerSpec struct {
	// TokenSpelling consumes the raw interior of each key and string,
	// and the exact bytes of each scalar. Escapes are not folded into
	// this view. Keys can be resolved after the closing quote.
	TokenSpelling *SpellingPlan
	// KeySpelling subscribes only at member-name positions. It is
	// mutually exclusive with TokenSpelling. Only a colon commits a
	// candidate. A misplaced colon after a value cannot reclassify
	// bytes that were never subscribed as a key.
	KeySpelling                 *SpellingPlan
	Keys, Strings               *JSONStringPlan
	Scalars                     *JSONScalarPlan
	Limits                      GrammarLimits
	Records                     JSONRecords
	MaxKeyBytes, MaxStringBytes int
	// SingleQuotes permits literal, unescaped single-quoted tokens.
	// BareKeys permits ASCII identifiers in object key position only.
	SingleQuotes, BareKeys bool
	// Loose keeps unvalidated scalar runs inside collections and ignores
	// unrecognized bytes. It is for dissection, never for validation.
	Loose bool
	// BoundariesOnly omits the raw string alphabet for values.
	BoundariesOnly bool
	// TextMarks records raw and escaped control spelling independently
	// of RawTags, including when BoundariesOnly is set.
	TextMarks bool
	// Paths projects a 64-bit FNV-1a route from raw member names and
	// opening delimiters. A route is a grouping hint, not key identity.
	Paths bool
	// CheckDelimiters retains a mismatched closing token in a
	// structurally ordered prefix. See CloseMismatch.
	CheckDelimiters bool
	// RecoverKeys additionally accepts byte escapes (backslash-xHH)
	// and omits the backslash of unknown escapes in the bounded key
	// copy. Such input still reports Invalid. A clipped transformed key
	// is classified on its materialized prefix, never for identity.
	// This dissection dialect cannot supply a strict grammar lane.
	RecoverKeys bool
	// FoldedKeySeed requests a running FNV-1a hash of lower-case keys.
	// Zero disables it. The hash is for sketching, never identity.
	FoldedKeySeed uint64
	// Components optionally runs a field grammar on raw token interiors.
	// A ProjectJSON trigger shares the string decoder. Only a key's
	// exported facts can reach its direct value, never a sibling.
	Components *JSONComponents
}

// JSONComponents selects a field role before the first content byte.
// Invalid order cannot change the role of an already consumed field.
type JSONComponents struct {
	Plan                          *GrammarPlan
	Key, String, Scalar, Fragment Role
}

const (
	maxJSONDepth = 128
	maxJSONCopy  = 256
)

// JSONContainerPlan is immutable and safe to share between readers.
type JSONContainerPlan struct {
	spec                   JSONContainerSpec
	components             JSONComponents
	borrowQuotes           bool
	quotedKey, quotedValue *ASCIIClassifier
	native                 *jsonPlanNative
}

func CompileJSONContainer(s JSONContainerSpec) (*JSONContainerPlan, error) {
	if s.KeySpelling != nil && (s.TokenSpelling != nil || s.Records == JSONQuotedRecord) {
		return nil, errors.New("ragel: invalid JSON key spelling subscription")
	}
	if s.TokenSpelling != nil && s.Records == JSONQuotedRecord || s.Records > JSONQuotedRecord || s.Limits.Depth < 0 || s.Limits.Depth > maxJSONDepth ||
		s.Limits.Events < 0 || s.Limits.DerivedBytes < 0 ||
		s.MaxKeyBytes < 0 || s.MaxKeyBytes > maxJSONCopy || s.MaxStringBytes < 0 || s.MaxStringBytes > maxJSONCopy {
		return nil, errors.New("ragel: unsupported JSON container limits or framing")
	}
	if s.CheckDelimiters && (s.Loose || s.Records == JSONQuotedRecord) {
		return nil, errors.New("ragel: JSON closing projection requires standard token boundaries")
	}
	if s.RecoverKeys && (s.Components != nil || s.MaxKeyBytes == 0) {
		return nil, errors.New("ragel: JSON key recovery requires an isolated bounded key copy")
	}
	if s.Records == JSONQuotedRecord && (s.SingleQuotes || s.BareKeys || s.Loose) {
		return nil, errors.New("ragel: ambiguous quoted JSON dialect")
	}
	if s.Limits.Depth == 0 {
		s.Limits.Depth = 32
	}
	if s.Limits.Events == 0 {
		s.Limits.Events = 65536
	}
	if s.Limits.DerivedBytes == 0 {
		s.Limits.DerivedBytes = 128 << 10
	}
	// A named string production may depend on raw tags even when
	// value boundaries alone were requested. Decide eligibility once,
	// before supplying default empty text plans.
	borrow := s.TokenSpelling == nil && s.KeySpelling == nil && s.BoundariesOnly && !s.TextMarks && !s.Paths && !s.Loose &&
		!s.SingleQuotes && !s.BareKeys && s.Records == JSONSingle && s.FoldedKeySeed == 0 &&
		s.Components == nil && s.Keys == nil && s.Strings == nil &&
		s.MaxStringBytes == 0 && s.MaxKeyBytes == 0
	if s.Scalars == nil {
		s.Scalars, _ = CompileJSONScalars(JSONScalarSpec{})
	}
	if s.Strings == nil {
		s.Strings = new(JSONStringPlan)
	}
	if s.Keys == nil {
		s.Keys = s.Strings
	}
	var fields JSONComponents
	if s.Components != nil {
		fields = *s.Components
		s.Components = nil
		if fields.Plan == nil || s.Loose {
			return nil, errors.New("ragel: JSON field projections require a grammar and strict framing")
		}
	}
	p := &JSONContainerPlan{spec: s, components: fields, borrowQuotes: borrow}
	p.rebuildNative()
	return p, nil
}

type JSONEventKind uint8

const (
	JSONOpen JSONEventKind = iota + 1
	JSONClose
	JSONKey
	JSONStringValue
	JSONScalarValue
	JSONColon
	JSONComma
	JSONFragment
	JSONText
	// JSONPrefix is an optional handoff in the contiguous cursor only.
	JSONPrefix
)

// JSONSpan is an absolute half-open raw content span excluding delimiters.
// The zero span denotes an absent member. Even an empty quoted key has a
// positive Start because the opening delimiter precedes its content.
type JSONSpan struct{ Start, End int }

// JSONEvent describes one token. Start and End include delimiters. Depth
// is the nesting before this token. Scope is the innermost opening offset
// (-1 outside the retained stack). Member owns the immediate assignment,
// while Name can inherit an enclosing array's member name. Path on an
// opening token includes that token. First is the initial wire byte.
// RecordBreak marks the first token of a newly separated record.
// Status is local. Use Summary for sticky message errors and EOF.
type JSONEvent struct {
	Start, End, Depth, Scope int
	Member, Name             JSONSpan
	Path                     uint64
	Kind                     JSONEventKind
	First                    byte
	Status                   GrammarStatus
	Array, RecordBreak       bool
}

// JSONSummary distinguishes an invalid production from a loss of framing.
// A decimal or decoded copy can overflow without invalidating the syntax.
// Broken means missing/mismatched boundaries or exhausted nesting.
// SyntaxError records lexical and ordering errors. Complete applies to
// strict framing only and becomes true only after final input. Fields
// counts committed keys, string values, scalars and recovery runs. Events
// also counts delimiters. DerivedBytes charges the bounded decoded view
// even when a cursor defers copying it until Decoded is called.
type JSONSummary struct {
	GrammarStats
	Status                        GrammarStatus
	Depth                         int
	SyntaxError, Broken, Complete bool
}

type jsonFrame struct {
	at        int
	arrayName JSONSpan
	path      uint64
	open      byte
}

type jsonPhase uint8

const (
	jsonBetween jsonPhase = iota
	jsonStringBody
	jsonDecide
	jsonBare
	jsonSingleBody
	jsonPrimitive
	jsonLooseRun
	jsonBrokenRun
	jsonTextRun
	jsonQuotedBegin
	jsonQuotedBody
	jsonQuotedEnd
)

type jsonContainerState struct {
	token                                    tokenSpelling
	delimiters                               jsonDelimiters
	p                                        *JSONContainerPlan
	pos, start                               int
	summary                                  JSONSummary
	phase                                    jsonPhase
	state                                    JSONState
	member                                   JSONSpan
	root, memberHash                         uint64
	expect, newline, split, recovering, done bool
	event                                    JSONEvent
	str                                      JSONStringReader
	num                                      JSONScalarReader
	lex                                      *GrammarStream
	data                                     []byte
	key, copied, deferredCopy                bool
	capacity, pendingUTF                     int
	plainUTF                                 uint32
	quotedState                              uint16
	quotedReady                              bool
}

// JSONContainerReader owns one document. The scratch is fixed-size.
// Reset invalidates all borrowed projections without keeping old input.
type JSONContainerReader struct {
	jsonContainerState
	frames   [maxJSONDepth]jsonFrame
	buf      [maxJSONCopy]byte
	spelling JSONSpelling
}

// Reset starts at the supplied message offset. With a component plan,
// use ResetFields and supply separate scratch for the field grammar.
func (r *JSONContainerReader) Reset(p *JSONContainerPlan, start int) error {
	return r.ResetFields(p, start, nil, nil)
}

// ResetFields also clears the caller-owned field scratch and its exports.
func (r *JSONContainerReader) ResetFields(p *JSONContainerPlan, start int, scratch *GrammarStream, observe func(GrammarEvent)) error {
	if p == nil || (p.components.Plan != nil) != (scratch != nil) {
		return errGrammarLifecycle
	}
	if start < 0 {
		return errGrammarOffset
	}
	r.jsonContainerState = jsonContainerState{p: p, start: start, pos: start, lex: scratch}
	r.spelling.Exact = ""
	r.delimiters.active = p.spec.CheckDelimiters
	if scratch != nil {
		scratch.Reset(p.components.Plan, observe)
	}
	return nil
}

// SetParent provides a route seed before any input. It has no effect
// unless Paths was requested.
func (r *JSONContainerReader) SetParent(seed uint64) error {
	if r.p == nil || r.pos != r.start || r.done {
		return errGrammarLifecycle
	}
	r.root = seed
	return nil
}

// Text, Spelling, Scalar, Field and Decoded describe the last respective
// token until the next Next or Reset. Decoded contains only the bytes
// actually copied. On Overflow it is a prefix, never a complete identity.
func (r *JSONContainerReader) Text() JSONString { return r.str.facts }

// KeyView reports whether key projections were activated and whether
// the bounded copy contains a transformation. A zero FoldedHash is
// meaningful only if HashKnown is set.
type JSONKeyView struct {
	FoldedHash                 uint64
	Active, Changed, HashKnown bool
	// QuoteEscapesOnly means there was at least one escape and all
	// escapes were backslash-quote delimiters. It is a spelling fact,
	// not a claim that the decoded name is a complete document.
	QuoteEscapesOnly bool
}

func (r *JSONContainerReader) KeyView() JSONKeyView {
	if !r.key {
		return JSONKeyView{}
	}
	k := r.str.key
	f := &r.str.facts
	return JSONKeyView{
		FoldedHash: k.hash, Active: true, Changed: k.changed, HashKnown: k.hashing && !k.invalid && k.n == 0,
		QuoteEscapesOnly: f.Simple && !k.otherEscape && f.UnicodeUnits == 0 && f.Status&Invalid == 0,
	}
}

// TokenSpelling returns observations of the last committed token only.
// Skipping a delegated prefix invalidates the result for that token.
func (r *JSONContainerReader) TokenSpelling() SpellingFacts {
	if !r.token.ready || r.token.plan == nil {
		return SpellingFacts{}
	}
	return r.token.state.finish(r.token.plan)
}

func (r *JSONContainerReader) Scalar() JSONScalar { return r.num.token }
func (r *JSONContainerReader) Spelling() JSONSpelling {
	if r.str.plan == nil || r.str.plan.mapping == nil {
		return JSONSpelling{}
	}
	// The inline buffer is reused. Keep the returned value independent
	// of previous tokens, including when compared as a whole struct.
	v := r.spelling
	// A chunked reader may have buffered a provisional prefix before
	// discovering that the spelling is unavailable. A cursor can skip it.
	if !v.Available {
		v.n = 0
	}
	clear(v.data[v.n:])
	return v
}
func (r *JSONContainerReader) Field() FieldFacts {
	if r.lex == nil || r.lex.active {
		return FieldFacts{}
	}
	return r.lex.field.FieldFacts
}
func (r *JSONContainerReader) Decoded() []byte {
	if !r.copied {
		return nil
	}
	n := min(r.capacity, r.str.facts.Bytes)
	if r.deferredCopy {
		r.deferredCopy = false
		if start := r.str.facts.Start; n > 0 && start >= 0 && start+n <= len(r.data) {
			copy(r.buf[:n], r.data[start:start+n])
		}
	}
	return r.buf[:n:n]
}

func (r *JSONContainerReader) Status() GrammarStatus {
	st := r.summary.Status
	if r.done || r.p == nil {
		return st
	}
	st |= Partial
	if r.phase != jsonBetween || r.summary.Depth != 0 || r.member.Start != 0 {
		st |= Pending
	}
	switch r.phase {
	case jsonStringBody, jsonSingleBody, jsonBare, jsonDecide, jsonQuotedBody, jsonQuotedEnd:
		st |= r.str.facts.Status
	case jsonPrimitive:
		st |= r.num.token.Status
	}
	return st
}

// Faults reports sticky syntax and framing failures without materializing
// the full message summary. Both can change as the remaining bytes arrive.
func (r *JSONContainerReader) Faults() (syntaxError, broken bool) {
	return r.summary.SyntaxError, r.summary.Broken
}

func (r *JSONContainerReader) Summary() JSONSummary {
	v := r.summary
	v.Status, v.RawBytes = r.Status(), r.pos-r.start
	return v
}

// Next yields at most one token. Re-submit only the unconsumed suffix,
// including when used is zero and ok is true (a pending role or number).
// Drain final input until ok is false. A nil final chunk closes pending
// tokens. Budget exhaustion suppresses further events but consumes all
// input and updates the summary. Errors leave the input unconsumed.
func (r *JSONContainerReader) Next(chunk []byte, final bool, out *JSONEvent) (used int, ok bool, err error) {
	if r.p == nil || out == nil || r.done && len(chunk) != 0 {
		r.quotedReady = false
		return 0, false, errGrammarLifecycle
	}
	if len(chunk) > int(^uint(0)>>1)-r.pos {
		r.quotedReady = false
		return 0, false, errGrammarOffset
	}
	base := r.pos
	ok = r.next(chunk, final, out, nil)
	if r.p.spec.Records == JSONQuotedRecord {
		r.quotedReady = ok && (out.Kind == JSONKey || out.Kind == JSONStringValue) && out.Status&Invalid == 0 && r.str.facts.Closed
	}
	return r.pos - base, ok, nil
}

func (r *JSONContainerReader) top() *jsonFrame {
	d := r.summary.Depth
	if d == 0 || d > r.p.spec.Limits.Depth {
		return nil
	}
	return &r.frames[d-1]
}

func (r *JSONContainerReader) begin(c byte) {
	r.token.ready = false
	e := &r.event
	// Initialize the pending event in place. The enclosing frame supplies
	// its own scope and route, even for a one-byte delimiter.
	e.Start, e.End, e.Depth = r.pos, 0, r.summary.Depth
	e.Member, e.Name = r.member, r.member
	e.Kind, e.First, e.Status = 0, c, 0
	e.RecordBreak, r.split = r.split, false
	if f := r.top(); f != nil {
		e.Scope, e.Array, e.Path = f.at, f.open == '[', f.path
		if e.Array && e.Member.Start == 0 {
			e.Name = f.arrayName
		}
	} else {
		e.Scope, e.Array, e.Path = -1, false, 0
		if e.Depth == 0 && r.p.spec.Paths {
			e.Path = r.root
		}
	}
}

func (r *JSONContainerReader) invalid() {
	r.event.Status |= Invalid
	r.summary.SyntaxError = true
}

func (r *JSONContainerReader) broken(status GrammarStatus) {
	r.summary.Broken = true
	r.event.Status |= status
}

func (r *JSONContainerReader) finish() {
	r.done = true
	s := &r.summary
	if s.Depth != 0 || r.member.Start != 0 {
		s.Broken = true
		s.Status |= Invalid
	}
	if !r.p.spec.Loose {
		if !r.state.AfterValue() {
			s.SyntaxError = true
			s.Status |= Invalid
		}
		s.Complete = !s.SyntaxError && !s.Broken && s.Status&Partial == 0
	}
}

// Keep the normal transition inline. A false result requires commitSlow
// to account for recovery or the event limit before reading another byte.
func (r *JSONContainerReader) commit(out *JSONEvent) bool {
	if r.token.plan != nil {
		switch r.event.Kind {
		case JSONKey, JSONStringValue, JSONScalarValue:
			r.token.ready = true
			if c := r.token.column; c != nil {
				c.close(r.event.Kind != JSONKey && r.summary.Events < r.p.spec.Limits.Events)
			}
		}
	}
	e, s := &r.event, &r.summary
	r.phase = jsonBetween
	if !r.recovering && e.Status == 0 && s.Events < r.p.spec.Limits.Events {
		s.Events++
		*out = *e
		return true
	}
	return false
}

func (r *JSONContainerReader) commitSlow(out *JSONEvent) bool {
	e, s := &r.event, &r.summary
	if e.Status&Invalid != 0 {
		r.recovering = true
	}
	if r.recovering && (e.Kind == JSONComma || e.Kind == JSONClose || e.Kind == JSONOpen || e.RecordBreak || e.Status&Recovered != 0) {
		e.Status |= Recovered
		s.Recoveries++
		r.recovering = false
	}
	s.Status |= e.Status
	if s.Events >= r.p.spec.Limits.Events {
		r.token.ready = false
		s.Dropped++
		s.Status |= Overflow
		return false
	}
	s.Events++
	*out = *e
	return true
}

const jsonFNVOffset uint64 = 14695981039346656037
const jsonFNVPrime uint64 = 1099511628211

func (r *JSONContainerReader) punctuation(c byte) {
	e, s := &r.event, &r.summary
	r.pos++
	e.End = r.pos
	ok := true
	switch c {
	case '{', '[':
		e.Kind = JSONOpen
		ok = r.state.Value(c)
		if e.Depth < r.p.spec.Limits.Depth {
			f := &r.frames[e.Depth]
			*f = jsonFrame{open: c, at: e.Start}
			if r.p.spec.Paths {
				h := e.Path ^ jsonFNVOffset
				if r.member.Start != 0 {
					h = r.memberHash
				}
				f.path = (h ^ uint64(c)) * jsonFNVPrime
				e.Path = f.path
			}
			if c == '[' {
				f.arrayName = e.Name
			}
		} else {
			r.broken(Overflow)
			r.delimiters.active = false
		}
		r.member = JSONSpan{}
		r.expect = c == '['
		s.Depth++
		s.MaxDepth = max(s.MaxDepth, s.Depth)
	case '}', ']':
		e.Kind = JSONClose
		ok = r.state.Close(c)
		if f := r.top(); e.Depth == 0 || f != nil && (f.open == '{') != (c == '}') || r.member.Start != 0 {
			r.broken(Invalid)
		}
		if s.Depth != 0 {
			s.Depth--
		}
		r.member, r.expect = JSONSpan{}, false
	case ':':
		e.Kind = JSONColon
		ok = r.state.Colon()
		r.expect = true
	case ',':
		e.Kind = JSONComma
		if r.member.Start != 0 {
			r.broken(Invalid)
		}
		r.member, r.expect = JSONSpan{}, e.Array
		ok = r.state.Comma(s.Depth, e.Array)
	}
	if r.delimiters.active {
		r.delimiters.punctuation(e, ok, s.MaxDepth)
	}
	if !ok && !r.p.spec.Loose {
		r.invalid()
	}
	if r.lex != nil && (c != ':' || !ok) {
		r.clearExports()
	}
}

func jsonSpace(c byte) bool     { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }
func jsonBareStart(c byte) bool { return isAlphaASCII(c) || c == '_' || c == '$' }
func jsonPrimitiveStart(c byte) bool {
	return c-'0' <= 9 || c == '-' || c == 'f' || c == 't' || c == 'n'
}

func (r *JSONContainerReader) newRoot(c byte) bool {
	if r.summary.Depth != 0 || !r.state.AfterValue() || r.p.spec.Loose {
		return false
	}
	switch r.p.spec.Records {
	case JSONLines, JSONTextLines:
		if !r.newline || c <= ' ' {
			return false
		}
		r.newline = false
		if r.p.spec.Records == JSONTextLines && c != '{' && c != '[' {
			r.phase = jsonTextRun
		}
	case JSONContainers:
		if r.summary.SyntaxError || r.summary.Broken || c != '{' && c != '[' {
			return false
		}
	default:
		return false
	}
	r.split = true
	r.member, r.expect = JSONSpan{}, false
	if r.phase != jsonTextRun {
		r.state = 0
	}
	if r.lex != nil {
		r.clearExports()
	}
	return true
}

// JSONCursor is the zero-copy complete-message adapter. Unlike a reader,
// it borrows its caller's contiguous input. It shares the token machine
// and drains the same EOF transitions as Next(chunk, true, out).
type JSONCursor struct {
	JSONContainerReader
	// ProbeContainers yields JSONPrefix before a value starting with
	// '{' or '[' inside a double-quoted string. ProbeNext requests a
	// handoff for any double-quoted value at the next token. Neither
	// applies to keys or plans with a component grammar.
	ProbeContainers, ProbeNext bool
	probing                    bool
	native                     jsonCursorNative
}

func (p *JSONContainerPlan) Read(data []byte, parent uint64) JSONCursor {
	var c JSONCursor
	if p != nil {
		p.initRead(parent, &c)
		c.data = data
	}
	return c
}

// ReadInto starts the same contiguous view as Read in caller-owned
// scratch. Reusing a cursor drops prior input and all pending state.
// The large inline buffers never need a second return-value slot.
func (p *JSONContainerPlan) ReadInto(data []byte, parent uint64, c *JSONCursor) {
	if c == nil {
		return
	}
	if p == nil {
		*c = JSONCursor{}
		return
	}
	p.initRead(parent, c)
	c.data = data
}

// Read binds the spelling to a value cursor, so temporary decoder
// buffers need not escape through the caller-owned output pointer.
func (p *JSONContainerPlan) initRead(parent uint64, c *JSONCursor) {
	var scratch *GrammarStream
	if p.components.Plan != nil {
		scratch = new(GrammarStream)
	}
	_ = c.ResetFields(p, 0, scratch, nil)
	c.root = parent
	c.ProbeNext, c.ProbeContainers, c.probing = false, false, false
	c.resetNative()
}

// Next returns a pending JSONPrefix only when requested. If the consumer
// does not claim any bytes the string proceeds normally on the next call.
// Slice borrows a committed raw span. No pending suffix or bytes from
// another cursor can enter a projection. A reader fed separate chunks
// must retain its own materialized events instead.
func (c *JSONCursor) Slice(start, end int) []byte {
	if start < 0 || end < start || end > c.pos || end > len(c.data) {
		return nil
	}
	return c.data[start:end:end]
}

func (c *JSONCursor) Next(out *JSONEvent) bool {
	if !c.ProbeNext {
		if ok, handled := c.nextNative(out); handled {
			return ok
		}
	}
	return c.nextEvent(out, 0, false)
}

func (c *JSONCursor) nextEvent(out *JSONEvent, end int, escaped bool) bool {
	if c.p == nil || out == nil || c.pos > len(c.data) {
		return false
	}
	c.invalidateNative()
	probe := jsonProbe{containers: c.ProbeContainers, any: c.ProbeNext, end: end, escaped: escaped, deferCopy: c.phase == jsonBetween}
	c.ProbeNext, c.probing = false, false
	ok := c.next(c.data[c.pos:], true, out, &probe)
	c.probing = ok && out.Kind == JSONPrefix
	return ok
}

// AdvancePrefix transfers a validated prefix to a nested consumer, e.g.
// a record carried inside the string. The caller must stop before the
// outer closing quote or any unvalidated byte, at a decoder boundary.
// The string token retains its entire raw range. Text() then describes
// only the suffix, never attributing its facts to the delegated prefix.
func (c *JSONCursor) AdvancePrefix(end int) error {
	if !c.probing || c.phase != jsonStringBody {
		return errGrammarLifecycle
	}
	if end < c.pos || end > len(c.data) {
		return errGrammarOffset
	}
	c.probing, c.deferredCopy = false, false
	if end != c.pos {
		c.token.plan = nil
		c.pos = end
		c.str.facts.Start, c.str.facts.End = end, end
		c.copied, c.capacity = false, 0
	}
	return nil
}

type jsonProbe struct {
	containers, any, escaped, deferCopy bool
	end                                 int
}

func (r *JSONContainerReader) next(b []byte, final bool, out *JSONEvent, probe *jsonProbe) bool {
	if c := r.token.column; c != nil {
		c.ready = false
	}
	base := r.pos
	for !r.done {
		i := r.pos - base
		if r.phase == jsonBetween {
			if i < len(b) && b[i] <= ' ' {
				for i < len(b) {
					if b[i] == ' ' {
						if len(b)-i >= 8 && binary.LittleEndian.Uint64(b[i:]) == 0x2020202020202020 {
							i += 8
							continue
						}
					} else if r.p.spec.Records == JSONQuotedRecord || !jsonSpace(b[i]) {
						break
					} else if b[i] == '\n' || b[i] == '\r' {
						r.newline = true
					}
					i++
				}
				r.pos = base + i
			}
			if i == len(b) {
				if final {
					r.finish()
				}
				return false
			}
			c := b[i]
			spec := &r.p.spec
			if spec.Records != JSONSingle {
				r.newRoot(c)
			}
			r.newline = false
			r.begin(c)
			if r.phase == jsonTextRun {
				r.delimiters.active = false
				r.beginField(r.p.components.Fragment, r.pos)
			} else {
				switch c {
				case '{', '[', '}', ']', ',', ':':
					r.punctuation(c)
					goto commit
				case '"':
					if spec.Records == JSONQuotedRecord {
						r.unknownByte()
						goto commit
					}
					r.pos++
					handoff := probe != nil && (probe.any || probe.containers && i+1 < len(b) && (b[i+1] == '{' || b[i+1] == '['))
					r.startString(jsonStringBody, final && !handoff && (probe == nil || probe.end == 0))
					if probe != nil && probe.end != 0 && r.borrowQuote(probe, b, base) {
						break
					}
					if handoff && !r.key && r.lex == nil && r.token.column == nil && r.summary.Events < spec.Limits.Events {
						*out = r.event
						out.Kind, out.End, out.Status = JSONPrefix, r.pos, Partial|Pending
						return true
					}
				default:
					extensions := r.summary.Depth > 0 && !r.summary.SyntaxError && !r.summary.Broken
					switch {
					case spec.Records == JSONQuotedRecord && c == '\\':
						r.pos++
						r.phase = jsonQuotedBegin
					case extensions && spec.SingleQuotes && c == '\'':
						r.pos++
						r.startString(jsonSingleBody, false)
					case extensions && spec.BareKeys && r.state.WantsKey() && jsonBareStart(c):
						r.startString(jsonBare, false)
					case (r.expect || !spec.Loose && r.state == 0) && jsonPrimitiveStart(c):
						r.phase = jsonPrimitive
						if spec.Loose {
							r.phase = jsonLooseRun
						}
						r.token.start(spec.TokenSpelling)
						r.num = JSONScalarReader{plan: spec.Scalars, token: JSONScalar{Start: r.pos, End: r.pos}}
						r.beginField(r.p.components.Scalar, r.pos)
					case spec.Records == JSONQuotedRecord:
						r.unknownByte()
						goto commit
					case spec.Loose:
						r.pos++
						continue
					default:
						r.phase = jsonBrokenRun
						if r.delimiters.active {
							r.delimiters.startFragment(r.pos, r.expect || r.state == 0, r.state == 0 && !r.event.RecordBreak)
						}
						r.invalid()
						r.beginField(r.p.components.Fragment, r.pos)
					}
				}
			}
		}
		i = r.pos - base
		switch r.phase {
		case jsonQuotedBegin:
			if i == len(b) && !final {
				return false
			}
			if i == len(b) || b[i] != '"' {
				r.unknownByte()
				goto commit
			}
			r.pos++
			i++
			r.startString(jsonQuotedBody, false)
			fallthrough
		case jsonStringBody, jsonSingleBody, jsonBare, jsonDecide, jsonQuotedBody, jsonQuotedEnd:
			if !r.continueString(b[i:], final, probe) {
				return false
			}
		case jsonPrimitive:
			r.pos += r.num.readField(b[i:], final, r.lex, r.p.spec.Records == JSONQuotedRecord, &r.token)
			if r.num.phase != scalarDone {
				return false
			}
			r.finishScalar()
		case jsonBrokenRun, jsonTextRun, jsonLooseRun:
			if !r.continueRun(b[i:], final) {
				return false
			}
		}
	commit:
		if r.commit(out) || r.commitSlow(out) {
			return true
		}
	}
	return false
}

func (r *JSONContainerReader) finishScalar() {
	e := &r.event
	e.Kind, e.End = JSONScalarValue, r.pos
	s := r.num.token.Status
	e.Status |= s
	ok := r.state.Value('v')
	if r.delimiters.active {
		r.delimiters.scalar(e, r.num.token, ok)
	}
	if !ok && !r.p.spec.Loose || s&Invalid != 0 {
		r.invalid()
	}
	r.member, r.expect = JSONSpan{}, false
	r.endField(false)
}

func (r *JSONContainerReader) continueRun(b []byte, final bool) bool {
	i := 0
	for ; i < len(b); i++ {
		c := b[i]
		if r.phase == jsonBrokenRun && jsonRecoveryByte(c) ||
			r.phase == jsonTextRun && (c == '{' || c == '\n' || c == '\r') ||
			r.phase == jsonLooseRun && (c == ',' || c == '}' || c == ']' || c <= ' ') {
			break
		}
		if r.phase == jsonLooseRun && r.token.plan != nil {
			r.token.step(c)
		}
		if r.delimiters.active && r.phase == jsonBrokenRun {
			r.delimiters.fragment(c)
		}
		if r.lex != nil {
			r.lex.acceptByte(c)
		}
	}
	r.pos += i
	if i == len(b) && !final {
		return false
	}
	r.event.End = r.pos
	switch r.phase {
	case jsonTextRun:
		r.event.Kind, r.newline = JSONText, true
	case jsonBrokenRun:
		r.event.Kind = JSONFragment
		if i < len(b) {
			r.event.Status |= Recovered
		}
	case jsonLooseRun:
		r.num.token.End = r.pos
		r.finishScalar()
		return true
	}
	r.endField(false)
	return true
}

func (r *JSONContainerReader) clearExports() {
	r.lex.prior, r.lex.uncertain = 0, 0
}

// Token framing needs no grammar scratch until a component plan is
// present. Keep component setup and export work off that common path.
func (r *JSONContainerReader) beginField(role Role, start int) {
	if c := r.token.column; c != nil {
		switch r.phase {
		case jsonLooseRun, jsonPrimitive:
			c.begin(start, 1, false)
		case jsonStringBody, jsonSingleBody, jsonBare:
			c.begin(start, 0, r.key)
		}
	}
	if r.lex != nil {
		r.beginComponent(role, start)
	}
}

func (r *JSONContainerReader) beginComponent(role Role, start int) {
	if r.state != ':' || r.member.Start == 0 {
		r.clearExports()
	}
	// The container owns this initialized scratch and prevalidates offsets.
	_ = r.lex.Begin(role, start)
}

func (r *JSONContainerReader) endField(key bool) {
	r.summary.Fields++
	if r.lex != nil {
		r.endComponent(key)
	}
}

func (r *JSONContainerReader) endComponent(key bool) {
	f, _ := r.lex.End()
	r.lex.stats.RawBytes += f.RawEnd - f.RawStart
	r.event.Status |= f.Status
	if !key || r.event.Status&Invalid != 0 {
		r.clearExports()
	}
}

// A quoted record must hand the first unsupported byte back to its
// enclosing string, rather than swallowing a fragment up to the next
// structural delimiter.
func (r *JSONContainerReader) unknownByte() {
	r.beginField(r.p.components.Fragment, r.event.Start)
	if r.lex != nil {
		r.lex.acceptByte(r.event.First)
	}
	r.pos = r.event.Start + 1
	r.event.Kind, r.event.End = JSONFragment, r.pos
	r.invalid()
	r.endField(false)
}
