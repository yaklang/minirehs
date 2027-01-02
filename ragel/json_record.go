package ragel

import "math/bits"

// JSONRecordBytes bounds the optional structural index of a contiguous
// field. A record stores offsets, never a copy or a pointer to the input.
const JSONRecordBytes = 2048

// JSONRecordProjection is a shared immutable declaration. DecimalTag
// selects decimal spellings for a consumer. It sees only a completed
// JSONNumberForm, never input bytes. A nil selector leaves atoms untagged.
type JSONRecordProjection struct {
	DecimalTag func(JSONNumberForm) bool
}

// JSONRecordIndex projects the order and spans of one object or array.
// Quoted text is opaque (backslash protects one byte). Atoms are true,
// false, null, or runs of decimal characters containing a digit, as in
// CloseMismatch. Complete describes this spelling, not RFC validity.
//
// A field has one producer: QuotedCursor.NextRecord or Observe on an
// existing JSONCursor. After Finish any number of independent readers
// can consume the result. Begin each new field with Reset.
type JSONRecordIndex struct {
	// Four bits per input position. Only event boundaries are populated.
	marks         [JSONRecordBytes / 16]uint64
	projection    *JSONRecordProjection
	arrays        uint64
	start, size   int
	depth, peak   int
	state         JSONState
	status        GrammarStatus
	atom          recordAtom
	units         JSONTextMarks
	done, tagged  bool
	spellingBound bool
}

type recordAtom struct {
	start              int // first byte plus one, zero while idle
	word               string
	exponent           jsonExplicitPower
	first              byte
	digit, signedDigit bool
}

const (
	recordObject = iota + 1
	recordArray
	recordEndObject
	recordEndArray
	recordComma
	recordKey
	recordString
	recordEndString
	recordEscaped
	recordAtomStart
	recordTagged
	recordAtomEnd
	recordDigit
	recordTaggedDigit
)

// Reset establishes absolute half-open offsets. A longer input can still
// be consumed by its primary grammar, but cannot produce a partial index.
func (r *JSONRecordIndex) Reset(start, size int) error {
	return r.ResetProjection(start, size, nil)
}

// ResetProjection also binds the optional immutable declaration. The
// producer invokes its selector only on completed decimal forms.
func (r *JSONRecordIndex) ResetProjection(start, size int, p *JSONRecordProjection) error {
	*r = JSONRecordIndex{projection: p}
	if start < 0 || size < 0 || size > int(^uint(0)>>1)-start {
		r.status = Invalid
		return errGrammarOffset
	}
	r.start, r.size = start, size
	if size > JSONRecordBytes {
		r.status = Overflow
	}
	return nil
}

func (r *JSONRecordIndex) mark(at, kind int) {
	r.marks[at>>4] |= uint64(kind) << (uint(at&15) * 4)
}

// Status is local to the projection. A truncated prefix or a lexical
// error can never certify a record, even if its last token is a close.
func (r *JSONRecordIndex) Status() GrammarStatus {
	s := r.status
	if !r.done {
		s |= Partial
		if r.atom.start != 0 || r.depth != 0 {
			s |= Pending
		}
	}
	return s
}

// Span identifies the absolute source range supplied at Reset.
func (r *JSONRecordIndex) Span() JSONSpan { return JSONSpan{r.start, r.start + r.size} }

func (r *JSONRecordIndex) Complete() bool { return r.done && r.status == 0 }

// FoldStable reports whether ASCII case changes preserve all committed
// structural marks and numeric tags. Unquoted keywords and string escapes
// are case-sensitive. This says nothing about application-level key/value
// interpretation or whether two streams actually have matching positions.
func (r *JSONRecordIndex) FoldStable() bool {
	return r != nil && r.Complete() && !r.spellingBound
}
func (r *JSONRecordIndex) MaxDepth() int { return r.peak }

// EscapedMarks reports the last quoted UTF-16 escape marks until the
// next token or Finish. Raw text classes are supplied by QuotedSpan.Tags.
// The container producer requires a TextMarks plan for this projection.
func (r *JSONRecordIndex) EscapedMarks() JSONTextMarks { return r.units }

// Tagged reports whether any complete decimal matched DecimalTag.
func (r *JSONRecordIndex) Tagged() bool { return r.tagged }

func (r *JSONRecordIndex) decimal(v JSONNumberForm) bool {
	return r.projection != nil && r.projection.DecimalTag != nil && r.projection.DecimalTag(v)
}

// Finish seals the record after all events of its producer were drained.
func (r *JSONRecordIndex) Finish() {
	if r.done {
		return
	}
	if r.status == 0 {
		r.finishAtom(r.size)
		if r.depth != 0 || !r.state.AfterValue() || r.peak == 0 {
			r.status |= Invalid | Partial
		}
	}
	r.units = JSONTextMarks{}
	r.done = true
}

func (r *JSONRecordIndex) atomSpan(start, end int, tagged bool) {
	if !r.state.Value('v') {
		r.status = Invalid
		return
	}
	r.tagged = r.tagged || tagged
	if end-start == 1 {
		k := recordDigit
		if tagged {
			k = recordTaggedDigit
		}
		r.mark(start, k)
		return
	}
	k := recordAtomStart
	if tagged {
		k = recordTagged
	}
	r.mark(start, k)
	r.mark(end-1, recordAtomEnd)
}

func (r *JSONRecordIndex) finishAtom(at int) {
	if r.atom.start == 0 {
		return
	}
	a := r.atom
	r.atom = recordAtom{}
	if !a.digit || len(a.word) != 0 {
		r.status = Invalid
		return
	}
	form := JSONNumberForm{Negative: a.first == '-', PlusDigit: a.first == '+' && a.signedDigit}
	r.atomSpan(a.start-1, at, r.decimal(a.exponent.apply(form)))
}

func (r *JSONRecordIndex) punctuation(c byte, at int) {
	d := r.depth
	switch c {
	case '{', '[':
		if d == 64 {
			r.status = Overflow
			return
		}
		if !r.state.Value(c) {
			r.status = Invalid
			return
		}
		r.arrays <<= 1
		if c == '[' {
			r.arrays |= 1
			r.mark(at, recordArray)
		} else {
			r.mark(at, recordObject)
		}
		r.depth++
		r.peak = max(r.peak, r.depth)
	case '}', ']':
		if d == 0 || (r.arrays&1 != 0) != (c == ']') || !r.state.Close(c) {
			r.status = Invalid
			return
		}
		r.arrays >>= 1
		r.depth--
		if c == ']' {
			r.mark(at, recordEndArray)
		} else {
			r.mark(at, recordEndObject)
		}
	case ',':
		if !r.state.Comma(d, r.arrays&1 != 0) {
			r.status = Invalid
			return
		}
		r.mark(at, recordComma)
	case ':':
		if !r.state.Colon() {
			r.status = Invalid
		}
	}
}

// outside runs only for unquoted bytes in the lexical producer or an
// unclassified, differently framed atom of a container. Never search
// for an end delimiter or revisit a committed string here.
func (r *JSONRecordIndex) outside(c byte, at int) {
	if r.status != 0 {
		return
	}
	switch c {
	case ' ', '\t', '\r', '\n', ',', '}', ']':
		r.finishAtom(at)
		if r.status == 0 && !jsonSpace(c) {
			r.punctuation(c, at)
		}
		return
	case '{', '[', ':':
		if r.atom.start != 0 {
			r.status = Invalid
		} else {
			r.punctuation(c, at)
		}
		return
	}
	a := &r.atom
	if a.start == 0 {
		a.start, a.first = at+1, c
		switch c {
		case 't':
			a.word = "true"
		case 'f':
			a.word = "false"
		case 'n':
			a.word = "null"
		}
	}
	if len(a.word) != 0 {
		r.spellingBound = true
		if c != a.word[0] {
			r.status = Invalid
			return
		}
		a.word = a.word[1:]
		if len(a.word) == 0 {
			r.atomSpan(a.start-1, at+1, false)
			*a = recordAtom{}
		}
		return
	}
	digit := c-'0' <= 9
	if !digit && c != '+' && c != '-' && c != '.' && c|32 != 'e' {
		r.status = Invalid
		return
	}
	a.digit = a.digit || digit
	if at == a.start && (a.first == '+' || a.first == '-') {
		a.signedDigit = digit
	}
	if at >= a.start && (a.first-'0' <= 9 || a.signedDigit) && (c|32 == 'e' || a.exponent.phase != exponentNone) {
		a.exponent.step(c)
	}
}

func (r *JSONRecordIndex) quote(start, end int, escaped, closed bool) {
	if escaped {
		r.spellingBound = true
	}
	if !closed {
		r.status |= Invalid | Partial
		return
	}
	// Keep closed quote boundaries available for local recovery even
	// after a preceding syntax error. Never publish invalid members.
	if end > JSONRecordBytes {
		return
	}
	if escaped {
		r.mark(end-1, recordEscaped)
	} else {
		r.mark(end-1, recordEndString)
	}
	if r.status != 0 {
		return
	}
	if r.atom.start != 0 {
		r.status = Invalid
	} else if r.state.WantsKey() {
		r.state.Key()
		r.mark(start, recordKey)
	} else if r.state.Value('v') {
		r.mark(start, recordString)
	} else {
		r.status = Invalid
	}
}

// Observe borrows an event of a standard contiguous JSON cursor. The
// strict scalar grammar may split a permissive decimal. Only there and
// on a recovery fragment does the lexical producer need raw atom bytes.
func (r *JSONRecordIndex) Observe(c *JSONCursor, e JSONEvent) {
	if c == nil || c.p == nil || c.p.spec.Loose || c.p.spec.Records != JSONSingle ||
		r.done || len(c.data) != r.size || e.Start < 0 || e.End > r.size || e.End <= e.Start {
		r.status |= Invalid
		return
	}
	r.units = JSONTextMarks{}
	if e.Kind == JSONPrefix {
		return
	}
	if e.Kind == JSONKey || e.Kind == JSONStringValue {
		f := c.Text()
		if e.First != '"' || f.Start != e.Start+1 {
			r.status |= Invalid
			return
		}
		r.units = c.TextMarks()
		r.units.RawC0 = 0
		r.quote(e.Start, e.End, f.Escaped, f.Closed)
		return
	}
	if r.status != 0 {
		return
	}
	switch e.Kind {
	case JSONOpen, JSONClose, JSONColon, JSONComma:
		if r.atom.start != 0 {
			r.status = Invalid
			return
		}
		r.punctuation(e.First, e.Start)
		return
	case JSONScalarValue:
		if e.Status&Invalid == 0 && (e.End == len(c.data) || jsonAtomEnd(c.data[e.End])) {
			tag := false
			if c.num.token.Kind != JSONNumber {
				r.spellingBound = true
			}
			if c.num.token.Kind == JSONNumber && r.projection != nil {
				magnitude, neg, exact := c.Exponent()
				tag = r.decimal(JSONNumberForm{Negative: c.num.token.Negative, Exponent: magnitude, NegativeExponent: neg, ExponentOverflow: !exact})
			}
			r.atomSpan(e.Start, e.End, tag)
			return
		}
	case JSONFragment:
	default:
		r.status = Invalid
		return
	}
	for i := e.Start; i < e.End; i++ {
		r.outside(c.data[i], i)
	}
	if r.status == 0 && (e.End == len(c.data) || jsonAtomEnd(c.data[e.End])) {
		r.finishAtom(e.End)
	}
}

// JSONRecordCursor visits only boundary marks. It has no raw input and
// no mutable state shared with any other reader of the same index.
type JSONRecordCursor struct {
	r            *JSONRecordIndex
	word         uint64
	block, depth int
}

// Cursor returns an independent cursor for either Next or NextQuote.
func (r *JSONRecordIndex) Cursor() JSONRecordCursor {
	return JSONRecordCursor{r: r}
}

func (c *JSONRecordCursor) nextMark() (int, int) {
	for c.word == 0 {
		if c.block*16 >= c.r.size || c.block >= len(c.r.marks) {
			return 0, 0
		}
		c.word = c.r.marks[c.block]
		c.block++
	}
	k := uint(bits.TrailingZeros64(c.word)) &^ 3
	code := int(c.word>>k) & 15
	c.word &^= 15 << k
	return (c.block-1)*16 + int(k>>2), code
}

// NextQuote yields exclusive offsets (including the closing quote) and
// escape flags, including after a local structural failure.
func (c *JSONRecordCursor) NextQuote() (end int, escaped bool) {
	if c.r == nil || !c.r.done || c.r.size > JSONRecordBytes {
		return 0, false
	}
	for {
		pos, mark := c.nextMark()
		switch mark {
		case 0:
			return 0, false
		case recordEscaped, recordEndString:
			return c.r.start + pos + 1, mark == recordEscaped
		}
	}
}

// JSONRecordToken includes quotes in its absolute half-open range.
// Depth is measured before the transition. Tagged is the result of
// the optional DecimalTag projection on a numeric token.
type JSONRecordToken struct {
	JSONSpan
	Depth           int
	Kind            JSONEventKind
	First           byte
	Escaped, Tagged bool
}

// Next emits semantic boundaries for a complete record. A colon has
// already been consumed as part of the key-to-value transition.
func (c *JSONRecordCursor) Next(out *JSONRecordToken) bool {
	if c.r == nil || out == nil || !c.r.Complete() {
		return false
	}
	pos, k := c.nextMark()
	if k == 0 {
		return false
	}
	at := c.r.start + pos
	*out = JSONRecordToken{JSONSpan: JSONSpan{at, at + 1}, Depth: c.depth}
	switch k {
	case recordArray, recordObject:
		out.Kind, out.First = JSONOpen, '{'
		if k == recordArray {
			out.First = '['
		}
		c.depth++
	case recordEndObject, recordEndArray:
		out.Kind, out.First = JSONClose, '}'
		if k == recordEndArray {
			out.First = ']'
		}
		c.depth--
	case recordComma:
		out.Kind, out.First = JSONComma, ','
	case recordKey, recordString:
		out.Kind, out.First = JSONStringValue, '"'
		if k == recordKey {
			out.Kind = JSONKey
		}
		end, mark := c.nextMark()
		out.End, out.Escaped = c.r.start+end+1, mark == recordEscaped
	case recordDigit, recordTaggedDigit:
		out.Kind, out.Tagged = JSONScalarValue, k == recordTaggedDigit
	case recordAtomStart, recordTagged:
		end, _ := c.nextMark()
		out.Kind, out.End, out.Tagged = JSONScalarValue, c.r.start+end+1, k == recordTagged
	default:
		return false
	}
	return true
}

// Record projects the same permissive name scope as JSONMemberView.Next
// on an already complete record. A key includes its validated colon.
// This method consumes no bytes. Read the text and number projections
// separately on demand from the original token.
func (v *JSONMemberView) Record(t JSONRecordToken, out *JSONMemberToken) bool {
	if out == nil {
		return false
	}
	switch t.Kind {
	case JSONOpen, JSONClose, JSONComma:
		v.punct(t.First)
	case JSONKey, JSONStringValue:
		s := JSONSpan{t.Start + 1, t.End - 1}
		ok := v.stringToken(out, s, JSONTextMarks{}, t.Escaped)
		if t.Kind == JSONKey {
			v.punct(':')
		}
		return ok
	case JSONScalarValue:
		if v.want == ':' {
			return v.atom(out, t.JSONSpan, JSONNumberForm{})
		}
	}
	return false
}

// Record commits the raw top-level pairs of an already complete record.
// For a container value the matching close provides its exclusive end.
func (v *JSONRootPairs) Record(t JSONRecordToken, out *JSONRootPair) bool {
	if out == nil {
		return false
	}
	if t.Depth == 1 && t.Kind == JSONKey {
		v.key = JSONSpan{t.Start + 1, t.End - 1}
		v.phase = pairValue
		return false
	}
	if v.phase == pairValue && t.Depth == 1 {
		v.start = t.Start
		if t.Kind == JSONOpen {
			v.phase = pairRun
			return false
		}
	} else if v.phase != pairRun || t.Depth != 2 || t.Kind != JSONClose {
		return false
	}
	*out = JSONRootPair{Key: v.key, Value: JSONSpan{v.start, t.End}}
	v.phase = pairKey
	return true
}
