package ragel

// JSONTextMarks separates raw C0 bytes from UTF-16 escapes. Bit n means
// the source contained that code point in the specified spelling. Short
// escapes (for example backslash-n) are neither literal C0 bytes nor
// UTF-16 escapes. EscapedLine and EscapedParagraph denote U+2028/U+2029.
type JSONTextMarks struct {
	RawC0, EscapedC0              uint32
	EscapedLine, EscapedParagraph bool
}

// TextMarks describes the same content span as Text, excluding any
// prefix delegated by the contiguous cursor. Without TextMarks in the
// plan all bits are zero.
func (r *JSONContainerReader) TextMarks() JSONTextMarks { return r.str.marks }

// Exponent returns the magnitude and sign of the explicit base-ten
// exponent before combining it with the fractional scale. No exponent
// contributes zero. Exactness here is independent of coefficient overflow.
func (r *JSONContainerReader) Exponent() (magnitude int, negative, exact bool) {
	n := &r.num
	return int(n.exponent), n.invert, n.phase == scalarDone && n.token.Kind == JSONNumber && n.token.Status&Invalid == 0 && !n.expOverflow
}

// Offset is the next unconsumed absolute byte. A pending string role
// may have consumed separating space beyond Text().End.
func (r *JSONContainerReader) Offset() int { return r.pos }

// JSONLayout reduces a comment-tolerant view of a single JSON root. It
// does not validate token order. Call Observe for each committed event of
// a contiguous cursor. Reset by assigning the zero value for a new view.
type JSONLayout struct {
	RootClosed, AfterRoot, Comment, TrailingComma bool
	end, depth                                    int
	last, mode                                    byte
}

const (
	layoutOutside byte = iota
	layoutSlash
	layoutLine
	layoutBlock
	layoutStar
	layoutQuote
	layoutEscape
)

// Observe borrows framing from the primary cursor. Ordinary strings and
// primitives are opaque tokens, including those containing slash pairs.
// Only unclassified runs and divergent comment text need byte events.
func (l *JSONLayout) Observe(c *JSONCursor, e JSONEvent) {
	if c == nil || l.AfterRoot || e.Kind == JSONPrefix || e.Start < l.end || e.End > len(c.data) || e.End <= e.Start {
		return
	}
	if l.mode != layoutOutside && l.end < e.Start {
		l.unclassified(c.data[l.end:e.Start])
	}
	l.end = e.End
	if l.mode == layoutSlash && e.First != '/' && e.First != '*' {
		l.mode = layoutOutside
		l.token('/')
	}
	if l.mode != layoutOutside || e.Kind == JSONFragment || e.Kind == JSONText ||
		e.Kind == JSONScalarValue && e.Status&Invalid != 0 ||
		(e.Kind == JSONKey || e.Kind == JSONStringValue) && e.First != '"' {
		l.unclassified(c.data[e.Start:e.End])
		return
	}
	l.token(e.First)
}

func (l *JSONLayout) token(b byte) {
	if l.RootClosed {
		l.AfterRoot = true
		return
	}
	switch b {
	case '{', '[':
		l.depth++
	case '}', ']':
		l.TrailingComma = l.TrailingComma || l.last == ','
		l.depth--
		l.RootClosed = l.depth == 0
	}
	l.last = b
}

// An open comment can cross token boundaries and contain quotes. Follow
// only that alternate spelling until it rejoins the main token stream.
func (l *JSONLayout) unclassified(raw []byte) {
	for _, b := range raw {
		switch l.mode {
		case layoutSlash:
			if b == '/' || b == '*' {
				l.Comment, l.mode = true, layoutLine
				if b == '*' {
					l.mode = layoutBlock
				}
				continue
			}
			l.mode = layoutOutside
			l.token('/')
		case layoutLine:
			if b == '\n' {
				l.mode = layoutOutside
			}
			continue
		case layoutBlock:
			if b == '*' {
				l.mode = layoutStar
			}
			continue
		case layoutStar:
			if b == '/' {
				l.mode = layoutOutside
			} else if b != '*' {
				l.mode = layoutBlock
			}
			continue
		case layoutQuote:
			if b == '\\' {
				l.mode = layoutEscape
			} else if b == '"' {
				l.mode = layoutOutside
				l.last = '"'
			}
			continue
		case layoutEscape:
			l.mode = layoutQuote
			continue
		}
		if jsonSpace(b) {
			continue
		}
		if b == '/' {
			l.mode = layoutSlash
			continue
		}
		l.token(b)
		if l.AfterRoot {
			return
		}
		if b == '"' {
			l.mode = layoutQuote
		}
	}
}

// Extra reports non-comment material following a closed root, including
// a final slash for which there was no second comment delimiter.
func (l *JSONLayout) Extra() bool {
	return l.AfterRoot || l.RootClosed && l.mode == layoutSlash
}

// JSONStrings reuses the raw token tags of a compatible quote grammar.
// The enclosing layout and literal counters stay with the original plan.
func (p *QuotedPlan) JSONStrings() (*JSONStringPlan, error) {
	if p == nil || p.class['"'] != quotedMark || p.class['\\'] != quotedEscape {
		return nil, errGrammarLifecycle
	}
	var spec JSONStringSpec
	for i, v := range p.text {
		spec.RawTags[i] = uint16(byte(v))
	}
	s, err := CompileJSONStrings(spec)
	if err == nil {
		s.words = p.words
	}
	return s, err
}

// NextWithQuote supplies a previously framed double-quoted token on this
// exact contiguous view. end is the exclusive offset including the closing
// quote. The caller must own the quote index for these same bytes. Repeat
// the hint after non-string events, consume it after a string or key.
//
// Only strict single-root boundary plans with default string projections
// can borrow an index. Borrowed tokens and the final summary carry
// Partial because framing alone cannot certify
// UTF-8, escapes or decoded content. Invalid bounds, detailed projections
// and prefix probes fall back to normal tokenization before any skip.
func (c *JSONCursor) NextWithQuote(out *JSONEvent, end int, escaped bool) bool {
	return c.nextEvent(out, end, escaped)
}

func (r *JSONContainerReader) borrowQuote(q *jsonProbe, b []byte, base int) bool {
	if !r.p.borrowQuotes || q.any || q.containers ||
		q.end <= r.pos || q.end > base+len(b) || b[q.end-base-1] != '"' {
		return false
	}
	r.pos = q.end
	r.event.End, r.event.Status = q.end, Partial
	r.str.facts = JSONString{Start: r.str.facts.Start, End: q.end - 1, Escaped: q.escaped, Closed: true, Status: Partial}
	r.str.done = true
	r.phase = jsonDecide
	q.end = 0
	return true
}
