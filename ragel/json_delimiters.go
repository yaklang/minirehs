package ragel

// JSONCloseMismatch records the first unexpected closing delimiter in
// an otherwise ordered prefix. Expected is zero for an unmatched close.
// MaxDepth is measured up to this token, not at the end of the message.
// A zero Found means no such evidence was committed.
type JSONCloseMismatch struct {
	JSONSpan
	MaxDepth        int
	Expected, Found byte
}

// CloseMismatch is available when the plan requests CheckDelimiters.
// This projection checks a single root and treats closed strings as
// opaque. Its numeric alphabet accepts a run of decimal characters
// (+ - . e E and digits) with at least one digit. It is intentionally
// independent of string content validity and exact decimal conversion.
func (r *JSONContainerReader) CloseMismatch() JSONCloseMismatch { return r.delimiters.first }

// The ordering transitions, depth and opener stack belong to the main
// machine. Only two decisions can be pending across a token boundary:
// a name without its colon, and a loose decimal split by strict lexing.
// A failed prefix never restarts at a later sibling.
type jsonDelimiters struct {
	first                                                 JSONCloseMismatch
	numberEnd                                             int
	active, awaitingColon, numeric, digit, space, padding bool
}

func (d *jsonDelimiters) punctuation(e *JSONEvent, allowed bool, peak int) {
	if d.numeric && !d.digit {
		d.active = false
		return
	}
	if e.Kind == JSONClose {
		expected := byte(0)
		if e.Depth != 0 {
			expected = '}'
			if e.Array {
				expected = ']'
			}
		}
		if expected != e.First {
			d.first = JSONCloseMismatch{JSONSpan: JSONSpan{e.Start, e.End}, MaxDepth: peak, Expected: expected, Found: e.First}
			d.active = false
			return
		}
	}
	if d.numeric {
		allowed = e.Kind == JSONClose || e.Kind == JSONComma && e.Depth > 0
		d.numeric, d.digit, d.space = false, false, false
	}
	d.active = allowed && !e.RecordBreak && !d.awaitingColon
}

func (d *jsonDelimiters) text(e *JSONEvent, name, allowed, closed bool) {
	if d.numeric || d.awaitingColon || e.First != '"' || !closed || e.RecordBreak {
		d.active = false
		return
	}
	// A quote in name position commits its spelling before the colon.
	// A wrong close at that very boundary still has a valid prefix.
	d.awaitingColon = name && e.Kind != JSONKey
	d.active = allowed || d.awaitingColon
}

func (d *jsonDelimiters) scalar(e *JSONEvent, t JSONScalar, allowed bool) {
	if !allowed || d.awaitingColon || d.numeric || e.RecordBreak {
		d.active = false
		return
	}
	if t.Kind != JSONNumber {
		d.active = t.Status&Invalid == 0
		return
	}
	d.numberEnd = e.End
	d.numeric = true
	d.digit = e.First != '-' || e.End-e.Start > 1
}

func (d *jsonDelimiters) startFragment(at int, value, leading bool) {
	if d.awaitingColon || d.numeric && d.numberEnd != at || !d.numeric && !value {
		d.active = false
		return
	}
	d.numeric, d.padding = !leading, leading
}

// Only unclassified bytes are visited here. Ordinary numbers and strings
// never enter this transition, including on a split escape or exponent.
func (d *jsonDelimiters) fragment(c byte) {
	if d.padding {
		// The envelope may trim ASCII whitespace beyond JSON space.
		// Interior control bytes still invalidate the ordered prefix.
		if jsonSpace(c) || c == '\v' || c == '\f' {
			return
		}
		d.padding, d.numeric = false, true
	}
	if jsonSpace(c) {
		d.space = true
	} else if d.space {
		d.active = false
	} else if c-'0' <= 9 {
		d.digit = true
	} else if c != '.' && c != '+' && c != '-' && c != 'e' && c != 'E' {
		d.active = false
	}
}
