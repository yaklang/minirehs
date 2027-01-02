package ragel

// RequestPart describes a fragment in an excerpt without a trusted
// multipart boundary. A fragment owns [Start,End), excluding "\n--".
// Line mode instead reports a physical line trimmed of ASCII whitespace,
// with its exact header role when present. Next includes the separator.
// Neither mode certifies the framing of the enclosing message.
type RequestPart struct {
	Start, End, Next int
	Lo, Hi           uint64
	Role             Role
	Terminated       bool
}

type RequestPartFacts struct {
	Next, Count int
	// The union includes matches past the output table limit. Matches
	// are always local to a single part (or to one physical line).
	Lo, Hi uint64
	Status GrammarStatus
}

// RequestPartReader is the boundary-independent capture grammar. For
// a declared MIME boundary use MultipartReader instead. Only the two
// possible separator bytes are held across calls in fragment mode.
type RequestPartReader struct {
	headers *PropertyPlan
	words   *LiteralMask
	table   []RequestPart
	f       RequestPartFacts
	part    RequestPart
	field   nestedProperty
	state   uint16
	held    uint8
	done    bool
}

// Reset selects the loose fragment grammar. The caller's table bounds
// retained events. The aggregate word projection remains available.
func (r *RequestPartReader) Reset(words *LiteralMask, base int, table []RequestPart) error {
	if words == nil {
		return errGrammarLifecycle
	}
	if base < 0 {
		return errGrammarOffset
	}
	*r = RequestPartReader{words: words, table: table, f: RequestPartFacts{Next: base}, part: RequestPart{Start: base}}
	return nil
}

// ResetLines selects individual physical lines using the same field
// alphabet and key dispatch as part headers. A line without a colon
// remains ordinary text. No folded value can cross a physical line.
func (r *RequestPartReader) ResetLines(headers *PropertyPlan, words *LiteralMask, base int, table []RequestPart) error {
	if headers == nil || headers.keys == nil {
		return errGrammarLifecycle
	}
	if err := r.Reset(words, base, table); err != nil {
		return err
	}
	r.headers = headers
	r.part.End = base
	r.field.begin(base)
	return nil
}

func (r *RequestPartReader) Done() bool            { return r.done }
func (r *RequestPartReader) Status() GrammarStatus { return r.Facts().Status }
func (r *RequestPartReader) Facts() RequestPartFacts {
	f := r.f
	if r.words != nil && !r.done {
		f.Status |= Partial
		if r.held != 0 || r.part.Start < f.Next {
			f.Status |= Pending
		}
	}
	return f
}

func (r *RequestPartReader) word(c byte) {
	var lo, hi uint64
	r.state, lo, hi = r.words.Step(r.state, c)
	r.part.Lo |= lo
	r.part.Hi |= hi
}

func (r *RequestPartReader) emit(end int) {
	e := r.part
	e.Next = r.f.Next
	e.Terminated = e.Next > end
	if r.headers == nil {
		e.End = end
	} else {
		if r.field.Valid {
			e.Role = r.field.Role
		}
		if e.Next == end {
			r.f.Status |= Partial
		}
		r.field.begin(e.Next)
	}
	if r.f.Count < len(r.table) {
		r.table[r.f.Count] = e
		r.f.Count++
	} else {
		r.f.Status |= Overflow
	}
	r.f.Lo |= e.Lo
	r.f.Hi |= e.Hi
	r.part = RequestPart{Start: e.Next, End: e.Next}
	r.state = 0
}

func (r *RequestPartReader) line(pos int, c byte) {
	if c == '\n' {
		r.emit(pos)
		return
	}
	space := recordHTTPSpace(c)
	if space && pos == r.part.Start {
		r.part.Start++
		r.part.End++
		r.field.begin(pos + 1)
		return
	}
	if !space {
		r.part.End = pos + 1
	}
	// Once the colon has selected a role only the word projection
	// consumes the value. Parameter-like words in free text still count.
	if r.field.Delimiter < 0 {
		r.field.put(r.headers, pos, c, space)
	}
	r.word(c)
}

func (r *RequestPartReader) release() {
	if r.held != 0 {
		r.word('\n')
		if r.held == 2 {
			r.word('-')
		}
		r.held = 0
	}
}

func (r *RequestPartReader) Feed(src []byte, final bool) error {
	if r.words == nil || r.done {
		return errGrammarLifecycle
	}
	if len(src) > startUnset-r.f.Next {
		return errGrammarOffset
	}
	for _, c := range src {
		pos := r.f.Next
		r.f.Next++
		if r.headers != nil {
			r.line(pos, c)
			continue
		}
		if r.held != 0 && c == '-' {
			if r.held == 1 {
				r.held = 2
			} else {
				r.held = 0
				r.emit(pos - 2)
			}
			continue
		}
		r.release()
		if c == '\n' {
			r.held = 1
		} else {
			r.word(c)
		}
	}
	if final {
		r.release()
		if r.part.Start < r.f.Next {
			r.emit(r.f.Next)
		}
		r.done = true
	}
	return nil
}
