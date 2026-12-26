package ragel

import (
	"errors"
	"regexp"
	"strings"
)

// SetCookieSpec declares the response attribute names whose occurrences
// are needed. Unknown attributes are still emitted with Attribute == 0.
// The first (cookie) name is case-sensitive data and is not an attribute.
type SetCookieSpec struct {
	Attributes []string
}

// SetCookiePlan is immutable. Each physical Set-Cookie field requires its
// own reader. Commas (notably in Expires) never start another cookie.
type SetCookiePlan struct {
	attributes *ASCIIClassifier
}

func CompileSetCookiePlan(spec SetCookieSpec) (*SetCookiePlan, error) {
	p := new(SetCookiePlan)
	if len(spec.Attributes) == 0 {
		return p, nil
	}
	if len(spec.Attributes) > 64 {
		return nil, errors.New("ragel: too many Set-Cookie attribute names")
	}
	patterns := make([]string, len(spec.Attributes))
	seen := make(map[string]bool)
	for i, v := range spec.Attributes {
		if len(v) == 0 || len(v) > 128 {
			return nil, errors.New("ragel: invalid Set-Cookie attribute length")
		}
		for j := 0; j < len(v); j++ {
			if !cookieNameOctet(v[j]) {
				return nil, errors.New("ragel: invalid Set-Cookie attribute name")
			}
		}
		key := strings.ToLower(v)
		if seen[key] {
			return nil, errors.New("ragel: duplicate Set-Cookie attribute name")
		}
		seen[key] = true
		patterns[i] = "(?i:" + regexp.QuoteMeta(key) + ")"
	}
	a, err := CompileASCIIClassifier(patterns, 1024)
	if err != nil {
		return nil, err
	}
	p.attributes = a
	return p, nil
}

// SetCookiePart has half-open wire offsets relative to the whole field,
// even when a name, '=' or a quoted value crosses a transport chunk.
// Start:NameEnd and ValueStart:End exclude outer SP/HTAB. Equal is -1
// when absent (ValueStart then equals End). Values keep their quotes.
// Attribute is bit i for the ith configured name. Duplicate only covers
// configured attributes. Flags are lexical observations, not validation.
type SetCookiePart struct {
	Start, NameEnd, Equal, ValueStart, End                   int
	Attribute                                                uint64
	Primary, Duplicate, BadName, Control, Quoted, Unbalanced bool
	Comma, Percent, Plus                                     bool
}

// SetCookieReader stores only offsets, flags, and automaton state.
// It never retains chunks or cookie bytes across calls.
type SetCookieReader struct {
	p                                                    *SetCookiePlan
	part                                                 SetCookiePart
	pos                                                  int
	seen                                                 uint64
	state                                                uint16
	started, space, inValue, leftQuote, rightQuote, done bool
}

func (p *SetCookiePlan) Reader() SetCookieReader {
	r := SetCookieReader{p: p}
	r.begin(true)
	return r
}

func (r *SetCookieReader) begin(primary bool) {
	r.part = SetCookiePart{Primary: primary, Equal: -1}
	r.started, r.space, r.inValue, r.leftQuote, r.rightQuote = false, false, false, false, false
	r.state = 1
}

// Next consumes through the next raw ';' or the end of a final chunk.
// Advance the caller's slice by used. When emitted, call again with the
// remainder (possibly empty) and the same final flag. A final empty field
// or empty trailing attribute is emitted once for lossless framing.
// Without final, an incomplete part continues in the next chunk.
func (r *SetCookieReader) Next(chunk []byte, final bool, out *SetCookiePart) (used int, emitted bool) {
	if r.done {
		return 0, false
	}
	base := r.pos
	atEnd := true
	for i, c := range chunk {
		at := base + i
		if c == ';' {
			r.pos = at + 1
			atEnd = false
			break
		}
		r.put(c, at)
	}
	if atEnd {
		r.pos = base + len(chunk)
		if !final {
			return len(chunk), false
		}
		r.done = true
	}
	end := r.pos
	if !atEnd {
		end--
	}
	r.finish(end)
	*out = r.part
	if !atEnd {
		r.begin(false)
	}
	return r.pos - base, true
}

func (r *SetCookieReader) put(c byte, at int) {
	part := &r.part
	if c == ' ' || c == '\t' {
		if r.started && part.Equal < 0 {
			r.space = true
		}
		return
	}
	if c < 32 || c == 127 {
		part.Control = true
	}
	if !r.started {
		r.started = true
		part.Start, part.NameEnd = at, at
	}
	if part.Equal < 0 {
		if c == '=' {
			part.Equal = at
			part.End = at + 1
			return
		}
		part.NameEnd, part.End = at+1, at+1
		if r.space || !cookieNameOctet(c) {
			part.BadName = true
			r.state = 0
		}
		if !part.Primary && r.state != 0 && r.p.attributes != nil {
			r.state = r.p.attributes.next[r.state][c]
		}
		return
	}
	if !r.inValue {
		r.inValue = true
		part.ValueStart = at
		r.leftQuote = c == '"'
	}
	r.rightQuote = c == '"'
	part.End = at + 1
	switch c {
	case ',':
		part.Comma = true
	case '%':
		part.Percent = true
	case '+':
		part.Plus = true
	}
}

func (r *SetCookieReader) finish(end int) {
	part := &r.part
	if !r.started {
		n := end
		part.Start, part.NameEnd, part.End = n, n, n
	}
	if part.Start == part.NameEnd {
		part.BadName = true
	}
	if !r.inValue {
		part.ValueStart = part.End
	} else {
		part.Quoted = r.leftQuote && r.rightQuote && part.End-part.ValueStart >= 2
		part.Unbalanced = !part.Quoted && (r.leftQuote || r.rightQuote)
	}
	if !part.Primary && !part.BadName && r.p.attributes != nil {
		part.Attribute = r.p.attributes.output[r.state]
		part.Duplicate = r.seen&part.Attribute != 0
		r.seen |= part.Attribute
	}

}

// SetCookieFacts counts lexical structure in one physical response field.
// The cookie name is not an attribute. An empty trailing segment is a
// malformed part but cannot contribute an attribute or a duplicate.
type SetCookieFacts struct {
	Attributes, Duplicates, Malformed int
}

func (f *SetCookieFacts) commit(r *SetCookieReader, end int) {
	r.finish(end)
	a := &r.part
	if a.Control || a.Unbalanced || a.BadName || a.Primary && a.Equal < 0 {
		f.Malformed++
	}
	if !a.Primary && a.End > a.Start {
		f.Attributes++
		if a.Duplicate {
			f.Duplicates++
		}
	}
}
