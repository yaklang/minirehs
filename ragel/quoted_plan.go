package ragel

import (
	"errors"
	"math/bits"
)

// QuotedSpec declares a byte grammar with a quote, an escape byte,
// untyped nesting and a set of legal bytes outside quoted regions.
// A leading escape inside a quote protects the immediately following
// byte. Tag bits describe unescaped bytes inside a quote. The optional
// literals count raw, ASCII-folded, non-overlapping occurrences of each
// spelling independently, even across quote boundaries.
type QuotedSpec struct {
	Quote, Escape               byte
	Open, Close, Space, Outside string
	Tags                        [256]byte
	Literals                    []string
}

// QuotedPlan is immutable. Each cursor owns the state for one view.
type QuotedPlan struct {
	words      *TextVocabulary
	class      [256]byte
	text       [256]uint16
	literals   *LiteralMask
	lens       [16]int
	jsonSpaces bool
}

const (
	quotedInvalid byte = iota
	quotedOutside
	quotedOpen
	quotedClose
	quotedSpace
	quotedMark
	quotedEscape
)

// Low bits carry the public tags. The high bits tell a quoted run
// whether the same byte requires a boundary or a raw count transition.
const (
	quoteTextMark uint16 = 1 << (8 + iota)
	quoteTextEscape
	quoteTextCount
)

// CompileQuotedPlan rejects ambiguous structural bytes. Literals are
// optional and their counters are indexed in declaration order.
func CompileQuotedPlan(spec QuotedSpec) (*QuotedPlan, error) {
	if spec.Quote == spec.Escape || len(spec.Literals) > 16 {
		return nil, errors.New("ragel: invalid quoted plan")
	}
	p := new(QuotedPlan)
	for b, tag := range spec.Tags {
		p.text[b] = uint16(tag)
	}
	p.text[spec.Quote] = quoteTextMark
	p.text[spec.Escape] = quoteTextEscape
	for j, alphabet := range []string{spec.Outside, spec.Open, spec.Close, spec.Space} {
		for i := 0; i < len(alphabet); i++ {
			c := alphabet[i]
			if c >= 128 || c == spec.Quote || c == spec.Escape || p.class[c] != 0 && p.class[c] != byte(j+1) {
				return nil, errors.New("ragel: ambiguous quoted alphabet")
			}
			p.class[c] = byte(j + 1)
		}
	}
	p.class[spec.Quote] = quotedMark
	p.class[spec.Escape] = quotedEscape
	if len(spec.Literals) != 0 {
		decl := make([]LiteralBit, len(spec.Literals))
		for i, s := range spec.Literals {
			decl[i] = LiteralBit{Bit: i, Text: s}
			p.lens[i] = len(s)
		}
		var err error
		p.literals, err = CompileLiteralMask(decl)
		if err != nil {
			return nil, err
		}
	}
	// At the root, a byte with no outgoing edge cannot start a literal.
	// Derive this fact from the compiled alphabet so folding and even
	// one-byte literals have exactly the same meaning as Step.
	for i, class := range p.class {
		live := class == quotedOpen
		if m := p.literals; m != nil {
			next, _, _ := m.Step(0, byte(i))
			live = live || next != 0
		}
		if live {
			p.text[i] |= quoteTextCount
		}
	}
	p.jsonSpaces = spec.Quote == '"' && spec.Escape == '\\'
	for i, class := range p.class {
		if (class == quotedSpace) != jsonSpace(byte(i)) {
			p.jsonSpaces = false
			break
		}
	}
	return p, nil
}

// QuotedSpan excludes the surrounding delimiters. End is exclusive.
// Next is the first non-space offset following the closing delimiter.
// An unterminated fragment ends at the input limit with Closed false.
type QuotedSpan struct {
	Start, End, Next int
	Tags             byte
	Closed, Escaped  bool
}

// QuotedCursor walks the input once. Peak is the largest nesting depth
// before an illegal outside byte or unmatched close. Bad is its offset,
// or -1. It is a lexical summary, not a document validity decision.
type QuotedCursor struct {
	word              QuotedWord
	plan              *QuotedPlan
	data              []byte
	pos, depth, limit int
	state             uint16
	Peak, Bad         int
}

// QuoteCounts holds the optional raw counters for one cursor. The first
// Next call clears it. Counts saturate at 65535.
type QuoteCounts struct {
	OpenBytes int // includes escaped and quoted opening delimiters
	Count     [16]uint16
	last      [16]int
}

// Quotes starts a field-local cursor. No state crosses an input boundary.
func (p *QuotedPlan) Quotes(data []byte) QuotedCursor {
	return QuotedCursor{plan: p, data: data, limit: len(data), Bad: -1}
}

// QuotesPrefix observes structure and literals in the first n bytes.
// A quote opened inside the prefix is allowed to close beyond it, so
// its full byte span and tags remain available. Other text past the
// limit never affects depth or counts. Negative lengths select zero.
func (p *QuotedPlan) QuotesPrefix(data []byte, n int) QuotedCursor {
	c := p.Quotes(data)
	c.limit = max(0, min(n, len(data)))
	return c
}

func (c *QuotedCursor) count(q *QuoteCounts, b byte, end int) {
	if end > c.limit {
		return
	}
	p := c.plan
	if p.class[b] == quotedOpen {
		q.OpenBytes++
	}
	if p.literals == nil {
		return
	}
	st, mask, _ := p.literals.Step(c.state, b)
	c.state = st
	for mask != 0 {
		n := bits.TrailingZeros64(mask)
		if end-p.lens[n] >= q.last[n] && q.Count[n] < 65535 {
			q.Count[n]++
			q.last[n] = end
		}
		mask &= mask - 1
	}
}

// Next returns the next quoted region. Pass nil to omit literal matching,
// or the same QuoteCounts throughout this view. Call until false to finish
// the shape and literal observations after the last quoted region.
func (c *QuotedCursor) Next(counts *QuoteCounts) (QuotedSpan, bool) {
	return c.next(counts, nil)
}

// NextRecord also reduces the same unquoted bytes and committed strings
// into a field-local, bounded JSONRecordIndex. Reset the index before use.
// Always drain this cursor even after a malformed record. Its lexical
// spans and counts remain available independently of record validity.
func (c *QuotedCursor) NextRecord(counts *QuoteCounts, record *JSONRecordIndex) (QuotedSpan, bool) {
	if record == nil || record.done {
		return c.next(counts, nil)
	}
	if c.plan == nil || !c.plan.jsonSpaces || c.limit != len(c.data) || record.size != len(c.data) {
		record.status |= Invalid
		return c.next(counts, nil)
	}
	record.units = JSONTextMarks{}
	q, ok := c.next(counts, record)
	if ok {
		record.quote(q.Start-1, q.End+1, q.Escaped, q.Closed)
	} else {
		record.Finish()
	}
	return q, ok
}

func (c *QuotedCursor) next(counts *QuoteCounts, record *JSONRecordIndex) (QuotedSpan, bool) {
	p := c.plan
	b := c.data
	i := c.pos
	c.word = QuotedWord{}
	if p == nil {
		return QuotedSpan{}, false
	}
	if i == 0 && counts != nil {
		*counts = QuoteCounts{}
	}
	for i < c.limit {
		ch := b[i]
		i++
		if counts != nil && (c.state != 0 || p.text[ch]&quoteTextCount != 0) {
			c.count(counts, ch, i)
		}
		what := p.class[ch]
		if what == quotedMark {
			q := QuotedSpan{Start: i}
			stop := quoteTextMark | quoteTextEscape
			if counts != nil {
				stop |= quoteTextCount
			}
			var tags uint16
			var word textTransition
			if p.words != nil {
				word.q = 1
			}
			for i < len(b) {
				var op uint16
				// An active literal consumes every raw byte. At the root
				// merge pairs until a lane requires its own transition.
				if word.q == 0 && (counts == nil || c.state == 0) {
					for len(b)-i >= 2 {
						first, second := p.text[b[i]], p.text[b[i+1]]
						if (first|second)&stop == 0 {
							tags |= first | second
							i += 2
							continue
						}
						op = first
						if first&stop == 0 {
							tags |= first
							i++
							op = second
						}
						break
					}
					if i == len(b) {
						break
					}
				}
				if op == 0 { // Active transition or last unpaired byte.
					op = p.text[b[i]]
				}
				if counts != nil {
					c.count(counts, b[i], i+1)
				}
				i++
				if op&quoteTextMark != 0 {
					q.Tags = byte(tags)
					q.End = i - 1
					q.Closed = true
					c.word = word.finish(p.words)
					for i < len(b) && p.class[b[i]] == quotedSpace {
						if counts != nil {
							c.count(counts, b[i], i+1)
						}
						i++
					}
					q.Next = i
					c.pos = i
					return q, true
				}
				if word.q != 0 {
					word.feed(p.words, b[i-1])
				}
				if op&quoteTextEscape != 0 {
					q.Escaped = true
					if i < len(b) {
						code := b[i]
						if word.q != 0 {
							word.feed(p.words, code)
						}
						if counts != nil {
							c.count(counts, code, i+1)
						}
						i++
						if record != nil && code == 'u' {
							// Consume only the confirmed hex prefix. An invalid
							// byte still belongs to the surrounding quote.
							var unit uint16
							start := i
							for i < len(b) && i-start < 4 {
								d := unhexByte(b[i])
								if d < 0 {
									break
								}
								unit = unit<<4 | uint16(d)
								if word.q != 0 {
									word.feed(p.words, b[i])
								}
								tags |= p.text[b[i]]
								if counts != nil {
									c.count(counts, b[i], i+1)
								}
								i++
							}
							if i-start == 4 {
								record.units.unit(unit)
							}
						}
					}
				} else {
					tags |= op
				}
			}
			q.Tags = byte(tags)
			q.End, q.Next, c.pos = i, i, i
			return q, true
		}
		if record != nil {
			record.outside(ch, i-1)
		}
		if c.Bad < 0 {
			switch what {
			case quotedOpen:
				c.depth++
				if c.depth > c.Peak {
					c.Peak = c.depth
				}
			case quotedClose:
				c.depth--
				if c.depth < 0 {
					c.Bad = i - 1
				}
			case quotedInvalid, quotedEscape:
				c.Bad = i - 1
			}
		}
	}
	c.pos = i
	return QuotedSpan{}, false
}
