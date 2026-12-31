package ragel

import (
	"errors"
	"unicode/utf8"
)

// PathSchema combines a segment grammar and an optional whole-path mask.
// The mask can observe literals that straddle a slash. Segment words and
// derived shape data never do. Window bounds the prefix projection only.
// CountBits optionally counts two masks of hits in that prefix.
type PathSchema struct {
	Segment      Schema
	Tags         [256]uint16
	TrackTags    uint16 // record the last position matching any of these tags
	Count        byte
	Whole        *LiteralMask
	Window       int
	CountBits    [2]uint64
	UUID, Base64 bool
}

const (
	PathDirectory Role = iota + 1
	PathLeaf
)

type PathPlan struct {
	segment              *GrammarPlan
	words                *pathWords
	decisions            pathDecisions
	table                [256]pathByte
	mask                 *LiteralMask
	window               int
	trackTags            uint16
	counters             [2]uint64
	uuid, base64, bounds bool
	fusedOrigin          bool
}

// CompilePathSchema accepts raw, role-aware segment productions and
// prior segment references. Late activation of a decoder on a segment
// whose role is unresolved is rejected at construction.
func CompilePathSchema(s PathSchema) (*PathPlan, error) {
	if s.Window < 0 || len(s.Segment.Grammar.Triggers) > 0 || s.Segment.Media != nil {
		return nil, errors.New("ragel: invalid path grammar or window")
	}
	plan, err := CompileSchema(s.Segment)
	if err != nil {
		return nil, err
	}
	p := &PathPlan{segment: plan, mask: s.Whole, window: s.Window, trackTags: s.TrackTags, counters: s.CountBits, uuid: s.UUID, base64: s.Base64}
	for _, n := range plan.nodes {
		switch n.op {
		case condBound:
			p.bounds = true
		case condDerivedBound, condDerivedWord, condDerivedClass, condMedia:
			return nil, errors.New("ragel: path segment depends on an unavailable view")
		}
	}
	p.words = compilePathWords(&plan.lex, s.Segment.Words)
	p.decisions = compilePathDecisions(plan)
	p.compileSteps(&s.Tags, s.Count)
	p.fusedOrigin = p.base64 && p.words != nil && !p.bounds && p.mask != nil && p.mask.rowShift == 0
	return p, nil
}

func pathSextet(c byte) byte {
	switch {
	case c >= 'a' && c <= 'z':
		return 26 + c - 'a'
	case c >= 'A' && c <= 'Z':
		return c - 'A'
	case c >= '0' && c <= '9':
		return 52 + c - '0'
	case c == '+' || c == '-':
		return 62
	case c == '/' || c == '_':
		return 63
	default:
		return 255
	}
}

// PathFacts describe committed input, including slashes. Last and
// WindowLast are terminal masks, not accumulated substring matches.
type PathFacts struct {
	LastTagEnd                         int // exclusive position relative to the path, zero if absent
	Mask                               [4]uint64
	Tags                               uint16
	Seen, Last, WindowSeen, WindowLast uint64
	Counts                             [2]int
	Exports                            uint64
	Bytes                              int
	WindowByte                         byte
}

// PathSegment offsets are absolute and exclude separators. Index
// ignores leading slashes but counts empty interior positions. More
// requires an actual following nonempty segment. Terminated also
// includes trailing slashes. EncodedText describes a printable prefix,
// not the validity of arbitrary decoded content.
type PathSegment struct {
	Start, End, Index, Count                            int
	Words, Facts                                        uint64
	Classes                                             Class
	Tags                                                uint16
	First, Last                                         byte
	More, Terminated, UUID, Base64, EncodedText, Padded bool
}

func (e *PathSegment) Has(id FactID) bool { return e.Facts&idBit(uint64(id)) != 0 }

type pathPart struct {
	sealed     bool
	e          PathSegment
	names      wordState
	boundaries uint32
	node       uint16
	lastKind   byte
	pathSpelling
}

// PathReader delays one nonempty segment until it can commit the
// directory/leaf role. A separator run requires just one counter.
type PathReader struct {
	plan       *PathPlan
	part       pathPart
	facts      PathFacts
	start, gap int
	ac         uint16
	have, done bool
}

func (r *PathReader) Reset(p *PathPlan, offset int) error {
	if p == nil {
		return errGrammarLifecycle
	}
	if offset < 0 {
		return errGrammarOffset
	}
	*r = PathReader{plan: p, start: offset}
	return nil
}
func (r *PathReader) Status() GrammarStatus {
	if r.done || r.plan == nil {
		return 0
	}
	if r.have {
		return Partial | Pending
	}
	return Partial
}
func (r *PathReader) Facts() PathFacts { return r.facts }

// put advances both whole-path and segment state. The byte that resolves
// a directory also belongs to the next segment, including at a chunk cut.
func (r *PathReader) put(c byte, out *PathSegment) (ready bool) {
	pos := r.start + r.facts.Bytes
	p := r.plan
	v := &r.facts
	v.Bytes++
	t := p.table[c]
	v.Mask[c>>6] |= 1 << (c & 63)
	v.Tags |= t.tags
	if t.tags&p.trackTags != 0 {
		v.LastTagEnd = v.Bytes
	}
	if p.mask != nil {
		m := p.mask
		r.ac = m.trans[int(r.ac)<<(m.rowShift&literalShiftMask)|int(t.symbol)]
		v.Last = m.output[r.ac>>(m.outputShift&literalShiftMask)][0]
		v.Seen |= v.Last
	}
	if v.Bytes <= p.window {
		v.WindowByte = c
		v.WindowLast = v.Last
		v.WindowSeen |= v.Last
		if v.Last&p.counters[0] != 0 {
			v.Counts[0]++
		}
		if v.Last&p.counters[1] != 0 {
			v.Counts[1]++
		}
	}
	// A captured target consumes only whole-path facts, including
	// byte tags. It never starts or commits a segment production.
	if out == nil {
		return false
	}
	if c == '/' {
		if r.have {
			r.gap++
		}
		return false
	}
	if !r.have || r.gap != 0 {
		index := 0
		if r.have {
			index = r.part.e.Index + r.gap
			r.commit(out, true)
			ready = true
		}
		r.gap = 0
		r.have = true
		r.part = pathPart{e: PathSegment{Index: index, Start: pos, First: c}, pathSpelling: pathSpelling{bad64: !p.base64}}
	}
	r.part.consume(p, t, c, pos)
	return ready
}

// Next consumes up to and including the first byte needed to resolve
// the previous segment. Advance by used even when no event was emitted.
// The final segment may thus be delivered with used == 0 on final input.
func (r *PathReader) Next(chunk []byte, final bool, out *PathSegment) (used int, ok bool, err error) {
	if r.plan == nil || r.done || out == nil {
		return 0, false, errGrammarLifecycle
	}
	if len(chunk) > startUnset-r.start-r.facts.Bytes {
		return 0, false, errGrammarOffset
	}
	for _, c := range chunk {
		used++
		if r.put(c, out) {
			return used, true, nil
		}
	}
	if final {
		r.done = true
		if r.have {
			r.commit(out, false)
			ok = true
		}
	}
	return
}

// Segment projects a single already framed component; slash is data.
func (p *PathPlan) Segment(b []byte) PathSegment {
	var r PathReader
	r.plan = p
	if len(b) == 0 {
		return PathSegment{}
	}
	r.part.e.First = b[0]
	r.part.bad64 = !p.base64
	for i, c := range b {
		r.part.consume(p, p.table[c], c, i)
	}
	var e PathSegment
	r.commit(&e, false)
	return e
}

// Both the path and the segment consume the same compiled byte action.
func (a *pathPart) consume(p *PathPlan, t pathByte, c byte, pos int) {
	e := &a.e
	i := pos - e.Start
	e.End = pos + 1
	e.Last = c
	e.Tags |= t.tags
	e.Count += int(t.count)
	if w := p.words; w != nil {
		if i == 0 || a.node != 0 {
			a.node = w.next[a.node|uint16(t.word)]
			e.Words |= w.end[a.node>>w.shift].prefix
		}
	} else if p.segment.lex.ids != 0 {
		ident := grammarIdent(c)
		if !ident {
			e.Words |= a.names.right
		}
		a.names.right = 0
		e.Words |= a.names.step(&p.segment.lex, c, i, ident, e.Words)
	}
	if p.bounds {
		v := ViewFacts{Boundaries: a.boundaries}
		a.lastKind = observeGrammarByte(&v, c, i, grammarIdent(c), a.lastKind)
		a.boundaries = v.Boundaries
	}
	a.advanceShape(t, c, i)
}

func (r *PathReader) commit(out *PathSegment, more bool) {
	a := &r.part
	e := &a.e
	n := e.End - e.Start
	e.More = more
	if a.sealed {
		*out = *e
		return
	}
	a.sealed = true
	e.Terminated = r.gap != 0
	e.UUID = r.plan.uuid && n == 36 && a.invalidUUID == 0
	e.Padded = a.pad != 0
	if r.plan.base64 && !a.bad64 && n-int(a.pad) >= 2 && n%4 != 1 && (a.pad == 0 || n%4 == 0) {
		e.Base64 = true
		e.EncodedText = n-int(a.pad) >= 8 && printablePathHead(a.b64)
	}
	p := r.plan.segment
	if w := r.plan.words; w != nil {
		e.Words |= w.end[a.node>>w.shift].exact | w.suffix[w.alpha[e.Last]]
	} else {
		e.Words |= a.names.right | a.names.suffix
	}
	e.Classes = p.lex.classify(e.Words)
	if len(p.rules) != 0 {
		if d := &r.plan.decisions; e.Words == 0 && d.empty != nil {
			row := &d.empty[(r.facts.Exports&d.mask)>>d.shift]
			e.Facts = row[0]
			if e.Terminated {
				e.Facts = row[1]
			}
		} else {
			role := PathLeaf
			if e.Terminated {
				role = PathDirectory
			}
			e.Facts = p.pathResult(role, r.facts.Exports, e.Words, e.Classes, a.boundaries)
		}
		r.facts.Exports |= e.Facts & p.exports
	}
	*out = *e
}

func printablePrefix(b []byte) bool {
	for len(b) > 0 {
		if b[0] < utf8.RuneSelf {
			c := b[0]
			if c < 32 && c != '\r' && c != '\n' && c != '\t' || c == 127 {
				return false
			}
			b = b[1:]
			continue
		}
		if !utf8.FullRune(b) {
			return true
		}
		_, n := utf8.DecodeRune(b)
		if n == 1 {
			return false
		}
		b = b[n:]
	}
	return true
}
