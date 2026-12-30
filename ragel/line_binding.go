package ragel

import (
	"errors"
	"math/bits"
	"strings"
)

// LineBindingSpec joins an explicitly delimited key to the first value
// line following one empty separator. Matching of markers is folded,
// identity of captured keys is byte-exact. A malformed separator can
// itself be the start of the next record. Marks cover the entire input.
type LineBindingSpec struct {
	Marker, Open, Required, Forbidden string
	Close                             byte
	Trim                              string
	Marks                             []LiteralBit
	Keys, Values                      *AtomPlan
	MaxNames, MaxKeyBytes             int
}

const (
	bindingMarker uint64 = 1 << iota
	bindingOpen
	bindingRequired
	bindingForbidden
	maxBindingNames = 16
)

type LineBindingPlan struct {
	marker           string
	literals         *LiteralMask
	keys, values     *AtomPlan
	trim             [256]bool
	close            byte
	required         uint64
	widths           [4]int
	maxNames, maxKey int
}

// CompileLineBinding combines the record and aggregate terms in one AC
// table. Binding state can be attached to a framing cursor or used alone.
func CompileLineBinding(s LineBindingSpec) (*LineBindingPlan, error) {
	if s.Keys == nil || s.Keys.words == nil || s.Values == nil || s.Values.words == nil || s.Marker == "" || s.Open == "" || s.Close == '\n' ||
		s.MaxNames < 1 || s.MaxNames > maxBindingNames || s.MaxKeyBytes < 1 || s.MaxKeyBytes > 1<<20 {
		return nil, errors.New("ragel: invalid line binding specification")
	}
	p := &LineBindingPlan{marker: s.Marker, keys: s.Keys, values: s.Values, close: s.Close, maxNames: s.MaxNames, maxKey: s.MaxKeyBytes}
	for i := 0; i < len(s.Trim); i++ {
		c := s.Trim[i]
		if s.Values.chars[c] || s.Values.decimal > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.') {
			return nil, errors.New("ragel: padding overlaps binding token")
		}
		p.trim[c] = true
	}
	var terms []LiteralBit
	for i, w := range []string{s.Marker, s.Open, s.Required, s.Forbidden} {
		if strings.Contains(w, "\n") {
			return nil, errors.New("ragel: binding term crosses a line")
		}
		p.widths[i] = len(w)
		if w != "" {
			terms = append(terms, LiteralBit{Bit: i, Text: w})
		}
	}
	if s.Required != "" {
		p.required = bindingRequired
	}
	for _, m := range s.Marks {
		if m.Bit < 0 || m.Bit >= 64 || strings.Contains(m.Text, "\n") {
			return nil, errors.New("ragel: invalid binding mark")
		}
		m.Bit += 64
		terms = append(terms, m)
	}
	mask, err := CompileLiteralMask(terms)
	if err != nil {
		return nil, err
	}
	p.literals = mask
	return p, nil
}

// LineBinding is a detached occurrence. First always refers to the
// earliest row for this exact spelling, including an empty first value.
type LineBinding struct {
	Key, Value, First             AtomFacts
	KeySpan, ValueSpan, FirstSpan GrammarSpan
	Repeated                      bool
}

type LineBindingFacts struct {
	Next, Rows, Names int
	Marks             uint64
	Status            GrammarStatus
}

type bindingName struct {
	width int
	short [32]byte
	long  []byte
}

func (n *bindingName) at(i int) byte {
	if i < len(n.short) {
		return n.short[i]
	}
	return n.long[i-len(n.short)]
}
func (n *bindingName) append(c byte) {
	if n.width < len(n.short) {
		n.short[n.width] = c
	} else {
		n.long = append(n.long, c)
	}
	n.width++
}
func (n *bindingName) clear() {
	clear(n.short[:])
	clear(n.long)
	n.long = n.long[:0]
	n.width = 0
}

type bindingSlot struct {
	name  bindingName
	value AtomFacts
	span  GrammarSpan
}

const (
	bindingSeek uint8 = iota
	bindingHeader
	bindingBlank
	bindingValue
)

// LineBindingReader compares key bytes with a bounded set of live
// candidates while consuming them. There is no EOF lookup in the input.
// Only distinct keys up to the declared budget are kept, never values.
type LineBindingReader struct {
	p                                      *LineBindingPlan
	f                                      LineBindingFacts
	base, after                            int
	ac                                     uint16
	keyStart, keyEnd, valueStart, valueEnd int
	tags                                   uint64
	state                                  uint8
	key, value                             atomCursor
	matches                                uint16
	candidate                              bindingName
	slots                                  [maxBindingNames]bindingSlot
	done, over                             bool
}

func (r *LineBindingReader) Reset(p *LineBindingPlan, base int) error {
	if p == nil || p.literals == nil {
		return errGrammarLifecycle
	}
	if base < 0 {
		return errGrammarOffset
	}
	r.erase()
	r.p, r.base, r.f = p, base, LineBindingFacts{Next: base}
	r.state, r.ac, r.done = bindingSeek, 0, false
	return nil
}
func (r *LineBindingReader) erase() {
	for i := 0; i < r.f.Names; i++ {
		r.slots[i].name.clear()
		r.slots[i].value = AtomFacts{}
		r.slots[i].span = GrammarSpan{}
	}
	r.candidate.clear()
	r.key, r.value = atomCursor{}, atomCursor{}
}
func (r *LineBindingReader) Facts() LineBindingFacts {
	f := r.f
	if r.p != nil && !r.done {
		f.Status |= Partial
		if r.ac != 0 || r.state != bindingSeek {
			f.Status |= Pending
		}
	}
	return f
}
func (r *LineBindingReader) Feed(src []byte, final bool, emit func(LineBinding)) error {
	if r.p == nil || r.done {
		return errGrammarLifecycle
	}
	if len(src) > int(^uint(0)>>1)-r.f.Next {
		return errGrammarOffset
	}
	for _, c := range src {
		r.push(c, emit)
	}
	if final {
		r.finish(emit)
	}
	return nil
}

func (r *LineBindingReader) push(c byte, emit func(LineBinding)) {
	pos := r.f.Next
	r.f.Next++
	if c == '\n' {
		r.end(pos, emit)
		r.ac = 0
		return
	}
	var tags, marks uint64
	r.ac, tags, marks = r.p.literals.Step(r.ac, c)
	r.f.Marks |= marks
	r.accept(pos, c, tags, emit)
}

func (r *LineBindingReader) accept(pos int, c byte, tags uint64, emit func(LineBinding)) {
	switch r.state {
	case bindingValue:
		if r.p.trim[c] {
			return
		}
		if r.value.n == 0 {
			r.valueStart = pos
		} else if r.valueEnd < pos {
			// Embedded padding cannot be part of any declared token. Count
			// the gap without buffering or replaying it.
			r.value.n += pos - r.valueEnd
			r.value.invalid = true
			r.value.trie = 0
		}
		r.value.put(r.p.values, c)
		r.valueEnd = pos + 1
		return
	case bindingBlank:
		if r.p.trim[c] {
			return
		}
		r.state = bindingSeek
	}
	if r.state == bindingSeek {
		if tags&bindingMarker != 0 {
			r.state = bindingHeader
			r.keyStart, r.keyEnd, r.after = -1, -1, pos+1
			r.over = false
			r.tags = 0
		}
		return
	}
	// An attribute must start after the marker. Keep the aggregate AC
	// state intact for marks that include the marker itself.
	if tags != 0 {
		r.tags |= tags & r.validTerms(pos)
	}
	if r.keyStart < 0 {
		if r.tags&bindingOpen != 0 {
			r.keyStart = pos + 1
			r.key.reset()
			r.candidate.clear()
			r.matches = uint16((1 << r.f.Names) - 1)
		}
		return
	}
	if r.keyEnd >= 0 {
		return
	}
	if c == r.p.close {
		r.keyEnd = pos
		return
	}
	i := r.candidate.width
	if i == r.p.maxKey {
		r.over = true
		return
	}
	for m := r.matches; m != 0; m &= m - 1 {
		j := bits.TrailingZeros16(m)
		old := &r.slots[j].name
		if i >= old.width || old.at(i) != c {
			r.matches &^= 1 << j
		}
	}
	r.candidate.append(c)
	r.key.put(r.p.keys, c)
}

func (r *LineBindingReader) validTerms(pos int) uint64 {
	var out uint64
	for i, w := range r.p.widths {
		if pos-r.after+1 >= w {
			out |= 1 << i
		}
	}
	return out
}

func (r *LineBindingReader) end(pos int, emit func(LineBinding)) {
	switch r.state {
	case bindingHeader:
		if r.tags&(r.p.required|bindingForbidden) == r.p.required && r.keyStart >= 0 && r.keyEnd > r.keyStart {
			r.state = bindingBlank
			return
		}
	case bindingBlank:
		r.state = bindingValue
		r.value.reset()
		r.valueStart, r.valueEnd = pos+1, pos+1
		return
	case bindingValue:
		r.commit(emit)
	}
	r.state = bindingSeek
}
func (r *LineBindingReader) span(a, b int) GrammarSpan {
	return GrammarSpan{RawStart: a, RawEnd: b, Start: a - r.base, End: b - r.base}
}
func (r *LineBindingReader) commit(emit func(LineBinding)) {
	if r.over {
		r.f.Status |= Overflow
		return
	}
	r.f.Rows++
	v := r.value.facts(r.p.values)
	span := r.span(r.valueStart, r.valueEnd)
	slot := r.f.Names
	for m := r.matches; m != 0; m &= m - 1 {
		i := bits.TrailingZeros16(m)
		if r.slots[i].name.width == r.candidate.width {
			slot = i
			break
		}
	}
	if slot >= r.p.maxNames {
		r.f.Status |= Truncated
		return
	}
	e := &r.slots[slot]
	same := slot < r.f.Names
	if !same {
		r.f.Names++
		e.name, r.candidate = r.candidate, e.name
		e.value, e.span = v, span
	}
	if emit != nil {
		emit(LineBinding{Key: r.key.facts(r.p.keys), KeySpan: r.span(r.keyStart, r.keyEnd), Value: v, ValueSpan: span, First: e.value, FirstSpan: e.span, Repeated: same})
	}
}
func (r *LineBindingReader) finish(emit func(LineBinding)) {
	if r.state == bindingValue {
		r.commit(emit)
	}
	r.done = true
	r.erase()
}
