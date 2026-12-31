package ragel

import (
	"errors"
	"fmt"
	"unicode"
)

// ColumnForms compiles independent finite languages over one ordered
// symbol stream. A partitioned union keeps the expression IDs stable
// without requiring a Cartesian product across unrelated first bytes.
type ColumnForms struct {
	sourceFlags [256]byte
	letters     byte
	table       *TabularSpec
	host        *HostPlan
	hostSlots   [16]uint8
	groups      []columnFormGroup
	spans       []ColumnSpanSpec
	matches     []ColumnEquality
	nested      []*NestedColumnPlan
	limit       int
	symbols     *SymbolMap
	record      *ColumnRecordSpec
}
type columnFormGroup struct {
	machine *ASCIIClassifier
	shift   uint8
}
type ColumnFormsSpec struct {
	// Reserved disallows a literal source byte from impersonating a mapped
	// symbol. Count is an independent tally over the physical input.
	Reserved, Count string
	// OtherLetters optionally supplies a separate class for Unicode letters
	// outside the configured script map. It must be reserved on the wire.
	OtherLetters byte
	Table        *TabularSpec
	Hosts        *HostColumns
	// Symbols optionally maps a UTF-8 spelling for closed forms and a
	// record suffix. Captures always refer to unmodified source offsets.
	Symbols *SymbolMap
	Record  *ColumnRecordSpec
	Forms   []string
	Spans   []ColumnSpanSpec
	Equal   []ColumnEquality
	Nested  []*NestedColumnPlan
	Limit   int
}

// Head consumes an anchored prefix (including the opening delimiter).
// Value is the following maximal nonempty token. A tail, when present,
// must start exactly at the first byte after the value. Capture is
// bounded to one candidate, without searching the input after commit.
type ColumnSpanSpec struct {
	Head, Value, Tail *ASCIIClassifier
	Name              *SpellingPlan
}
type ColumnEquality struct {
	Left, Right int
	// FoldInitial allows capitalized property references. All later bytes still have to match exactly.
	FoldInitial bool
}
type ColumnCapture struct {
	Start, End, Through int
	Name                SpellingFacts
	Valid               bool
}

// ColumnRecordSpec starts a record immediately following a closed head.
type ColumnRecordSpec struct {
	// QuotedClass maps nonzero, preclassified symbols within a value
	// to representatives from the record plan's printable alphabet.
	// Prefixes, keys and structural bytes are never rewritten.
	QuotedClass [256]byte
	Head        *ASCIIClassifier
	Plan        *RecordPlan
}
type ColumnFormsResult struct {
	Table                TableSummary
	Hosts                [2]HostIdentity
	Record               RecordViewFacts
	RecordStart, Count   int
	Width                int
	Status               GrammarStatus
	Forms, Equal, Nested uint64
	Spans                [16]ColumnCapture
}
type columnSpanProgress struct {
	head, item, tail uint16
	start            int
	name             spellingState
}
type columnBoundPair struct {
	buffer      [64]byte
	left, right int
	different   bool
}

// columnAlphabet contains only the finite-language state. It can be
// forked at a declared symbol boundary without replaying any prefix.
type columnAlphabet struct {
	states   [64]uint16
	state    uint8
	scalar   rune
	unmapped bool
}

type ColumnFormReader struct {
	table tableState
	hosts *[2]hostKeyReader
	p     *ColumnForms
	out   ColumnFormsResult
	columnAlphabet
	pending [16]columnSpanProgress
	equal   [4]columnBoundPair
	nested  [4]nestedColumnReader
	seen    int
	started bool
	record  *recordColumn
	prefix  uint16
	extent  int
}

func CompileColumnForms(s ColumnFormsSpec) (*ColumnForms, error) {
	if s.Limit <= 0 || len(s.Forms) > 64 || len(s.Spans) > 16 || len(s.Equal) > 4 || len(s.Nested) > 4 ||
		len(s.Forms)+len(s.Spans)+len(s.Nested) == 0 && s.Table == nil {
		return nil, errors.New("ragel: invalid form summary limits")
	}
	p := &ColumnForms{limit: s.Limit, spans: append([]ColumnSpanSpec(nil), s.Spans...), matches: append([]ColumnEquality(nil), s.Equal...), nested: append([]*NestedColumnPlan(nil), s.Nested...)}
	p.symbols = s.Symbols
	for i := 0; i < len(s.Reserved); i++ {
		p.sourceFlags[s.Reserved[i]] |= 1
	}
	for i := 0; i < len(s.Count); i++ {
		p.sourceFlags[s.Count[i]] |= 2
	}
	if t := s.Table; t != nil {
		if !t.valid() {
			return nil, errors.New("ragel: incomplete table declaration")
		}
		spec := *t
		p.table = &spec
	}
	if s.OtherLetters != 0 {
		if s.Symbols == nil || p.sourceFlags[s.OtherLetters]&1 == 0 {
			return nil, errors.New("ragel: unreserved symbol for letters")
		}
		p.letters = s.OtherLetters
	}
	if h := s.Hosts; h != nil {
		if h.Plan == nil || len(h.Spans) == 0 || len(h.Spans) > 2 {
			return nil, errors.New("ragel: missing or excessive host columns")
		}
		p.host = h.Plan
		for index, i := range h.Spans {
			if i < 0 || i >= len(p.spans) || p.hostSlots[i] != 0 {
				return nil, errors.New("ragel: invalid host capture")
			}
			p.hostSlots[i] = uint8(index + 1)
		}
	}
	if s.Record != nil {
		v := *s.Record
		if v.Plan == nil || v.Head == nil || len(v.Head.output) < 2 || v.Head.output[1] != 0 {
			return nil, errors.New("ragel: invalid record column")
		}
		for code, value := range v.QuotedClass {
			if value != 0 && (code >= 32 || value < ' ' || value >= 127 || value == '"' || value == '\\' || p.sourceFlags[code]&1 == 0) {
				return nil, errors.New("ragel: invalid mapped record value")
			}
		}
		p.record = &v
	}
	for _, v := range p.spans {
		if v.Head == nil || v.Value == nil || v.Value.output[1] != 0 || v.Tail != nil && v.Tail.output[1] != 0 {
			return nil, errors.New("ragel: invalid span declaration")
		}
	}
	for _, v := range p.matches {
		if v.Left < 0 || v.Right <= v.Left || v.Right >= len(s.Spans) {
			return nil, errors.New("ragel: invalid span comparison")
		}
	}
	for _, v := range p.nested {
		if v == nil {
			return nil, errors.New("ragel: missing nested grammar")
		}
	}
	// Keep source and instruction budgets local to each DFA. The number
	// of split groups cannot exceed the output bit width.
	var add func([]string, int) error
	add = func(exprs []string, shift int) error {
		if len(exprs) == 0 {
			return nil
		}
		c, err := CompileASCIIClassifier(exprs, 1024)
		if err == nil {
			p.groups = append(p.groups, columnFormGroup{c, uint8(shift)})
			return nil
		}
		if len(exprs) == 1 {
			return fmt.Errorf("column form %d: %w", shift, err)
		}
		mid := len(exprs) / 2
		if err := add(exprs[:mid], shift); err != nil {
			return err
		}
		return add(exprs[mid:], shift+mid)
	}
	if err := add(s.Forms, 0); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *ColumnForms) Reader() *ColumnFormReader {
	r := &ColumnFormReader{p: p}
	if p != nil && p.host != nil {
		r.hosts = new([2]hostKeyReader)
	}
	if p != nil && p.record != nil {
		r.record = &recordColumn{bank: make([]byte, 64*255)}
	}
	return r
}
func (r *ColumnFormReader) BeginRegion(width int, variant uint64) {
	*r = ColumnFormReader{p: r.p, record: r.record, hosts: r.hosts, started: true, out: ColumnFormsResult{Width: width, Status: Pending}}
	if r.p == nil || width < 0 || variant != 0 {
		r.out.Status = Invalid
		return
	}
	if r.p.table != nil {
		r.table = tableState{state: 1, atStart: true}
	}
	if width > r.p.limit {
		r.out.Status = Overflow
		return
	}
	if r.hosts != nil {
		for i := range r.hosts {
			r.hosts[i] = hostKeyReader{host: r.p.host.Start()}
		}
	}
	if r.record != nil {
		*r.record = recordColumn{bank: r.record.bank}
		r.prefix = 1
	}
	for i := range r.p.groups {
		r.states[i] = 1
	}
	for i, m := range r.p.spans {
		x := &r.pending[i]
		x.head = 1
		if m.Head.output[1] != 0 {
			x.startItem(m, 0)
		}
	}
	for i, m := range r.p.nested {
		r.nested[i].start(m)
	}
}
func (x *columnSpanProgress) startItem(s ColumnSpanSpec, at int) {
	x.start, x.item = at, 1
	if s.Name != nil {
		x.name = s.Name.start()
	}
}
func (r *ColumnFormReader) ConsumeSymbol(v RegionSymbol) bool {
	if r.out.Status != Pending {
		return false
	}
	if v.Offset != r.seen || v.Offset >= r.out.Width {
		r.out.Status = Invalid
		return false
	}
	r.seen++
	if flags := r.p.sourceFlags[v.Byte]; flags != 0 {
		if flags&1 != 0 {
			r.unmapped = true
		}
		if flags&2 != 0 {
			r.out.Count++
		}
	}
	if !r.unmapped {
		r.mapped(v.Byte)
	}
	for i, s := range r.p.spans {
		r.acceptSpan(i, s, v)
	}
	for i := range r.p.nested {
		r.nested[i].put(v.Byte)
	}
	return true
}
func (r *columnAlphabet) decode(p *ColumnForms, b byte) (byte, bool) {
	if m := p.symbols; m != nil {
		r.state = stepUTF8State(r.state, b)
		if r.state == 12 {
			r.unmapped = true
			return 0, false
		}
		if b >= 128 {
			switch {
			case b < 192:
				r.scalar = r.scalar<<6 | rune(b&63)
			case b < 224:
				r.scalar = rune(b & 31)
			case b < 240:
				r.scalar = rune(b & 15)
			default:
				r.scalar = rune(b & 7)
			}
			if r.state != 0 {
				return 0, false
			}
			value := m.other
			if page := m.pages[r.scalar>>8]; page != nil {
				value = page[byte(r.scalar)]
			}
			if value.Class != 0 && p.letters != 0 && unicode.IsLetter(r.scalar) {
				value = SymbolValue{Byte: p.letters}
			}
			if value.Class != 0 {
				r.unmapped = true
				return 0, false
			}
			b = value.Byte
		}
	}
	return b, true
}

func (r *columnAlphabet) transfer(p *ColumnForms, b byte) {
	for i, k := range p.groups {
		if q := r.states[i]; q != 0 {
			r.states[i] = k.machine.next[q][b]
		}
	}
}
func (r *columnAlphabet) accepted(p *ColumnForms) (forms uint64) {
	if r.state != 0 || r.unmapped {
		return 0
	}
	for i, k := range p.groups {
		forms |= k.machine.output[r.states[i]] << k.shift
	}
	return
}

func (r *ColumnFormReader) mapped(b byte) {
	b, ok := r.decode(r.p, b)
	if !ok {
		return
	}
	if r.p.table != nil {
		r.table.put(r.p.table, b)
	}
	r.transfer(r.p, b)
	if spec := r.p.record; spec != nil {
		if r.prefix != 0 {
			r.prefix = spec.Head.next[r.prefix][b]
			if spec.Head.output[r.prefix] != 0 {
				r.prefix = 0
				r.out.RecordStart = r.seen
			}
		} else if r.out.RecordStart > 0 {
			c, p := r.record, spec.Plan
			if r.extent == 0 {
				c.begin(p, b)
			} else if c.active {
				quoted := c.r.mode == recordQuoted
				if quoted && spec.QuotedClass[b] != 0 {
					b = spec.QuotedClass[b]
				}
				c.active = r.extent < p.maxBytes && c.r.step(p, c.bank, b, r.extent, 0, nil) && c.r.mode != recordOff
				if quoted && b == '"' {
					c.count++
				}
			}
			r.extent++
		}
	}
}
func (r *ColumnFormReader) acceptSpan(i int, s ColumnSpanSpec, v RegionSymbol) {
	x := &r.pending[i]
	if x.head != 0 {
		x.head = s.Head.next[x.head][v.Byte]
		if x.head != 0 && s.Head.output[x.head] != 0 && (x.item == 0 || x.start == v.Offset) && x.tail == 0 {
			x.startItem(s, r.seen)
			return
		}
	}
	if x.item != 0 {
		prior := x.item
		x.item = s.Value.next[prior][v.Byte]
		if x.item != 0 {
			if j := r.p.hostSlots[i]; j > 0 {
				r.hosts[j-1].put(v.Byte)
			}
			if s.Name != nil {
				x.name.push(s.Name, v.Byte)
			}
			for j, rule := range r.p.matches {
				eq := &r.equal[j]
				switch i {
				case rule.Left:
					if eq.left >= len(eq.buffer) {
						r.out.Status = Overflow
						return
					}
					eq.buffer[eq.left] = v.Byte
					eq.left++
				case rule.Right:
					if eq.right >= eq.left || !(eq.buffer[eq.right] == v.Byte || (eq.right == 0 && rule.FoldInitial && eq.buffer[0]|32 >= 'a' && eq.buffer[0]|32 <= 'z' && eq.buffer[0]|32 == v.Byte|32)) {
						eq.different = true
					}
					eq.right++
				}
			}
			if s.Value.output[x.item] != 0 {
				r.out.Spans[i] = ColumnCapture{Start: x.start, End: r.seen, Through: r.seen, Valid: s.Tail == nil}
				if s.Name != nil {
					r.out.Spans[i].Name = x.name.finish(s.Name)
				}
			}
			return
		}
		if s.Tail != nil && s.Value.output[prior] != 0 {
			x.tail = 1
		}
	}
	if x.tail != 0 {
		x.tail = s.Tail.next[x.tail][v.Byte]
		if x.tail != 0 && s.Tail.output[x.tail] != 0 {
			r.out.Spans[i].Valid = true
			r.out.Spans[i].Through = r.seen
		}
	}
}
func (r *ColumnFormReader) EndRegion() {
	if r.out.Status != Pending {
		return
	}
	if r.seen != r.out.Width {
		r.out.Status = Invalid
		return
	}
	if r.p.table != nil {
		if r.state != 0 || r.unmapped {
			r.out.Table.Status = Invalid
		} else {
			r.out.Table = r.table.finish(r.p.table)
		}
	}
	if r.state == 0 && !r.unmapped {
		r.out.Forms = r.accepted(r.p)
		if c := r.record; c != nil && r.out.RecordStart > 0 && c.checked {
			v := &r.out.Record
			v.Checked = true
			v.SubspanCount = c.count
			v.HasRootScalar = c.r.rootScalar
			if c.r.closed == r.extent && r.extent > 1 && r.seen-r.out.RecordStart <= r.p.record.Plan.maxBytes {
				v.AcceptedProfiles = c.r.live
				v.RootArray = c.r.stack[0].array
			}
		}
	}
	if r.hosts != nil {
		for i, j := range r.p.hostSlots {
			if j > 0 && r.out.Spans[i].Valid && r.hosts[j-1].host.n == r.out.Spans[i].End-r.out.Spans[i].Start {
				r.out.Hosts[j-1] = r.hosts[j-1].finish()
			}
		}
	}
	for i, c := range r.p.matches {
		e := &r.equal[i]
		a, b := r.out.Spans[c.Left], r.out.Spans[c.Right]
		if a.Valid && b.Valid && a.End <= b.Start && !e.different && e.left == e.right && e.left == a.End-a.Start && e.right == b.End-b.Start {
			r.out.Equal |= 1 << i
		}
		clear(e.buffer[:])
	}
	for i := range r.p.nested {
		if r.nested[i].closed() {
			r.out.Nested |= 1 << i
		}
	}
	r.out.Status = 0
}
func (r *ColumnFormReader) Result() ColumnFormsResult {
	if r.out.Status != 0 || r.p == nil || !r.started {
		s := r.out.Status
		if r.p == nil || !r.started {
			s = Invalid
		}
		return ColumnFormsResult{Width: r.out.Width, Status: s}
	}
	return r.out
}
