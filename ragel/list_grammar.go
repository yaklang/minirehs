package ragel

import "errors"

// ListSchema binds compact raw-field projections to List framing.
// Fragment is evaluated only if the key did not acquire an '='. Its
// conditions may use roles, words, classes and raw boundaries. Independent
// value forms can be requested at a particular pair (e.g. at a quota).
type ListSchema struct {
	Fields        ListSpec
	Fragment      Schema
	ExtraForms    *ASCIIClassifier
	MaxExtraBytes int
	// TrimRecordPadding excludes the outer record's final trim run from
	// list value facts. Interior padding remains part of the spelling.
	// A list separator is not a record boundary.
	TrimRecordPadding bool
}

const (
	ListFirstFragment Role = iota + 1
	ListLaterFragment
)

type ListProgram struct {
	sketch            *uint64
	nameAux           *ASCIIClassifier
	members           *memberProjection
	values            *ExactWords
	fields            *listActions
	compact           *listHeadPlan
	object            *listPercentDFA
	fragment          *GrammarPlan
	extra             *ASCIIClassifier
	extraLimit        int
	trimRecordPadding bool
}

// CompileListSchema snapshots the declarations. A fragment becomes
// unambiguous only at the separator. Do not schedule a late decoder or
// leak provisional key facts into a later fragment.
func CompileListSchema(spec ListSchema) (*ListProgram, error) {
	return compileListSchema(spec, nil, listFragments{})
}

func compileListSchema(spec ListSchema, names *TextPlan, projection listFragments) (*ListProgram, error) {
	p, err := compileListActions(spec.Fields)
	if err != nil {
		return nil, err
	}
	if spec.MaxExtraBytes < 0 || spec.ExtraForms != nil && len(spec.ExtraForms.next) < 2 {
		return nil, errors.New("ragel: invalid List value grammar")
	}
	g := &ListProgram{fields: p, extra: spec.ExtraForms, extraLimit: spec.MaxExtraBytes, trimRecordPadding: spec.TrimRecordPadding}
	if len(spec.Fragment.Words) != 0 || len(spec.Fragment.Grammar.Rules) != 0 || len(spec.Fragment.Grammar.Triggers) != 0 {
		f, err := CompileSchema(spec.Fragment)
		if err != nil {
			return nil, err
		}
		if f.exports != 0 || len(spec.Fragment.Grammar.Triggers) != 0 {
			return nil, errors.New("ragel: List fragment cannot export or activate another view")
		}
		g.fragment = f
	}
	if g.fragment != nil || names != nil {
		g.compact = compileListHead(p, g.fragment, spec.Fragment.Words, names, projection)
		if names != nil && g.compact == nil {
			return nil, errors.New("ragel: List head exceeds projection budget")
		}
	}
	return g, nil
}

// ListEvent carries one committed, nonempty pair or fragment. Its raw
// offsets are relative to the field, irrespective of chunk boundaries.
// ExtraKnown distinguishes a zero classification from an inactive path.
type ListEvent struct {
	NameSketch  uint64
	SketchKnown bool
	// FragmentPhrase and SpanPhrase are scoped separately. Only an
	// opted-in, later, unassigned fragment may publish these outputs.
	FragmentPhrase, SpanPhrase PhraseFacts
	// ValueID is the exact dictionary result. ValueIndexed distinguishes a
	// miss from an inactive or structurally inapplicable name/value pair.
	ValueID      uint16
	ValueIndexed bool
	ListPair
	// NameKnown distinguishes a negative raw-key projection from a missing one.
	NameKnown bool
	// FragmentSpan is present only on a committed suffix with a selected raw interval.
	FragmentSpan ListSpan
	// NameClasses and NameForms are the optional raw-key projection. A
	// fragment never publishes them, even if the pending key had a match.
	NameClasses                  Class
	NameForms                    uint64
	FragmentWords, FragmentFacts uint64
	ExtraForms                   uint64
	ExtraKnown                   bool
	Status                       GrammarStatus
	// PrefixExcluded is a negative proof for the declared first prefix.
	// False includes unknown, inactive and hash-colliding spellings.
	PrefixExcluded bool
	// PrefixWithinLimit is set only for a committed whole-fragment form
	// whose first separator follows an in-budget trimmed component.
	PrefixWithinLimit bool
}

func (c *ListEvent) Has(id FactID) bool { return c.FragmentFacts&idBit(uint64(id)) != 0 }

// ListNameStore holds exact names from fragmented fields within one
// message. The caller provides bounded storage. A short buffer sets
// DuplicateUnknown rather than turning hash equality into a match.
// Do not share a store between messages or concurrent streams.
type ListNameStore struct {
	names ListNames
	space []byte
	used  int
}

func (n *ListNameStore) Reset(storage []byte) {
	n.names.Reset()
	n.space = storage
	n.used = 0
}

// ListReader can be resumed after any byte. Only a ListCursor borrows
// the input slice. A reader created with Reader retains no chunk bytes.
type ListReader struct {
	memberReady                   bool
	proof                         listCheckpoint
	grammar                       *ListProgram
	names                         *ListNameStore
	projection                    *ListProjection
	pos                           int
	last                          GrammarStatus
	started, afterSeparator, done bool
	headStart                     uint16
	pair                          listScan
}

type listScan struct {
	sketch                        uint64
	auxiliary                     uint16
	keySpelling, selectedSpelling ListFormEvidence
	ledger                        *ListValues
	slot                          uint8
	mismatch                      bool
	literal                       uint16
	listSpelling
	memberStart       int
	nameSideState     uint16
	event             ListEvent
	head, actions     uint16
	tail              listContinuation
	pendingClasses    Class
	nameState, starts uint64
	// These observers are mutually exclusive: accumulated name hits for
	// the general key matcher or prefix facts for a compact continuation.
	seen                      uint64
	shape, hash               uint32
	invalid                   uint8
	lastHead                  uint16
	prefixAt                  int
	fragment                  wordState
	fragWords                 uint64
	bounds, trimBounds        uint32
	lastKind                  byte
	left, right, forms, extra bool
	extraState, extraEnd      uint16
	obj                       objectStream
	object                    bool
}

// Reader starts an independent List field at offset zero.
func (g *ListProgram) Reader(names *ListNameStore) ListReader {
	r := ListReader{grammar: g, names: names}
	// A standalone orphan classifier starts at one. The compact
	// head already incorporates it and starts at zero.
	if g != nil && g.compact == nil {
		r.headStart = 1
	}
	return r
}

// Status reports the current field position. Completed events also carry
// their own status. An empty, non-final chunk does not close a fragment.
func (r *ListReader) Status() GrammarStatus {
	if r.done {
		return r.last
	}
	if r.started {
		return Partial | Pending
	}
	return Partial
}

// Next consumes through one event or the end of chunk. Pass the unconsumed
// suffix again, including an empty suffix at final. extra is sampled on
// the first non-space byte of the pair. It cannot change mid-pair.
func (r *ListReader) Next(chunk []byte, final, extra bool, out *ListEvent) (used int, ok bool) {
	return r.next(chunk, final, extra, out, nil, nil)
}

func (r *ListReader) next(chunk []byte, final, extra bool, out *ListEvent, raw []byte, names *ListNames) (used int, ok bool) {
	if r.done {
		r.memberReady = false
		return 0, false
	}
	return r.consume(chunk, final, extra, out, raw, names, nil)
}

// consume is the sole list transition path for borrowed and chunked data.
// An optional outer boundary stops the cursor before any following field.
func (r *ListReader) consume(chunk []byte, final, extra bool, out *ListEvent, raw []byte, names *ListNames, frame *listBoundary) (used int, ok bool) {
	r.memberReady = false
	if r.projection != nil && len(chunk) > int(^uint(0)>>1)-r.projection.origin-r.pos {
		r.done = true
		r.last = Overflow
		return 0, false
	}
	if r.done || r.grammar == nil {
		return 0, false
	}
	// An attached record is borrowed and complete. A call may yield only
	// at a pair separator. Keep one provisional endpoint on the stack,
	// regardless of the length of a run or the size of the field.
	var tail listValueEnd
	trimRecord := frame != nil && r.grammar.trimRecordPadding
	tab := &r.grammar.fields.table
	var run *spanProgram
	// The selected column binds its own lexical actions before commit.
	// An inactive terminal does not imply that a paired or value column
	// is inactive. In that case use the shared per-symbol transition.
	if q := r.projection; q != nil && q.column == nil && r.grammar.extra == nil && r.grammar.fields.plainTail {
		if sel := q.parts.Value.Plan.selection; sel != nil {
			run = sel.inactive
			if frame != nil && run != nil && (run.sym[frame.End] != 0 || run.sym[frame.Tail] != 0) {
				run = nil
			}
		}
	}
	for used < len(chunk) {
		b := chunk[used]
		if run != nil && r.started && r.pair.event.Equal >= 0 && run.sym[b] != 0 && len(chunk)-used >= 3 {
			n, next := r.runValue(run, chunk[used:], b)
			if n != 0 {
				used += n
				r.pos += n
				if frame != nil {
					frame.last, frame.end = r.pos, r.pos
				}
				if used == len(chunk) {
					break
				}
				b = next
			}
		}
		at := r.pos
		if frame != nil && frame.take(at, b, tab[b]&listTrim != 0) {
			final = true
			break
		}
		used++
		r.pos++
		actions := tab[b]
		if actions&listSplit != 0 {
			r.afterSeparator = true
			if r.started {
				r.complete(at, out, raw)
				return used, true
			}
			continue
		}
		space := actions&listTrim != 0
		if !r.started {
			if space {
				continue
			}
			r.beginPair(at, extra)
			if r.projection != nil {
				r.projection.start(at)
			}
		}
		if trimRecord && space && at == r.pair.event.End && r.pair.event.Equal >= 0 {
			tail = r.pair.valueEnd()
		}
		assign := r.pair.event.Equal < 0 && actions&listAssign != 0
		r.acceptPairByte(b, at, space, raw, names)
		if r.projection != nil {
			r.projection.push(b, at, assign, space, r.pair.event.NameMatch)
		}
	}
	if final {
		r.done = true
		if r.started {
			end := r.pos
			if trimRecord && r.pair.event.Equal >= 0 && r.pair.event.End < end {
				end = r.pair.event.End
				r.pair.restoreEnd(tail)
			}
			r.complete(end, out, raw)
			return used, true
		}
	}
	return used, false
}

func (r *ListReader) resetFlowPair(g *ListProgram, names *ListNameStore, separated bool) {
	r.proof.release()
	r.memberReady = false
	r.grammar = g
	r.names = names
	r.projection = nil
	r.pos = 0
	r.last = 0
	r.afterSeparator = separated
	r.done = false
	r.headStart = 0
	if g != nil && g.compact == nil {
		r.headStart = 1
	}
	r.beginPair(0, false)
}

func (r *ListReader) beginPair(at int, extra bool) {
	g := r.grammar
	r.started = true
	m := g.fields.names
	s := &r.pair
	// Reset both optional observations even when the next plan
	// does not subscribe. A reader is reused across programs.
	s.sketch, s.auxiliary = 0, 0
	if g.sketch != nil {
		s.sketch = *g.sketch
	}
	if g.nameAux != nil {
		s.auxiliary = g.nameAux.initOff()
	}
	s.keySpelling, s.selectedSpelling = ListFormEvidence{}, ListFormEvidence{}
	s.ledger = nil
	s.slot = 0
	s.mismatch = false
	s.literal = 0
	initForm := uint16(1)
	if g.members != nil {
		initForm = g.members.terms.forms.initOff()
	} else if g.fields.forms != nil {
		initForm = g.fields.forms.initOff()
	}
	s.listSpelling = listSpelling{formState: initForm}
	s.memberStart = 0
	s.nameSideState = 1
	s.event = ListEvent{ListPair: ListPair{Start: at, Equal: -1, First: !r.afterSeparator}}
	s.head, s.actions = r.headStart, 0
	s.tail = 0
	s.pendingClasses = 0
	s.nameState, s.starts = 0, m.starts|m.anchored
	s.seen = 0
	s.shape, s.hash = 0, 2166136261
	s.invalid = 0
	s.lastHead = 0
	s.prefixAt = -1
	if g.fragment != nil && g.compact == nil {
		s.fragment = wordState{}
		s.bounds, s.trimBounds = 0, 0
		s.lastKind = 0
	}
	s.fragWords = 0
	s.left, s.right, s.forms, s.extra = false, false, false, extra && g.extra != nil
	s.extraState, s.extraEnd = 0, 0
	if s.object {
		s.obj = objectStream{}
		s.object = false
	}
	if m := g.members; m != nil {
		s.memberStart = at
		s.marks = m.terms.windows.start()
	}
}

func (r *ListReader) acceptPairByte(b byte, at int, space bool, raw []byte, names *ListNames) {
	g, s := r.grammar, &r.pair
	item := &s.event
	if m := g.members; m != nil {
		if space && at == item.End {
			// This might be the last non-padding offset. A later symbol
			// supersedes the checkpoint, even in a different chunk.
			s.selectedSpelling = s.result(m, at-s.memberStart)
		}
		if item.Equal < 0 && g.fields.table[b]&listAssign != 0 {
			if at > item.Start {
				s.keySpelling = s.result(m, at-item.Start)
			}
		} else if i := at - s.memberStart; i < m.limit {
			s.step(m.terms, i, b)
		}
	}
	if !space {
		item.End = at + 1
	}
	if item.Equal >= 0 {
		s.value(g, b, at-item.Equal-1, space)
	} else if g.fields.table[b]&listAssign != 0 {
		s.equal(g, at, raw, names, r.names)
		if m := g.members; m != nil {
			if item.NameMatch || at == item.Start {
				if i := at - item.Start; i < m.limit {
					s.step(m.terms, i, b)
				}
			} else {
				s.memberStart = at + 1
				s.listSpelling = listSpelling{formState: m.terms.forms.initOff(), marks: m.terms.windows.start()}
			}
		}
		r.proof.release()
	} else {
		if n := r.names; n != nil {
			if j := n.used + at - item.Start; j < len(n.space) {
				n.space[j] = b
			}
		}
		s.name(g, b, at, space, &r.proof)
	}
}

// A compact key prefix and a scalar key consume the same spelling
// subscribers. Offsets from the compressed alphabet remain private.
func (s *listScan) nameSubscriptions(g *ListProgram, b byte) {
	if g.sketch != nil {
		s.sketch = spellingNext(s.sketch, b)
	}
	if s.auxiliary != 0 {
		s.auxiliary = g.nameAux.stepOff(s.auxiliary, b)
	}
}

func (s *listScan) name(g *ListProgram, b byte, at int, space bool, proof *listCheckpoint) {
	m := g.fields.names
	sym := &m.key[b]
	s.shape += sym.shape
	s.hash = (s.hash ^ uint32(b)) * 16777619
	s.nameSubscriptions(g, b)
	if d := g.compact; d != nil {
		s.head = d.step(s.head, d.symbol[b])
		if d.phrase != nil && !s.event.First {
			proof.phrases.outer(d.phrase, b, space)
		}
		// The same register is reinitialized at '=' for the value.
		if d.nameSide != nil && s.nameSideState != 0 {
			s.nameSideState = d.nameSideNext[int(s.nameSideState)<<d.nameSideShift|int(d.nameSideClass[b])]
		}
		s.actions |= s.head
		out := &d.out[s.head&listHeadRow]
		if s.tail != 0 {
			s.tail = d.advanceTail(&s.event, &s.seen, s.tail, b, space, s.hash, at, proof)
		} else if out.resume != 0 {
			s.tail, s.seen = out.resume, out.fragmentFacts&d.prefixFacts
			d.observePrefix(&s.event, s.hash, s.seen)
			if s.tail>>listSpanShift != 0 {
				s.tail = d.span.start(&s.event, s.tail, at-s.event.Start, b)
			}
		}
		s.pendingClasses |= out.nameHit
		s.fragWords |= out.fragment & d.sticky
		if !space {
			if s.head&listHeadPrefix != 0 && d.out[s.lastHead&listHeadRow].orphan {
				s.prefixAt = at
			}
			s.lastHead = s.head
			s.event.FragmentWords = s.fragWords | out.fragment
		}
		return
	}
	s.invalid |= sym.invalid
	s.nameState = (s.nameState<<1&^m.anchored | s.starts) & sym.positions
	s.seen |= s.nameState
	s.starts = m.starts
	if p := g.fields.orphans; p != nil && s.prefixAt < 0 && !s.event.First {
		if g.fields.table[b]&listPrefix != 0 {
			s.prefixAt = at
		} else {
			s.head = p.next[s.head][b]
			if !space {
				s.lastHead = s.head
			}
		}
	}
	if f := g.fragment; f != nil {
		i := at - s.event.Start
		w := &s.fragment
		ident := grammarIdent(b)
		if !ident {
			s.fragWords |= w.right
		}
		w.right = 0
		s.fragWords |= w.step(&f.lex, b, i, ident, s.fragWords)
		var v ViewFacts
		v.Boundaries = s.bounds
		s.lastKind = observeGrammarByte(&v, b, i, ident, s.lastKind)
		s.bounds = v.Boundaries
		if !space {
			s.event.FragmentWords = s.fragWords | w.right | w.suffix
			s.trimBounds = s.bounds
		}
	}
}

func (s *listScan) equal(g *ListProgram, at int, raw []byte, names *ListNames, store *ListNameStore) {
	m := g.fields.names
	e := &s.event
	e.Equal = at
	if g.sketch != nil {
		e.NameSketch = s.sketch
		e.SketchKnown = true
	}
	e.NameShape = s.shape
	if d := g.compact; d != nil {
		last := &d.out[s.head&listHeadRow]
		e.NameKnown = d.names
		e.NameClasses, e.NameForms = s.pendingClasses|last.nameEnd, last.forms
		if d.nameSide != nil {
			e.NameForms = d.nameSideOut[s.nameSideState]
		}
		if s.auxiliary != 0 {
			e.NameForms |= g.nameAux.outOff(s.auxiliary)
		}
		e.NameMatch = s.actions&listHeadContains != 0 || last.exact
		e.BadName = s.actions&listHeadInvalid != 0 || e.Start == at
	} else {
		e.NameMatch = s.seen&m.hit != 0 || s.nameState&m.exact != 0
		e.BadName = s.invalid != 0 || e.Start == at
	}
	e.FragmentWords, e.FragmentFacts, e.PrefixExcluded, e.PrefixWithinLimit = 0, 0, false, false
	e.FragmentSpan = ListSpan{}
	if at > e.Start {
		if names != nil {
			e.Duplicate, e.DuplicateUnknown, s.slot = names.insert(raw[e.Start:at], s.hash)
			if !e.DuplicateUnknown {
				s.ledger = names.Values
			}
		}
		if store != nil {
			n := at - e.Start
			if n > len(store.space)-store.used {
				e.DuplicateUnknown = true
			} else {
				v := store.space[store.used : store.used+n]
				e.Duplicate, e.DuplicateUnknown = store.names.observe(v, s.hash)
				if !e.Duplicate && !e.DuplicateUnknown {
					store.used += n
				}
			}
		}
	}
	if g.members == nil {
		s.marks = g.fields.windows.start()
	}
	ordinary := !e.NameMatch && at > e.Start
	s.forms = g.fields.forms != nil && ordinary
	if g.values != nil && ordinary {
		s.literal = 1
		e.ValueIndexed = true
	}
	s.extraState, s.extraEnd = 1, 1
}

func (s *listScan) value(g *ListProgram, b byte, i int, space bool) {
	// Compare as symbols arrive. Ignore only bytes beyond the trimmed
	// endpoint, whose length is checked when the pair commits.
	if s.ledger != nil && s.event.Duplicate && !s.mismatch {
		first := s.ledger.first[s.slot]
		s.mismatch = i < len(first) && first[i] != b
	}
	p := g.fields
	if s.literal != 0 || s.event.ValueID != 0 {
		s.exactValue(g.values, b, space)
	}
	if i == 0 {
		s.left = p.table[b]&listQuote != 0
		s.object = b == '%' && p.objects != nil
		if s.object {
			s.obj = objectStream{}
		}
	}
	if !space {
		s.right = p.table[b]&listQuote != 0
	}
	if s.object {
		s.obj.step(p.objects, b, i)
		if g.object != nil && s.forms && s.obj.candidate&1 != 0 {
			d := g.object
			s.extraState = d.next[s.extraState][b]
		}
	}
	if s.extra && (g.extraLimit == 0 || i < g.extraLimit) {
		s.extraState = g.extra.next[s.extraState][b]
		if !space {
			s.extraEnd = s.extraState
		}
	}
	if s.forms {
		if b >= 128 || p.limit != 0 && i >= p.limit {
			s.forms = false
			s.event.Value = ListValue{}
			return
		}
		s.event.Value.Mask[b>>6] |= uint64(1) << (b & 63)
		if g.members == nil {
			if p.formLimit == 0 || i < p.formLimit {
				s.step(p, i, b)
			} else {
				s.marks.step(p.windows, i, b)
				if p.contains != nil {
					s.words.step(p.contains, b)
				}
			}
		}
	}
}

// Only state affected by tentative padding is checkpointed. Key identity,
// quote endpoints, extraEnd and the last exact ValueID already use logical
// positions. The scanner and the attached record still own physical offsets.
type listValueEnd struct {
	mask            [2]uint64
	words           listWordState
	marked          uint64
	object          objectStream
	state, extra    uint16
	forms, mismatch bool
}

func (s *listScan) valueEnd() listValueEnd {
	return listValueEnd{mask: s.event.Value.Mask, words: s.words, marked: s.marks.bits, object: s.obj,
		state: s.formState, extra: s.extraState, forms: s.forms, mismatch: s.mismatch}
}
func (s *listScan) restoreEnd(v listValueEnd) {
	s.event.Value.Mask, s.words, s.marks.bits, s.obj = v.mask, v.words, v.marked, v.object
	s.formState, s.extraState, s.forms, s.mismatch = v.state, v.extra, v.forms, v.mismatch
}

func (r *ListReader) complete(end int, out *ListEvent, raw []byte) {
	s := &r.pair
	g := r.grammar
	e := &s.event
	r.started = false
	r.memberReady = g.members != nil
	if m := g.members; m != nil && end == e.End {
		s.selectedSpelling = s.result(m, e.End-s.memberStart)
	}
	if e.Equal < 0 {
		e.BadName = true
		if p := g.fields.orphans; p != nil && s.prefixAt > e.Start && e.End > s.prefixAt+1 {
			if g.compact != nil {
				e.BarePrefix = !e.First
			} else {
				e.BarePrefix = p.output[s.lastHead] != 0
			}
		}
		if d := g.compact; d != nil {
			e.FragmentFacts |= d.out[s.lastHead&listHeadRow].fragmentFacts
			d.finishPrefix(e, &r.proof, raw)
			r.proof.release()
		}
		if f := g.fragment; f != nil {
			e.commitFragment(f, s.trimBounds)
		}
	} else {
		n := e.End - e.Equal - 1
		if v := s.ledger; v != nil {
			mask := uint64(1) << s.slot
			if !e.Duplicate {
				v.first[s.slot] = raw[e.Equal+1 : e.End]
			} else if s.mismatch || len(v.first[s.slot]) != n {
				v.changed |= mask
			} else {
				v.changed &^= mask
			}
			s.ledger = nil
		}
		e.Quoted = s.left && s.right && n >= 2
		e.Unbalanced = !e.Quoted && (s.left || s.right)

		if s.extra && (g.extraLimit == 0 || n <= g.extraLimit) {
			e.ExtraKnown = true
			e.ExtraForms = g.extra.output[s.extraEnd]
		}
		p := g.fields
		if s.object && s.obj.depth != 0 {
			e.AssignmentDepth = s.obj.finish(p.objects, end-e.Equal-1)
			if s.obj.depth != 1 || g.object == nil || !s.forms || end != e.End {
				e.Value = ListValue{}
			} else {
				e.Value.Known, e.Value.FormsKnown = true, true
				e.Value.Forms = p.forms.outOff(s.formState)
				g.object.publish(e, s.extraState)
			}
			if e.Value.FormsKnown {
				e.Value.Forms |= s.marks.bits
			}
			s.words.publish(p.contains, &e.Value)
		} else if end == e.End {
			e.Value = s.projectValue(p, n)
		} else {
			e.Value = ListValue{}
		}
	}
	if r.projection != nil {
		r.projection.commit(e.Equal >= 0)
	}
	e.setStatus()
	r.last = e.Status
	*out = *e
}

func (e *ListEvent) setStatus() {
	if e.DuplicateUnknown {
		e.Status |= Overflow
	}
	if e.BadName || e.Unbalanced {
		e.Status |= Invalid | Recovered
	}
}

// coreStatus returns the non-ledger status contribution of a list item.
// Saturating the duplicate-name table records DuplicateUnknown and sets
// Overflow on the item and FlowCursor.Status(), without setting Overflow
// on CoreStatus() because no field was dropped or truncated.
func (e *ListEvent) coreStatus() GrammarStatus {
	st := e.Status
	if e.DuplicateUnknown {
		st &^= Overflow
	}
	return st
}

// listWords lowers a raw fragment lexicon into the same small Shift-And
// representation used by LiteralMask. Exact and prefix starts are seeded
// only once. A separate start mask prevents a match from crossing patterns.
type listWords struct {
	literalPositions
	repeat, everywhere uint64
}

func compileListWords(p *GrammarPlan, words []Word) *listWords {
	for _, op := range p.nodes {
		if op.op == condBound {
			return nil
		}
	}
	c := new(listWords)
	k := 0
	for _, w := range words {
		if k+len(w.Text) > 64 || w.Match == WordBoundary {
			return nil
		}
		bit := uint64(1) << k
		c.starts |= bit
		if w.Match == WordContains || w.Match == WordSuffix {
			c.repeat |= bit
		}
		for i := 0; i < len(w.Text); i++ {
			b := w.Text[i]
			c.accept[b] |= uint64(1) << k
			if w.FoldASCII && isAlphaASCII(b) {
				c.accept[b^32] |= uint64(1) << k
			}
			k++
		}
		c.ends |= uint64(1) << (k - 1)
		c.result[k-1] = uint8(w.ID - 1)
		if w.Match == WordContains || w.Match == WordPrefix {
			c.everywhere |= uint64(1) << (k - 1)
		}
	}
	return c
}

func (e *ListEvent) commitFragment(f *GrammarPlan, bounds uint32) {
	role := ListLaterFragment
	if e.First {
		role = ListFirstFragment
	}
	action := grammarEval{plan: f, field: MachineField{FieldFacts: FieldFacts{Role: role, Raw: ViewFacts{
		Words: e.FragmentWords, Classes: f.lex.classify(e.FragmentWords), Boundaries: bounds | MorphBoundEOF}}}}
	action.commit()
	e.FragmentFacts |= action.field.Facts
}

// The source value and the selected member may start at different
// offsets. Bound a span by BOTH subscriptions. The selection cursor
// advances the member-relative form and window state. The parent
// owns the actual field end, spelling mask and member endpoint.
func (r *ListReader) runValue(run *spanProgram, src []byte, b byte) (int, byte) {
	p := r.projection
	s := &p.stream
	if s.terminalActive || p.terminal != nil && p.terminal.active || s.listeners != nil || p.padding.n != 0 || s.sequence != nil ||
		!s.raw.haveIdent && s.raw.quote == 0 && !s.raw.expr.number.active {
		return 0, b
	}
	l := &r.pair
	offset := r.pos - l.event.Equal - 1
	if offset <= 0 || s.field.Raw.Bytes != offset || l.literal != 0 || l.event.ValueID != 0 ||
		l.ledger != nil && l.event.Duplicate && !l.mismatch || l.object || l.extra {
		return 0, b
	}
	var spec *listActions
	stop, at := len(src), offset
	if l.forms {
		spec = r.grammar.fields
		if spec.limit != 0 {
			stop = min(stop, spec.limit-offset)
		}
	}
	if m := r.grammar.members; m != nil {
		at = r.pos - l.memberStart
		spec = m.terms
		stop = min(stop, m.limit-at)
		if spec.limit != 0 {
			stop = min(stop, spec.limit-at)
		}
	}
	if stop < 3 {
		return 0, b
	}
	n, next := s.runSymbols(run, src[:stop], b, s.field.RawEnd, nil, false, l, spec, at)
	if n > 0 {
		l.event.End = r.pos + n
		if l.forms {
			l.event.Value.Mask = [2]uint64{s.field.Raw.Mask[0], s.field.Raw.Mask[1]}
		}
		if n == stop && stop < len(src) {
			next = src[n]
		}
	}
	return n, next
}
