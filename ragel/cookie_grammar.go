package ragel

import "errors"

// CookieSchema binds compact raw-field projections to Cookie framing.
// Fragment is evaluated only if the key did not acquire an '='. Its
// conditions may use roles, words, classes and raw boundaries. Independent
// value forms can be requested at a particular pair (e.g. at a quota).
type CookieSchema struct {
	Fields        CookieSpec
	Fragment      Schema
	ExtraForms    *ASCIIClassifier
	MaxExtraBytes int
}

const (
	CookieFirstFragment Role = iota + 1
	CookieLaterFragment
)

type CookieGrammar struct {
	values     *ExactWords
	fields     *CookiePlan
	compact    *cookieHeadPlan
	object     *cookieObjectPlan
	fragment   *GrammarPlan
	extra      *ASCIIClassifier
	extraLimit int
	native     *cookieNative
}

// CompileCookieSchema snapshots the declarations. A fragment becomes
// unambiguous only at the separator. Do not schedule a late decoder or
// leak provisional key facts into a later fragment.
func CompileCookieSchema(spec CookieSchema) (*CookieGrammar, error) {
	return compileCookieSchema(spec, nil, cookieFragments{})
}

func compileCookieSchema(spec CookieSchema, names *TextPlan, projection cookieFragments) (*CookieGrammar, error) {
	p, err := CompileCookiePlan(spec.Fields)
	if err != nil {
		return nil, err
	}
	if spec.MaxExtraBytes < 0 || spec.ExtraForms != nil && len(spec.ExtraForms.next) < 2 {
		return nil, errors.New("ragel: invalid Cookie value grammar")
	}
	g := &CookieGrammar{fields: p, extra: spec.ExtraForms, extraLimit: spec.MaxExtraBytes}
	if len(spec.Fragment.Words) != 0 || len(spec.Fragment.Grammar.Rules) != 0 || len(spec.Fragment.Grammar.Triggers) != 0 {
		f, err := CompileSchema(spec.Fragment)
		if err != nil {
			return nil, err
		}
		if f.exports != 0 || len(spec.Fragment.Grammar.Triggers) != 0 {
			return nil, errors.New("ragel: Cookie fragment cannot export or activate another view")
		}
		g.fragment = f
	}
	if g.fragment != nil || names != nil {
		g.compact = compileCookieHead(p, g.fragment, spec.Fragment.Words, names, projection)
		if names != nil && g.compact == nil {
			return nil, errors.New("ragel: Cookie head exceeds projection budget")
		}
	}
	g.rebuildNative()
	return g, nil
}

// CookieEvent carries one committed, nonempty pair or fragment. Its raw
// offsets are relative to the field, irrespective of chunk boundaries.
// ExtraKnown distinguishes a zero classification from an inactive path.
type CookieEvent struct {
	// FragmentPhrase and SpanPhrase are scoped separately. Only an
	// opted-in, later, unassigned fragment may publish these outputs.
	FragmentPhrase, SpanPhrase PhraseFacts
	// ValueID is the exact dictionary result. ValueIndexed distinguishes a
	// miss from an inactive or structurally inapplicable name/value pair.
	ValueID      uint16
	ValueIndexed bool
	CookiePair
	// NameKnown distinguishes a negative raw-key projection from a missing one.
	NameKnown bool
	// FragmentSpan is present only on a committed suffix with a selected raw interval.
	FragmentSpan CookieSpan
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

func (c *CookieEvent) Has(id FactID) bool { return c.FragmentFacts&idBit(uint64(id)) != 0 }

// CookieNameStore holds exact names from fragmented fields within one
// message. The caller provides bounded storage. A short buffer sets
// DuplicateUnknown rather than turning hash equality into a match.
// Do not share a store between messages or concurrent streams.
type CookieNameStore struct {
	names CookieNames
	space []byte
	used  int
}

func (n *CookieNameStore) Reset(storage []byte) {
	*n = CookieNameStore{space: storage}
}

// CookieReader can be resumed after any byte. Only a CookieBatch borrows
// the input slice. A reader created with Reader retains no chunk bytes.
type CookieReader struct {
	proof                         cookieCheckpoint
	grammar                       *CookieGrammar
	names                         *CookieNameStore
	pos                           int
	last                          GrammarStatus
	started, afterSeparator, done bool
	headStart                     uint16
	pair                          cookieScan
}

type cookieScan struct {
	literal           uint16
	marks             windowCursor
	words             cookieWordState
	event             CookieEvent
	head, actions     uint16
	tail              cookieContinuation
	pendingClasses    Class
	nameState, starts uint64
	// These observers are mutually exclusive: accumulated name hits for
	// the general key matcher or prefix facts for a compact continuation.
	seen                            uint64
	shape, hash                     uint32
	invalid                         uint8
	lastHead                        uint16
	colon                           int
	fragment                        wordState
	fragWords                       uint64
	bounds, trimBounds              uint32
	lastKind                        byte
	left, right, forms, extra       bool
	formState, extraState, extraEnd uint16
	obj                             objectStream
	object                          bool
}

// Reader starts an independent Cookie field at offset zero.
func (g *CookieGrammar) Reader(names *CookieNameStore) CookieReader {
	r := CookieReader{grammar: g, names: names}
	// A standalone orphan classifier starts at one. The compact
	// head already incorporates it and starts at zero.
	if g != nil && g.compact == nil {
		r.headStart = 1
	}
	return r
}

// CookieBatch uses the same transitions as CookieReader with a borrowed
// input and an optional, zero-copy exact-name index.
type CookieBatch struct {
	cursor  CookieCursor
	grammar *CookieGrammar
	native  cookieBatchNative
}

func (g *CookieGrammar) Read(raw []byte) CookieBatch {
	return CookieBatch{cursor: g.fields.Read(raw), grammar: g}
}

// Next projects the next pair. Supplying the request-local name index
// separately avoids retaining the index alongside its borrowed keys.
func (c *CookieBatch) Next(out *CookieEvent, names *CookieNames, extra bool) bool {
	g := c.grammar
	extra = extra && g.extra != nil
	if g.fragment != nil && g.compact == nil || extra && (g.fields.forms != nil || g.fields.objects != nil) {
		c.resetNative()
		return c.general(out, names, extra)
	}
	if !extra {
		if ok, handled := c.nextNative(out, names); handled {
			return ok
		}
	} else {
		c.resetNative()
	}
	*out = CookieEvent{}
	return c.cursor.next(&out.CookiePair, names, g, out, extra)
}

func (c *CookieBatch) general(out *CookieEvent, names *CookieNames, extra bool) bool {
	u := &c.cursor
	r := c.grammar.Reader(nil)
	r.pos = u.pos
	r.afterSeparator = u.pos != 0
	_, ok := r.next(u.data[u.pos:], true, extra, out, u.data, names)
	u.pos = r.pos
	return ok
}

// Status reports the current field position. Completed events also carry
// their own status. An empty, non-final chunk does not close a fragment.
func (r *CookieReader) Status() GrammarStatus {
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
func (r *CookieReader) Next(chunk []byte, final, extra bool, out *CookieEvent) (used int, ok bool) {
	return r.next(chunk, final, extra, out, nil, nil)
}

func (r *CookieReader) next(chunk []byte, final, extra bool, out *CookieEvent, raw []byte, names *CookieNames) (used int, ok bool) {
	if r.done {
		return 0, false
	}
	for _, b := range chunk {
		at := r.pos
		used++
		r.pos++
		if b == ';' {
			r.afterSeparator = true
			if r.started {
				r.complete(at, out, raw)
				return used, true
			}
			continue
		}
		space := cookieSpace(b)
		if !r.started {
			if space {
				continue
			}
			r.beginPair(at, extra)
		}
		r.acceptPairByte(b, at, space, raw, names)
	}
	if final {
		r.done = true
		if r.started {
			r.complete(r.pos, out, raw)
			return used, true
		}
	}
	return used, false
}

func (r *CookieReader) beginPair(at int, extra bool) {
	g := r.grammar
	r.started = true
	m := g.fields.names
	r.pair = cookieScan{event: CookieEvent{CookiePair: CookiePair{Start: at, Equal: -1, First: !r.afterSeparator}},
		starts: m.starts | m.anchored, hash: 2166136261, colon: -1, head: r.headStart, formState: 1,
		extra: extra && g.extra != nil}
}

func (r *CookieReader) acceptPairByte(b byte, at int, space bool, raw []byte, names *CookieNames) {
	g, s := r.grammar, &r.pair
	item := &s.event
	if !space {
		item.End = at + 1
	}
	if item.Equal >= 0 {
		s.value(g, b, at-item.Equal-1, space)
	} else if b == '=' {
		s.equal(g, at, raw, names, r.names)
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

func (s *cookieScan) name(g *CookieGrammar, b byte, at int, space bool, proof *cookieCheckpoint) {
	m := g.fields.names
	sym := &m.key[b]
	s.shape += sym.shape
	s.hash = (s.hash ^ uint32(b)) * 16777619
	if d := g.compact; d != nil {
		s.head = d.step(s.head, d.symbol[b])
		if d.phrase != nil && !s.event.First {
			proof.phrases.outer(d.phrase, b, space)
		}
		// The same register is reinitialized at '=' for the value.
		if d.nameSide != nil && s.formState != 0 {
			s.formState = d.nameSideNext[int(s.formState)<<d.nameSideShift|int(d.nameSideClass[b])]
		}
		s.actions |= s.head
		out := &d.out[s.head&headRow]
		if s.tail != 0 {
			s.tail = d.advanceTail(&s.event, &s.seen, s.tail, b, space, s.hash, at, proof)
		} else if out.resume != 0 {
			s.tail, s.seen = out.resume, out.fragmentFacts&d.prefixFacts
			d.observePrefix(&s.event, s.hash, s.seen)
			if s.tail>>cookieSpanShift != 0 {
				s.tail = d.span.start(&s.event, s.tail, at-s.event.Start, b)
			}
		}
		s.pendingClasses |= out.nameHit
		s.fragWords |= out.fragment & d.sticky
		if !space {
			if s.head&headColon != 0 && d.out[s.lastHead&headRow].orphan {
				s.colon = at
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
	if p := g.fields.orphans; p != nil && s.colon < 0 && !s.event.First {
		if b == ':' {
			s.colon = at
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

func (s *cookieScan) equal(g *CookieGrammar, at int, raw []byte, names *CookieNames, store *CookieNameStore) {
	m := g.fields.names
	e := &s.event
	e.Equal = at
	e.NameShape = s.shape
	if d := g.compact; d != nil {
		last := &d.out[s.head&headRow]
		e.NameKnown = d.names
		e.NameClasses, e.NameForms = s.pendingClasses|last.nameEnd, last.forms
		if d.nameSide != nil {
			e.NameForms = d.nameSideOut[s.formState]
		}
		e.NameMatch = s.actions&headContains != 0 || last.exact
		e.BadName = s.actions&headInvalid != 0 || e.Start == at
	} else {
		e.NameMatch = s.seen&m.hit != 0 || s.nameState&m.exact != 0
		e.BadName = s.invalid != 0 || e.Start == at
	}
	e.FragmentWords, e.FragmentFacts, e.PrefixExcluded, e.PrefixWithinLimit = 0, 0, false, false
	e.FragmentSpan = CookieSpan{}
	if at > e.Start {
		if names != nil {
			e.Duplicate, e.DuplicateUnknown = names.observe(raw[e.Start:at], s.hash)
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
	s.marks = g.fields.windows.start()
	s.forms = g.fields.forms != nil && !e.NameMatch && at > e.Start
	if s.forms && g.values != nil {
		s.literal = 1
		e.ValueIndexed = true
	}
	s.formState, s.extraState, s.extraEnd = 1, 1, 1
}

func (s *cookieScan) value(g *CookieGrammar, b byte, i int, space bool) {
	p := g.fields
	if s.literal != 0 || s.event.ValueID != 0 {
		s.exactValue(g.values, b, space)
	}
	if i == 0 {
		s.left = b == '"'
		s.object = b == '%' && p.objects != nil
	}
	if !space {
		s.right = b == '"'
	}
	if s.object {
		s.obj.step(p.objects, b, i)
		if g.object != nil && s.forms && s.obj.candidate&1 != 0 {
			d := g.object
			s.extraState = d.lex[int(s.extraState)<<d.shift|int(d.class[b])]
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
			s.event.Value = CookieValue{}
			return
		}
		s.event.Value.Mask[b>>6] |= uint64(1) << (b & 63)
		s.marks.step(p.windows, i, b)
		if p.contains != nil {
			s.words.step(p.contains, b)
		}
		if p.formLimit == 0 || i < p.formLimit {
			s.formState = p.forms.next[s.formState][b]
		}
	}
}

func (r *CookieReader) complete(end int, out *CookieEvent, raw []byte) {
	s := &r.pair
	g := r.grammar
	e := &s.event
	r.started = false
	if e.Equal < 0 {
		e.BadName = true
		if p := g.fields.orphans; p != nil && s.colon > e.Start && e.End > s.colon+1 {
			if g.compact != nil {
				e.OrphanHeader = !e.First
			} else {
				e.OrphanHeader = p.output[s.lastHead] != 0
			}
		}
		if d := g.compact; d != nil {
			e.FragmentFacts |= d.out[s.lastHead&headRow].fragmentFacts
			d.finishPrefix(e, &r.proof, raw)
			r.proof.release()
		}
		if f := g.fragment; f != nil {
			e.commitFragment(f, s.trimBounds)
		}
	} else {
		n := e.End - e.Equal - 1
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
				e.Value = CookieValue{}
			} else {
				e.Value.Known, e.Value.FormsKnown = true, true
				e.Value.Forms = p.forms.output[s.formState]
				g.object.publish(e, s.extraState)
			}
			if e.Value.FormsKnown {
				e.Value.Forms |= s.marks.bits
			}
			s.words.publish(p.contains, &e.Value)
		} else if end == e.End {
			e.Value = s.projectValue(p, n)
		} else {
			e.Value = CookieValue{}
		}
	}
	e.setStatus()
	r.last = e.Status
	*out = *e
}

func (e *CookieEvent) setStatus() {
	if e.DuplicateUnknown {
		e.Status |= Overflow
	}
	if e.BadName || e.Unbalanced {
		e.Status |= Invalid | Recovered
	}
}

// cookieWords lowers a raw fragment lexicon into the same small Shift-And
// representation used by LiteralMask. Exact and prefix starts are seeded
// only once. A separate start mask prevents a match from crossing patterns.
type cookieWords struct {
	literalPositions
	repeat, everywhere uint64
}

func compileCookieWords(p *GrammarPlan, words []Word) *cookieWords {
	for _, op := range p.nodes {
		if op.op == condBound {
			return nil
		}
	}
	c := new(cookieWords)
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

func (e *CookieEvent) commitFragment(f *GrammarPlan, bounds uint32) {
	role := CookieLaterFragment
	if e.First {
		role = CookieFirstFragment
	}
	action := grammarEval{plan: f, field: FieldFacts{Role: role, Raw: ViewFacts{
		Words: e.FragmentWords, Classes: f.lex.classify(e.FragmentWords), Boundaries: bounds | MorphBoundEOF}}}
	action.commit()
	e.FragmentFacts |= action.field.Facts
}

// extraEnd updates the complete-value DFA in the delimiter loop, saving
// the last non-OWS state. No trimming pass or second classification.
func (g *CookieGrammar) extraEnd(raw []byte, e *CookieEvent, wire *cookieWire) (stop, trim int) {
	state, last := uint16(1), uint16(1)
	for stop < len(raw) && raw[stop] != ';' {
		b := raw[stop]
		if wire != nil {
			if b == '\n' {
				break
			}
			if b == 0 {
				wire.nul = true
			}
		}
		stop++
		state = g.extra.next[state][b]
		if !cookieSpace(b) {
			trim, last = stop, state
		}
	}
	if g.extraLimit == 0 || trim <= g.extraLimit {
		e.ExtraKnown = true
		e.ExtraForms = g.extra.output[last]
	}
	return
}
