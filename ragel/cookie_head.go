package ragel

import (
	"errors"
	"math/bits"
)

// A compact head advances framing, name roles and fragment observers
// together. The low bits select a row in the compact alphabet. The high
// bits request only the actions produced by this edge.
type cookieHeadPlan struct {
	phrase                 *PhrasePlan
	names                  bool
	symbol                 [256]uint64
	shift                  uint8
	next                   []uint16
	out                    []cookieHeadOutput
	sticky                 uint64
	detail, nameSide       *ASCIIClassifier
	nameSideClass          [256]byte
	nameSideShift          uint8
	nameSideNext           []uint16
	nameSideOut            []uint64
	tail                   cookieTail
	exclude                *cookiePrefixFilter
	span                   *cookiePrefixLimit
	cuts                   [4]uint64
	prefixFacts            uint64
	factShift, detailShift uint8
}
type cookieHeadOutput struct {
	enter                   uint16
	exact, orphan           bool
	resume                  cookieContinuation
	fragment, fragmentFacts uint64
	nameHit, nameEnd        Class
	forms                   uint64
}

const headRow = 1<<10 - 1

const (
	headContains uint16 = 1 << (10 + iota)
	headInvalid
	headWord
	headSpace
	headColon
	headNUL
)

// CompileCookieNames binds a compact name vocabulary and optional forms
// to the same transitions as the Cookie head. Only '=' commits these
// additional facts. Anchors refer to the complete raw name, including
// any whitespace immediately before '='. A plan must fit 128 word
// positions, without word-boundary lookahead, and 1024 product states.
// Independent name forms can use their own bounded state register when
// the Cartesian product would not fit. Both advance on the same edge.
func CompileCookieNames(spec CookieSchema, names *TextPlan) (*CookieGrammar, error) {
	return compileCookieNames(spec, names, cookieFragments{})
}

// CompileCookieNamesWithFragmentForms also classifies each complete
// unassigned fragment on its trimmed raw span. Class i contributes
// FactID(first+i) to CookieEvent.FragmentFacts at commit. These output
// bits must be distinct from the schema's rules and are not rule inputs.
// The classifier is folded into the same bounded head DFA as the names;
// an over-budget product fails compilation rather than replaying a span.
func CompileCookieNamesWithFragmentForms(spec CookieSchema, names *TextPlan, forms *ASCIIClassifier, first FactID) (*CookieGrammar, error) {
	return CompileCookieNamesWithFragmentPlan(spec, names, CookieFragmentPlan{Forms: forms, First: first})
}

// CookieFragmentPlan classifies trimmed, unassigned Cookie fragments.
// Bit i of Prefixes selects an accepting prefix of Forms (including the
// empty prefix) instead of a whole-span match for FactID(First+i).
// ContinueAfter is an optional byte set where the compiler may stop
// multiplying the name and fragment states. A live fragment continues
// on the next byte in the same delimiter loop. The cut cannot change
// the result; assignments discard all provisional outputs.
type CookieFragmentPlan struct {
	Forms         *ASCIIClassifier
	First         FactID
	Prefixes      uint64
	ContinueAfter string
}

// CompileCookieNamesWithFragmentPlan binds optional prefix and continuation
// outputs to the same bounded name and fragment plans.
func CompileCookieNamesWithFragmentPlan(spec CookieSchema, names *TextPlan, plan CookieFragmentPlan) (*CookieGrammar, error) {
	return compileCookieFragments(spec, names, plan, CookieFragmentPlan{})
}

// CompileCookieNamesWithFragmentDetail binds a second bounded classifier
// to the same raw span. Before the first cut the two classifiers share
// one head transition. A cut carries both residual states; dead branches
// need no suffix work. Only the primary plan can specify the cut bytes.
// A nonzero requireAny limits the detail to positions accepting one of
// the specified local output bits; impossible continuations are pruned.
func CompileCookieNamesWithFragmentDetail(spec CookieSchema, names *TextPlan, plan, detail CookieFragmentPlan, requireAny uint64) (*CookieGrammar, error) {
	if detail.Forms == nil || detail.ContinueAfter != "" {
		return nil, errors.New("ragel: invalid Cookie fragment detail")
	}
	if requireAny != 0 {
		if _, err := detail.outputs(); err != nil {
			return nil, err
		}
		detail.Forms = selectCookieOutputs(detail.Forms, requireAny)
		if detail.Forms == nil {
			return nil, errors.New("ragel: unknown Cookie detail guard")
		}
	}
	return compileCookieFragments(spec, names, plan, detail)
}

type cookieFragments struct {
	CookieFragmentPlan
	detail CookieFragmentPlan
}

func compileCookieFragments(spec CookieSchema, names *TextPlan, plan, detail CookieFragmentPlan) (*CookieGrammar, error) {
	live, err := plan.outputs()
	if err != nil {
		return nil, err
	}
	if detail.Forms != nil {
		more, err := detail.outputs()
		if err != nil {
			return nil, err
		}
		if more&live != 0 {
			return nil, errors.New("ragel: duplicate Cookie fragment output")
		}
		live |= more
	}
	for _, rule := range spec.Fragment.Grammar.Rules {
		if live&idBit(uint64(rule.ID)) != 0 {
			return nil, errors.New("ragel: duplicate Cookie fragment fact")
		}
	}
	return compileCookieNames(spec, names, cookieFragments{plan, detail})
}

func (plan CookieFragmentPlan) outputs() (uint64, error) {
	forms, first, prefixes := plan.Forms, plan.First, plan.Prefixes
	if forms == nil || len(forms.next) < 2 || first == 0 || first > 64 {
		return 0, errors.New("ragel: invalid Cookie fragment projection")
	}
	var live uint64
	for _, mask := range forms.output {
		live |= mask
	}
	if prefixes&^live != 0 {
		return 0, errors.New("ragel: unknown Cookie fragment prefix class")
	}
	if bits.Len64(live) > 65-int(first) {
		return 0, errors.New("ragel: Cookie fragment fact overflow")
	}
	return live << (first - 1), nil
}

func compileCookieNames(spec CookieSchema, names *TextPlan, projection cookieFragments) (*CookieGrammar, error) {
	if names == nil || (names.fields == nil && names.contains == nil && (names.forms == nil || names.lex.ids != 0)) || names.wordStats || names.open != 0 {
		return nil, errors.New("ragel: expected a compact Cookie name projection")
	}
	return compileCookieSchema(spec, names, projection)
}

func compileCookieHead(p *CookiePlan, f *GrammarPlan, words []Word, projection *TextPlan, fragmentForms cookieFragments) *cookieHeadPlan {
	head := compileCookieProduct(p, f, words, projection, fragmentForms)
	if head != nil || projection == nil || projection.forms == nil {
		return head
	}
	// The name classifier does not feed framing, role selection or
	// fragment actions. Factor just this dimension, retaining the
	// smaller single-table representation for plans that fit.
	keys := *projection
	keys.forms = nil
	head = compileCookieProduct(p, f, words, &keys, fragmentForms)
	if head != nil {
		head.nameSide = projection.forms
		head.nameSideShift, head.nameSideNext = compactCookieDFA(projection.forms, head.nameSideClass[:])
		head.nameSideOut = projection.forms.output
	}
	return head
}

func compileCookieProduct(p *CookiePlan, f *GrammarPlan, words []Word, projection *TextPlan, fragmentForms cookieFragments) *cookieHeadPlan {
	bare := fragmentForms.Forms
	var cut [256]bool
	for i := 0; i < len(fragmentForms.ContinueAfter); i++ {
		cut[fragmentForms.ContinueAfter[i]] = true
	}
	dict := new(cookieWords)
	if f != nil {
		dict = compileCookieWords(f, words)
	}
	if dict == nil {
		return nil
	}
	var keys [2]fieldPositions
	var forms *ASCIIClassifier
	maxRows := 256
	if projection != nil {
		if projection.fields != nil {
			keys = *projection.fields
		} else if projection.contains != nil {
			keys[0].literalPositions = *projection.contains
		}
		forms = projection.forms
		maxRows = 1024
	}
	a, b := &keys[0], &keys[1]
	type step struct {
		x, y               uint64
		form, bare, detail uint16
		resume             bool
		name, word         uint64
		header             uint16
		first              bool
	}
	m := p.names
	d := &cookieHeadPlan{names: projection != nil}
	for b, v := range cut {
		if v {
			d.cuts[b>>6] |= 1 << uint(b&63)
		}
	}
	d.sticky, _ = dict.outputs(dict.everywhere)
	start := step{first: true}
	if forms != nil {
		start.form = 1
	}
	if bare != nil {
		start.bare = 1
		d.factShift = uint8(fragmentForms.First - 1)
		d.prefixFacts = fragmentForms.Prefixes << d.factShift
	}
	if extra := fragmentForms.detail; extra.Forms != nil {
		d.detail = extra.Forms
		start.detail = 1
		d.detailShift = uint8(extra.First - 1)
		d.prefixFacts |= extra.Prefixes << d.detailShift
	}
	var matrix [][256]uint16
	if p.orphans != nil {
		start.header = 1
	}
	ids := map[step]uint16{start: 0}
	states := []step{start}
	for i := 0; i < len(states); i++ {
		s := states[i]
		facts, _ := dict.outputs(s.word)
		out := cookieHeadOutput{fragment: facts}
		if bare != nil {
			out.fragmentFacts = (bare.output[s.bare] | bare.output[1]&fragmentForms.Prefixes) << (fragmentForms.First - 1)
			if d.detail != nil {
				out.fragmentFacts |= (d.detail.output[s.detail] | d.detail.output[1]&fragmentForms.detail.Prefixes) << d.detailShift
			}
			if s.resume {
				// This row has consumed the cut byte. Its successors
				// carry only key/word state; the suffix owns the form.
				d.tail = cookieTail{next: bare.next, output: bare.output, primary: uint16(len(bare.next))}
				out.resume = resumeCookie(s.bare, s.detail)
				out.enter |= headWord
			}
		}
		if projection != nil {
			out.nameHit = projection.lex.classify(a.wordBits(s.x&^a.terminal) | b.wordBits(s.y&^b.terminal))
			out.nameEnd = projection.lex.classify(a.wordBits(s.x&a.terminal) | b.wordBits(s.y&b.terminal))
			if forms != nil {
				out.forms = forms.output[s.form]
			}
		}
		if s.name&m.hit != 0 {
			out.enter |= headContains
		}
		if s.word&dict.everywhere != 0 || out.nameHit != 0 {
			out.enter |= headWord
		}
		out.exact = s.name&m.exact != 0
		out.orphan = s.header != 0 && p.orphans.output[s.header] != 0
		d.out = append(d.out, out)
		var row [256]uint16
		name := s.name<<1&^m.anchored | m.starts
		fragment := s.word<<1&^dict.starts | dict.repeat
		if s.first {
			name |= m.anchored
			fragment |= dict.starts
		}
		for j := range row {
			c := byte(j)
			if c == ';' || c == '=' {
				continue
			}
			sym := &m.key[c]
			t := step{name: name & sym.positions, word: fragment & dict.accept[c]}
			if projection != nil {
				t.x, t.y = a.advance(s.x, c), b.advance(s.y, c)
				if s.first {
					t.x |= a.anchored & a.accept[c]
					t.y |= b.anchored & b.accept[c]
				}
				if s.form != 0 {
					t.form = forms.next[s.form][c]
				}
			}

			if !s.resume && (s.bare|s.detail) != 0 {
				t.bare = bare.next[s.bare][c]
				accept := bare.output[t.bare]&fragmentForms.Prefixes != 0
				if s.detail != 0 {
					t.detail = d.detail.next[s.detail][c]
					accept = accept || d.detail.output[t.detail]&fragmentForms.detail.Prefixes != 0
				}
				t.resume = t.bare|t.detail != 0 && (cut[c] || accept)
			}
			if s.header != 0 {
				t.header = p.orphans.next[s.header][c]
			}
			id, ok := ids[t]
			if !ok {
				if len(states) >= maxRows {
					return nil
				}
				id = uint16(len(states))
				states = append(states, t)
				ids[t] = id
			}
			row[j] = id
		}
		matrix = append(matrix, row)
	}
	// Each action depends either on the input octet or on the destination
	// state. Keep both observable while quotienting, then pack the six
	// event flags and the destination ID into a single transition.
	var actions [1][256]uint16
	for i, sym := range m.key {
		if sym.invalid != 0 {
			actions[0][i] |= headInvalid
		}
		if cookieSpace(byte(i)) {
			actions[0][i] |= headSpace
		}
		if i == 0 {
			actions[0][i] |= headNUL
		}
		if i == ':' {
			actions[0][i] |= headColon
		}
	}
	alpha, reps := cookieColumns(matrix, actions[:])
	// Pack the shape increment, transition column and wire terminators
	// together. The raw byte still owns the case-sensitive duplicate hash.
	for i, id := range alpha {
		d.symbol[i] = uint64(m.key[i].shape) | uint64(id)<<32
	}
	d.symbol['='] |= headEnd
	d.symbol[';'] |= headEnd
	d.symbol['\n'] |= headLine
	next, _, outputs := cookieQuotient(matrix, reps, d.out)
	d.out = outputs
	d.shift = uint8(bits.Len(uint(len(reps) - 1)))
	d.next = make([]uint16, len(outputs)<<d.shift)
	for i := range outputs {
		for j, c := range reps {
			id := next[i*len(reps)+j]
			d.next[i<<d.shift|j] = id | outputs[id].enter | actions[0][c]
		}
	}
	return d
}

const (
	headEnd  uint64 = 1 << 40
	headLine uint64 = 1 << 41
)

func (p *cookieHeadPlan) step(state uint16, sym uint64) uint16 {
	return p.next[int(state&headRow)<<(p.shift&15)|int(byte(sym>>32))]
}

// Zero means no continuation. A live continuation, even with two
// dead states, must survive pending whitespace until the next non-space.
type cookieContinuation uint32

func resumeCookie(base, detail uint16) cookieContinuation {
	return cookieContinuation(base+1) | cookieContinuation(detail)<<cookieLaneBits
}

func (p *cookieHeadPlan) advanceTail(e *CookieEvent, seen *uint64, tail cookieContinuation, b byte, space bool, hash uint32, at int, prior *cookieCheckpoint) cookieContinuation {
	prev := tail.base()
	q := p.tail.next[prev][b]
	outputs := p.tail.output[q] << p.factShift
	count := tail >> cookieSpanShift
	if q >= p.tail.primary {
		if prev < p.tail.primary {
			count = 0
		}
		op := p.tail.ops[q-p.tail.primary]
		if op.left || op.right {
			op.markComparison(&prior.mark, &e.FragmentSpan, at-e.Start)
			if p.tail.comparison.stream {
				prior.compare(op.left, &e.FragmentSpan, at-e.Start, b)
			}
			count = 0
		} else if op.capture {
			end := e.FragmentSpan.End
			count = op.observe(&e.FragmentSpan, p.tail.span, count, at-e.Start, b, space, &prior.mark)
			if p.phrase != nil && !e.First {
				prior.phrases.inner(p.phrase, b, at-e.Start, e.FragmentSpan, end, op.mark)
			}
		} else {
			if op.reset {
				count = 0
			}
			if op.add && count <= op.max {
				count++
			}
			if count > op.max {
				outputs = 0
			}
		}
	} else if count != 0 {
		if prev >= p.tail.primary {
			count = 0
		} else {
			count = p.span.advance(e, count, b)
		}
	}
	r := uint16(tail >> cookieLaneBits & cookieLaneMask)
	if r != 0 {
		r = p.detail.next[r][b]
		outputs |= p.detail.output[r] << p.detailShift
	}
	if extra := outputs & p.prefixFacts &^ *seen; extra != 0 {
		p.observePrefix(e, hash, extra)
		*seen |= extra
	}
	if !space {
		e.FragmentFacts = outputs | *seen
		if q|r == 0 {
			return 0
		}
	}
	return resumeCookie(q, r) | count<<cookieSpanShift
}

// A head cut transfers only the registers preceding the continuation.
// The comparison buffer and phrase state belong to the slow reader.
type cookieHeadRun struct {
	state, seen, trimmed, form uint16
	hash, shape                uint32
	classes                    Class
	sticky, committed          uint64
	end, colon                 int
}

// Only the assignment delimiter selects name facts. A bare fragment
// instead learns the word set at its final non-space byte.
func (p *cookieHeadPlan) read(raw []byte, a int, out *CookiePair, e *CookieEvent, wire *cookieWire) (int, uint32) {
	stop := headEnd
	if wire != nil {
		stop |= headLine
	}
	side, class, sideShift := p.nameSideNext, &p.nameSideClass, p.nameSideShift&15
	var state, seen, form, trimmed uint16
	var shape uint32
	var classes Class
	var sticky, committed uint64
	hash, end, colon := uint32(2166136261), a, -1
	if side != nil {
		form = 1
	}
	symTab, nextTab, shift := &p.symbol, p.next, p.shift&15
	i := a
read:
	for ; i < len(raw); i++ {
		var prev uint16
		if form != 0 {
			b := raw[i]
			sym := symTab[b]
			if sym&stop != 0 {
				break
			}
			prev = state
			state = nextTab[int(prev&headRow)<<shift|int(byte(sym>>32))]
			form = side[int(form)<<sideShift|int(class[b])]
			seen |= state
			shape += uint32(sym)
			hash = (hash ^ uint32(b)) * 16777619
			if state&(headWord|headSpace|headColon) == 0 {
				continue
			}
		} else {
			// A missing or dead side classifier stays inactive. Only a
			// framing or word event needs to leave this loop.
			for ; i < len(raw); i++ {
				b := raw[i]
				sym := symTab[b]
				if sym&stop != 0 {
					break read
				}
				prev = state
				state = nextTab[int(prev&headRow)<<shift|int(byte(sym>>32))]
				seen |= state
				shape += uint32(sym)
				hash = (hash ^ uint32(b)) * 16777619
				if state&(headWord|headSpace|headColon) != 0 {
					break
				}
			}
			if i == len(raw) {
				break
			}
		}
		// Snapshot only on entry to a gap, before a word ending in
		// that gap can affect the committed fragment.
		if state&headSpace != 0 && prev&headSpace == 0 {
			end, trimmed, committed = i, prev, sticky
		}
		if state&headColon != 0 {
			if prev&headSpace != 0 {
				prev = trimmed
			}
			if p.out[prev&headRow].orphan {
				colon = i
			}
		}
		if state&headWord != 0 {
			row := &p.out[state&headRow]
			classes |= row.nameHit
			sticky |= row.fragment & p.sticky
			if row.resume != 0 {
				x := cookieHeadRun{
					state: state, seen: seen, trimmed: trimmed, form: form,
					hash: hash, shape: shape, classes: classes, sticky: sticky,
					committed: committed, end: end, colon: colon,
				}
				return p.readTail(raw, i+1, stop, e, wire, x, row.resume)
			}
		}
	}
	if wire != nil && seen&headNUL != 0 {
		wire.nul = true
	}
	if i < len(raw) && raw[i] == '=' {
		p.commitName(e, state, seen, form, shape, classes, i)
	} else {
		x := cookieHeadRun{state: state, trimmed: trimmed, sticky: sticky, committed: committed, end: end, colon: colon}
		p.commitBare(e, &x, i)
		if !out.First && p.phrase != nil {
			p.finishFragmentPhrase(raw[a:e.End], e)
		}
	}
	return i, hash
}

// Only unassigned fragments need a phrase result. A cut can instead
// resume the same observer in readTail, including any pending space.
//
//go:noinline
func (p *cookieHeadPlan) finishFragmentPhrase(raw []byte, e *CookieEvent) {
	var phrases cookiePhrases
	if len(raw) <= int(p.phrase.limit) {
		phrases.replay(p.phrase, raw)
	}
	phrases.finish(p.phrase, e)
}

func (p *cookieHeadPlan) commitName(e *CookieEvent, state, seen, form uint16, shape uint32, classes Class, i int) {
	last := &p.out[state&headRow]
	e.NameKnown = p.names
	e.NameClasses, e.NameForms = classes|last.nameEnd, last.forms
	if p.nameSideOut != nil {
		e.NameForms = p.nameSideOut[form]
	}
	e.NameShape = shape
	e.NameMatch = seen&headContains != 0 || last.exact
	e.BadName = seen&headInvalid != 0 || i == e.Start
}

func (p *cookieHeadPlan) commitBare(e *CookieEvent, x *cookieHeadRun, i int) {
	if x.state&headSpace == 0 {
		x.end, x.trimmed, x.committed = i, x.state, x.sticky
	}
	e.End = x.end
	e.OrphanHeader = !e.First && x.colon > e.Start && x.end > x.colon+1
	last := &p.out[x.trimmed&headRow]
	e.FragmentWords = x.committed | last.fragment
	e.FragmentFacts |= last.fragmentFacts
}

//go:noinline
func (p *cookieHeadPlan) readTail(raw []byte, i int, stop uint64, e *CookieEvent, wire *cookieWire, x cookieHeadRun, tail cookieContinuation) (int, uint32) {
	var prior cookieCheckpoint
	var phrase *PhrasePlan
	if !e.First && p.phrase != nil {
		phrase = prior.phrases.replay(p.phrase, raw[e.Start:i])
	}
	prefixes := p.out[x.state&headRow].fragmentFacts & p.prefixFacts
	p.observePrefix(e, x.hash, prefixes)
	if tail>>cookieSpanShift != 0 {
		tail = p.span.start(e, tail, i-1-e.Start, raw[i-1])
	}
	for ; i < len(raw); i++ {
		b := raw[i]
		sym := p.symbol[b]
		if sym&stop != 0 {
			break
		}
		prev := x.state
		x.state = p.step(prev, sym)
		space := x.state&headSpace != 0
		if space && prev&headSpace == 0 {
			x.end, x.trimmed, x.committed = i, prev, x.sticky
		}
		if phrase != nil && !prior.phrases.outer(phrase, b, space) {
			phrase = nil
		}
		if x.form != 0 {
			x.form = p.nameSideNext[int(x.form)<<p.nameSideShift|int(p.nameSideClass[b])]
		}
		x.seen |= x.state
		x.shape += uint32(sym)
		x.hash = (x.hash ^ uint32(b)) * 16777619
		if tail != 0 {
			tail = p.advanceTail(e, &prefixes, tail, b, space, x.hash, i, &prior)
		}
		if x.state&headWord != 0 {
			row := &p.out[x.state&headRow]
			if row.resume != 0 {
				tail, prefixes = row.resume, row.fragmentFacts&p.prefixFacts
				p.observePrefix(e, x.hash, prefixes)
				if tail>>cookieSpanShift != 0 {
					tail = p.span.start(e, tail, i-e.Start, b)
				}
			}
			x.classes |= row.nameHit
			x.sticky |= row.fragment & p.sticky
		}
		if x.state&headColon != 0 {
			if prev&headSpace != 0 {
				prev = x.trimmed
			}
			if p.out[prev&headRow].orphan {
				x.colon = i
			}
		}
	}
	if wire != nil && x.seen&headNUL != 0 {
		wire.nul = true
	}
	if i < len(raw) && raw[i] == '=' {
		e.FragmentFacts, e.PrefixExcluded, e.PrefixWithinLimit = 0, false, false
		e.FragmentSpan = CookieSpan{}
		p.commitName(e, x.state, x.seen, x.form, x.shape, x.classes, i)
	} else {
		p.commitBare(e, &x, i)
		p.finishPrefix(e, &prior, raw)
	}
	return i, x.hash
}
