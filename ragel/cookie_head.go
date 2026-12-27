package ragel

import (
	"errors"
	"math/bits"
)

// A compact head advances framing, name roles and fragment observers
// together. The low bits select a row in the compact alphabet. The high
// bits request only the actions produced by this edge.
type cookieHeadPlan struct {
	names       bool
	symbol      [256]uint64
	shift       uint8
	next        []uint16
	out         []cookieHeadOutput
	sticky      uint64
	tail        *ASCIIClassifier
	exclude     *cookiePrefixFilter
	prefixFacts uint64
	factShift   uint8
}
type cookieHeadOutput struct {
	enter, resume           uint16
	exact, orphan           bool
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
func CompileCookieNames(spec CookieSchema, names *TextPlan) (*CookieGrammar, error) {
	return compileCookieNames(spec, names, CookieFragmentPlan{})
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
	forms, first, prefixes := plan.Forms, plan.First, plan.Prefixes
	if forms == nil || len(forms.next) < 2 || first == 0 || first > 64 {
		return nil, errors.New("ragel: invalid Cookie fragment projection")
	}
	var live uint64
	for _, mask := range forms.output {
		live |= mask
	}
	if prefixes&^live != 0 {
		return nil, errors.New("ragel: unknown Cookie fragment prefix class")
	}
	if bits.Len64(live) > 65-int(first) {
		return nil, errors.New("ragel: Cookie fragment fact overflow")
	}
	live <<= first - 1
	for _, rule := range spec.Fragment.Grammar.Rules {
		if live&idBit(uint64(rule.ID)) != 0 {
			return nil, errors.New("ragel: duplicate Cookie fragment fact")
		}
	}
	return compileCookieNames(spec, names, plan)
}

func compileCookieNames(spec CookieSchema, names *TextPlan, projection CookieFragmentPlan) (*CookieGrammar, error) {
	if names == nil || (names.fields == nil && names.contains == nil && (names.forms == nil || names.lex.ids != 0)) || names.wordStats || names.open != 0 {
		return nil, errors.New("ragel: expected a compact Cookie name projection")
	}
	return compileCookieSchema(spec, names, projection)
}

func compileCookieHead(p *CookiePlan, f *GrammarPlan, words []Word, projection *TextPlan, fragmentForms CookieFragmentPlan) *cookieHeadPlan {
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
		x, y       uint64
		form, bare uint16
		resume     bool
		name, word uint64
		header     uint16
		first      bool
	}
	m := p.names
	d := &cookieHeadPlan{names: projection != nil}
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
			if s.resume {
				// This row has consumed the cut byte. Its successors
				// carry only key/word state; the suffix owns the form.
				d.tail = bare
				out.resume = s.bare + 1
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

			if s.bare != 0 && !s.resume {
				t.bare = bare.next[s.bare][c]
				t.resume = t.bare != 0 && (cut[c] || bare.output[t.bare]&fragmentForms.Prefixes != 0)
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

// A nonzero continuation stores 1 + the classifier state. Even the
// absorbing state has to survive pending spaces: trailing spaces vanish,
// but if another byte follows they belong to the fragment.
func (p *cookieHeadPlan) advanceTail(e *CookieEvent, seen *uint64, tail uint16, b byte, space bool, hash uint32) uint16 {
	q := p.tail.next[tail-1][b]
	outputs := p.tail.output[q] << p.factShift
	if extra := outputs & p.prefixFacts &^ *seen; extra != 0 {
		p.observePrefix(e, hash, extra)
		*seen |= extra
	}
	if !space {
		e.FragmentFacts = outputs | *seen
		if q == 0 {
			return 0
		}
	}
	return q + 1
}

// Only the assignment delimiter selects name facts. A bare fragment
// instead learns the word set at its final non-space byte. This keeps
// a match in pending whitespace from crossing either boundary.
func (p *cookieHeadPlan) read(raw []byte, a int, out *CookiePair, e *CookieEvent, wire *cookieWire) (i int, h uint32) {
	stop := headEnd
	if wire != nil {
		stop |= headLine
	}
	h = 2166136261
	var state, seen, trimmed, tail uint16
	var prefixes uint64
	var classes Class
	var sticky, committed uint64
	var shape uint32
	end, colon := a, -1
	for i = a; i < len(raw); i++ {
		b := raw[i]
		sym := p.symbol[b]
		if sym&stop != 0 {
			break
		}
		state = p.step(state, sym)
		seen |= state
		shape += uint32(sym)
		h = (h ^ uint32(b)) * 16777619
		if tail != 0 {
			tail = p.advanceTail(e, &prefixes, tail, b, state&headSpace != 0, h)
		}
		if state&(headWord|headSpace|headColon) != 0 {
			if state&headWord != 0 {
				row := &p.out[state&headRow]
				if row.resume != 0 {
					tail, prefixes = row.resume, row.fragmentFacts&p.prefixFacts
					p.observePrefix(e, h, prefixes)
				}
				classes |= row.nameHit
				sticky |= row.fragment & p.sticky
			}
			if state&headSpace != 0 {
				continue
			}
			if state&headColon != 0 && p.out[trimmed&headRow].orphan {
				colon = i
			}
		}
		end, trimmed, committed = i+1, state, sticky
	}
	if wire != nil && seen&headNUL != 0 {
		wire.nul = true
	}
	if i < len(raw) && raw[i] == '=' {
		last := &p.out[state&headRow]
		e.FragmentFacts, e.PrefixExcluded = 0, false
		e.NameKnown = p.names
		e.NameClasses, e.NameForms = classes|last.nameEnd, last.forms
		out.NameShape = shape
		out.NameMatch = seen&headContains != 0 || last.exact
		out.BadName = seen&headInvalid != 0 || i == a
	} else {
		out.End = end
		out.OrphanHeader = !out.First && colon > a && end > colon+1
		last := &p.out[trimmed&headRow]
		e.FragmentWords = committed | last.fragment
		e.FragmentFacts |= last.fragmentFacts
		if e.PrefixExcluded && e.FragmentFacts&p.exclude.trigger == 0 {
			e.PrefixExcluded = false
		}
	}
	return
}
