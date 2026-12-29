package ragel

import (
	"errors"
	"math/bits"
)

// A compact head advances framing, name roles and fragment observers
// together. The low bits select a row in the compact alphabet. The high
// bits request only the actions produced by this edge.
type listHeadPlan struct {
	phrase                 *PhrasePlan
	names                  bool
	symbol                 [256]uint64
	shift                  uint8
	next                   []uint16
	out                    []listHeadOutput
	sticky                 uint64
	detail, nameSide       *ASCIIClassifier
	nameSideClass          [256]byte
	nameSideShift          uint8
	nameSideNext           []uint16
	nameSideOut            []uint64
	tail                   listTail
	exclude                *listPrefixFilter
	span                   *listPrefixLimit
	cuts                   [4]uint64
	prefixFacts            uint64
	factShift, detailShift uint8
}
type listHeadOutput struct {
	enter                   uint16
	exact, orphan           bool
	resume                  listContinuation
	fragment, fragmentFacts uint64
	nameHit, nameEnd        Class
	forms                   uint64
}

const listHeadRow = 1<<10 - 1

const (
	listHeadContains uint16 = 1 << (10 + iota)
	listHeadInvalid
	listHeadWord
	listHeadSpace
	listHeadPrefix
	listHeadNUL
)

// CompileListNames binds a compact name vocabulary and optional forms
// to the same transitions as the List head. Only '=' commits these
// additional facts. Anchors refer to the complete raw name, including
// any whitespace immediately before '='. A plan must fit 128 word
// positions, without word-boundary lookahead, and 1024 product states.
// Independent name forms can use their own bounded state register when
// the Cartesian product would not fit. Both advance on the same edge.
func CompileListNames(spec ListSchema, names *TextPlan) (*ListProgram, error) {
	return compileListNames(spec, names, listFragments{})
}

// CompileListNamesWithFragmentForms also classifies each complete
// unassigned fragment on its trimmed raw span. Class i contributes
// FactID(first+i) to ListEvent.FragmentFacts at commit. These output
// bits must be distinct from the schema's rules and are not rule inputs.
// The classifier is folded into the same bounded head DFA as the names;
// an over-budget product fails compilation rather than replaying a span.
func CompileListNamesWithFragmentForms(spec ListSchema, names *TextPlan, forms *ASCIIClassifier, first FactID) (*ListProgram, error) {
	return CompileListNamesWithFragmentPlan(spec, names, ListFragmentPlan{Forms: forms, First: first})
}

// ListFragmentPlan classifies trimmed, unassigned List fragments.
// Bit i of Prefixes selects an accepting prefix of Forms (including the
// empty prefix) instead of a whole-span match for FactID(First+i).
// ContinueAfter is an optional byte set where the compiler may stop
// multiplying the name and fragment states. A live fragment continues
// on the next byte in the same delimiter loop. The cut cannot change
// the result; assignments discard all provisional outputs.
type ListFragmentPlan struct {
	Forms         *ASCIIClassifier
	First         FactID
	Prefixes      uint64
	ContinueAfter string
}

// CompileListNamesWithFragmentPlan binds optional prefix and continuation
// outputs to the same bounded name and fragment plans.
func CompileListNamesWithFragmentPlan(spec ListSchema, names *TextPlan, plan ListFragmentPlan) (*ListProgram, error) {
	return compileListFragments(spec, names, plan, ListFragmentPlan{})
}

// CompileListNamesWithFragmentDetail binds a second bounded classifier
// to the same raw span. Before the first cut the two classifiers share
// one head transition. A cut carries both residual states; dead branches
// need no suffix work. Only the primary plan can specify the cut bytes.
// A nonzero requireAny limits the detail to positions accepting one of
// the specified local output bits; impossible continuations are pruned.
func CompileListNamesWithFragmentDetail(spec ListSchema, names *TextPlan, plan, detail ListFragmentPlan, requireAny uint64) (*ListProgram, error) {
	if detail.Forms == nil || detail.ContinueAfter != "" {
		return nil, errors.New("ragel: invalid List fragment detail")
	}
	if requireAny != 0 {
		if _, err := detail.outputs(); err != nil {
			return nil, err
		}
		detail.Forms = selectListOutputs(detail.Forms, requireAny)
		if detail.Forms == nil {
			return nil, errors.New("ragel: unknown List detail guard")
		}
	}
	return compileListFragments(spec, names, plan, detail)
}

type listFragments struct {
	ListFragmentPlan
	detail ListFragmentPlan
}

func compileListFragments(spec ListSchema, names *TextPlan, plan, detail ListFragmentPlan) (*ListProgram, error) {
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
			return nil, errors.New("ragel: duplicate List fragment output")
		}
		live |= more
	}
	for _, rule := range spec.Fragment.Grammar.Rules {
		if live&idBit(uint64(rule.ID)) != 0 {
			return nil, errors.New("ragel: duplicate List fragment fact")
		}
	}
	return compileListNames(spec, names, listFragments{plan, detail})
}

func (plan ListFragmentPlan) outputs() (uint64, error) {
	forms, first, prefixes := plan.Forms, plan.First, plan.Prefixes
	if forms == nil || len(forms.next) < 2 || first == 0 || first > 64 {
		return 0, errors.New("ragel: invalid List fragment projection")
	}
	var live uint64
	for _, mask := range forms.output {
		live |= mask
	}
	if prefixes&^live != 0 {
		return 0, errors.New("ragel: unknown List fragment prefix class")
	}
	if bits.Len64(live) > 65-int(first) {
		return 0, errors.New("ragel: List fragment fact overflow")
	}
	return live << (first - 1), nil
}

func compileListNames(spec ListSchema, names *TextPlan, projection listFragments) (*ListProgram, error) {
	if names == nil || (names.fields == nil && names.contains == nil && (names.forms == nil || names.lex.ids != 0)) || names.wordStats || names.open != 0 {
		return nil, errors.New("ragel: expected a compact List name projection")
	}
	return compileListSchema(spec, names, projection)
}

func compileListHead(p *listActions, f *GrammarPlan, words []Word, projection *TextPlan, fragmentForms listFragments) *listHeadPlan {
	head := compileListProduct(p, f, words, projection, fragmentForms)
	if head != nil || projection == nil || projection.forms == nil {
		return head
	}
	// The name classifier does not feed framing, role selection or
	// fragment actions. Factor just this dimension, retaining the
	// smaller single-table representation for plans that fit.
	keys := *projection
	keys.forms = nil
	head = compileListProduct(p, f, words, &keys, fragmentForms)
	if head != nil {
		head.nameSide = projection.forms
		head.nameSideShift, head.nameSideNext = compactListDFA(projection.forms, head.nameSideClass[:])
		head.nameSideOut = projection.forms.output
	}
	return head
}

func compileListProduct(p *listActions, f *GrammarPlan, words []Word, projection *TextPlan, fragmentForms listFragments) *listHeadPlan {
	bare := fragmentForms.Forms
	var cut [256]bool
	for i := 0; i < len(fragmentForms.ContinueAfter); i++ {
		cut[fragmentForms.ContinueAfter[i]] = true
	}
	dict := new(listWords)
	if f != nil {
		dict = compileListWords(f, words)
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
		bareName           uint16
		first              bool
	}
	m := p.names
	d := &listHeadPlan{names: projection != nil}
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
		start.bareName = 1
	}
	ids := map[step]uint16{start: 0}
	states := []step{start}
	for i := 0; i < len(states); i++ {
		s := states[i]
		facts, _ := dict.outputs(s.word)
		out := listHeadOutput{fragment: facts}
		if bare != nil {
			out.fragmentFacts = (bare.output[s.bare] | bare.output[1]&fragmentForms.Prefixes) << (fragmentForms.First - 1)
			if d.detail != nil {
				out.fragmentFacts |= (d.detail.output[s.detail] | d.detail.output[1]&fragmentForms.detail.Prefixes) << d.detailShift
			}
			if s.resume {
				// This row has consumed the cut byte. Its successors
				// carry only key/word state; the suffix owns the form.
				d.tail = listTail{next: bare.next, output: bare.output, primary: uint16(len(bare.next))}
				out.resume = resumeList(s.bare, s.detail)
				out.enter |= listHeadWord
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
			out.enter |= listHeadContains
		}
		if s.word&dict.everywhere != 0 || out.nameHit != 0 {
			out.enter |= listHeadWord
		}
		out.exact = s.name&m.exact != 0
		out.orphan = s.bareName != 0 && p.orphans.output[s.bareName] != 0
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
			if p.table[c]&(listSplit|listAssign) != 0 {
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
			if s.bareName != 0 {
				t.bareName = p.orphans.next[s.bareName][c]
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
			actions[0][i] |= listHeadInvalid
		}
		if p.table[i]&listTrim != 0 {
			actions[0][i] |= listHeadSpace
		}
		if i == 0 {
			actions[0][i] |= listHeadNUL
		}
		if p.table[i]&listPrefix != 0 {
			actions[0][i] |= listHeadPrefix
		}
	}
	alpha, reps := listColumns(matrix, actions[:])
	// Pack the shape increment, transition column and wire terminators
	// together. The raw byte still owns the case-sensitive duplicate hash.
	for i, id := range alpha {
		d.symbol[i] = uint64(m.key[i].shape) | uint64(id)<<32
	}
	next, _, outputs := listQuotient(matrix, reps, d.out)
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

func (p *listHeadPlan) step(state uint16, sym uint64) uint16 {
	return p.next[int(state&listHeadRow)<<(p.shift&15)|int(byte(sym>>32))]
}

// Zero means no continuation. A live continuation, even with two
// dead states, must survive pending whitespace until the next non-space.
type listContinuation uint32

func resumeList(base, detail uint16) listContinuation {
	return listContinuation(base+1) | listContinuation(detail)<<listLaneBits
}

func (p *listHeadPlan) advanceTail(e *ListEvent, seen *uint64, tail listContinuation, b byte, space bool, hash uint32, at int, prior *listCheckpoint) listContinuation {
	prev := tail.base()
	q := p.tail.next[prev][b]
	outputs := p.tail.output[q] << p.factShift
	count := tail >> listSpanShift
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
	r := uint16(tail >> listLaneBits & listLaneMask)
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
	return resumeList(q, r) | count<<listSpanShift
}

// A head cut transfers only the registers preceding the continuation.
// The comparison buffer and phrase state belong to the slow reader.
