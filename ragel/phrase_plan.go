package ragel

import (
	"errors"
	"fmt"
	"math/bits"
)

// A PhraseSpec is a deterministic graph of anchored ASCII productions.
// The first state is the entry. Every transition consumes at least one
// content byte, including immediate edges and self references. Whole tails
// and the first word of each production share a single classifier.
type PhraseSpec struct {
	Reject     string
	States     []PhraseState
	Separators string
	MaxBytes   int
}

type PhraseState struct {
	Reference      PhraseReference
	Windows        []PhraseWindow
	Name           string
	SkipSeparators bool
	Rules          []PhraseRule
	Words          *PhraseWords
	// A specialized tail owns the rest of a phrase. It is mutually
	// exclusive with token edges and emits only on complete acceptance.
	Tail *PhraseTail
}

// At the first separator the first applicable Next wins. If no edge
// matches, the same DFA continues as a whole-tail recognizer. Outputs
// are ORed only at EOF. Entered persists across transitions, including
// failed tails. It identifies the committed production, not a match.
// Min and Max bound the width of this production, excluding skipped
// separators. Zero Max uses the plan limit.
type PhraseRule struct {
	// On selects punctuation that terminates a word instead of the
	// general separator set. The byte belongs to this transition.
	On string
	// Immediate commits the first complete prefix and delegates the
	// untouched suffix, even without a separating byte. It never consumes
	// a lookahead byte or restarts the recognition of the current word.
	Immediate bool
	// Windows requires each selected bounded subrange of the current token.
	Windows         uint8
	Pattern         string
	Next            string
	Entered, Output uint64
	// Require and Exclude inspect committed transitions before this rule.
	// Reusing a lexical row after a qualified prefix therefore needs no
	// second DFA and does not reclassify any part of the prefix.
	Require, Exclude uint64
	Quoting          PhraseQuoting
	Min, Max         int
}

type PhraseTail struct {
	Calls    *CallPlan
	Endpoint *EndpointSpec
	Output   uint64
}

type phraseTail struct {
	calls    *CallPlan
	endpoint EndpointSpec
	output   uint64
}

type phraseRuleBank struct {
	forms              *ASCIIClassifier
	edges, ends, early uint64
}

const maxPhraseBanks = 4

type PhrasePlan struct {
	reject    [256]bool
	dead0     [256]bool
	entries   map[string]uint16
	rows      []phraseRow
	separator [256]bool
	limit     uint16
	size      int
}
type phraseRow struct {
	reference          PhraseReference
	boundaries         *phraseDelimiters
	windows            []phraseWindow
	words              *phraseWords
	end                *phraseTail
	forms              *ASCIIClassifier
	actions            []phraseAction
	edges, ends, early uint64
	extra              []phraseRuleBank
	skip               bool
}
type phraseAction struct {
	windows                           uint8
	quoting                           PhraseQuoting
	entered, output, require, exclude uint64
	next, min, max                    uint16
}

func CompilePhrase(s PhraseSpec) (*PhrasePlan, error) {
	if len(s.States) < 1 || len(s.States) > 256 || s.MaxBytes < 1 || s.MaxBytes > 65535 {
		return nil, errors.New("ragel: invalid phrase budget")
	}
	p := &PhrasePlan{rows: make([]phraseRow, len(s.States)), limit: uint16(s.MaxBytes)}
	for i := 0; i < len(s.Reject); i++ {
		p.reject[s.Reject[i]] = true
	}
	for i := 0; i < len(s.Separators); i++ {
		b := s.Separators[i]
		if b >= 128 || p.reject[b] {
			return nil, errors.New("ragel: expected an ASCII phrase separator")
		}
		p.separator[b] = true
	}
	var produced uint64
	var bind, compare bool
	ids := make(map[string]uint16, len(p.rows))
	for i, r := range s.States {
		if _, ok := ids[r.Name]; ok || r.Name == "" || (len(r.Rules) == 0) != (r.Tail != nil) || len(r.Rules) > maxPhraseBanks*64 || len(r.Windows) != 0 && len(r.Rules) > 64 {
			return nil, errors.New("ragel: invalid phrase state")
		}
		ids[r.Name] = uint16(i)
		if r.Reference != noPhraseReference {
			if r.Words == nil || r.Reference > RequireSameWord || s.MaxBytes > 2*phraseRememberLimit {
				return nil, errors.New("ragel: invalid word reference")
			}
			bind = bind || r.Reference == RememberWord
			compare = compare || r.Reference == RequireSameWord
			p.rows[i].reference = r.Reference
		}
		for _, a := range r.Rules {
			produced |= a.Entered
		}
	}
	if bind != compare {
		return nil, errors.New("ragel: unpaired word reference")
	}
	p.entries = ids
	type tableKey [64]string
	tables := make(map[tableKey]*ASCIIClassifier)
	lexicons := make(map[PhraseWords]*phraseWords)
	seenCalls := make(map[*CallPlan]bool)
	for i, st := range s.States {
		r := &p.rows[i]
		r.skip = st.SkipSeparators
		if len(st.Windows) > phraseWindows || len(st.Windows) != 0 && st.Tail != nil {
			return nil, errors.New("ragel: invalid phrase windows")
		}
		if spec := st.Words; spec != nil {
			if st.Tail != nil {
				return nil, errors.New("ragel: word row with tail")
			}
			if lexicons[*spec] == nil {
				lex, err := compilePhraseWords(*spec, &p.separator)
				if err != nil {
					return nil, err
				}
				lexicons[*spec] = lex
			}
			r.words = lexicons[*spec]
		}
		if t := st.Tail; t != nil {
			if t.Output == 0 || (t.Calls == nil) == (t.Endpoint == nil) {
				return nil, errors.New("ragel: invalid phrase tail")
			}
			r.end = &phraseTail{output: t.Output, calls: t.Calls}
			if t.Endpoint != nil {
				if !t.Endpoint.valid() {
					return nil, errors.New("ragel: invalid phrase endpoint")
				}
				r.end.endpoint = *t.Endpoint
			}
			if m := t.Calls; m != nil && !seenCalls[m] {
				if m.heads == nil {
					return nil, errors.New("ragel: uncompiled call tail")
				}
				seenCalls[m] = true
				p.size += m.rows
				if p.size > 16384 {
					return nil, errors.New("ragel: phrase graph exceeds table budget")
				}
			}
			continue
		}
		r.actions = make([]phraseAction, len(st.Rules))
		bankCount := (len(st.Rules) + 63) / 64
		var keys [maxPhraseBanks]tableKey
		var keySizes [maxPhraseBanks]int
		for j, v := range st.Rules {
			if v.Require&v.Exclude != 0 || v.Require&^produced != 0 {
				return nil, errors.New("ragel: unsatisfiable phrase reference")
			}
			if v.Quoting != 0 && (st.Words == nil || v.Quoting&^(WordBare|WordQuoted) != 0) {
				return nil, errors.New("ragel: invalid quoting reference")
			}
			if v.Windows>>len(st.Windows) != 0 {
				return nil, errors.New("ragel: unbound phrase window")
			}
			to, ok := ids[v.Next]
			if v.Next != "" && (!ok || !v.Immediate && v.On == "" && len(s.Separators) == 0) || v.Next == "" && (v.Entered != 0 || v.Output == 0) || v.Pattern == "" {
				return nil, errors.New("ragel: invalid phrase action or reference")
			}
			hi := v.Max
			if hi == 0 {
				hi = s.MaxBytes
			}
			if v.Min < 0 || hi < 1 || hi > s.MaxBytes || v.Min > hi {
				return nil, errors.New("ragel: invalid phrase width")
			}
			r.actions[j] = phraseAction{windows: v.Windows, quoting: v.Quoting, entered: v.Entered, output: v.Output, require: v.Require, exclude: v.Exclude, next: to, min: uint16(v.Min), max: uint16(hi)}
			bi := j >> 6
			bit := uint64(1) << (j & 63)
			var dst *phraseRuleBank
			if bi > 0 {
				for len(r.extra) < bi {
					r.extra = append(r.extra, phraseRuleBank{})
				}
				dst = &r.extra[bi-1]
			}
			if v.Immediate {
				if v.Next == "" || v.Output != 0 || v.On != "" || st.Words != nil && v.Quoting != WordBare {
					return nil, errors.New("ragel: invalid immediate action")
				}
				if dst != nil {
					dst.early |= bit
				} else {
					r.early |= bit
				}
			} else if v.On != "" {
				if bi > 0 {
					return nil, errors.New("ragel: punctuation beyond first rule bank")
				}
				if err := r.addBoundary(p, &v, j); err != nil {
					return nil, err
				}
			} else if v.Next != "" {
				if dst != nil {
					dst.edges |= bit
				} else {
					r.edges |= bit
				}
			}
			if v.Output != 0 {
				if dst != nil {
					dst.ends |= bit
				} else {
					r.ends |= bit
				}
			}
			keys[bi][j&63] = v.Pattern
			keySizes[bi] = (j & 63) + 1
		}
		if len(st.Windows) != 0 {
			size := len(st.Rules)
			r.windows = make([]phraseWindow, len(st.Windows))
			for j, v := range st.Windows {
				w := &r.windows[j]
				if err := w.configure(v, s.MaxBytes); err != nil {
					return nil, err
				}
				if v.After != "" {
					k := 0
					for k < size && keys[0][k] != v.After {
						k++
					}
					if k >= len(keys[0]) {
						return nil, errors.New("ragel: too many window triggers")
					}
					if k == size {
						keys[0][k] = v.After
						size++
					}
					w.start = 1 << k
				}
				if v.Pattern != "" {
					own := tableKey{v.Pattern}
					if tables[own] == nil {
						m, err := CompileASCIIClassifier(own[:1], 1024)
						if err != nil {
							return nil, err
						}
						tables[own] = m
						p.size += len(m.next)
						if p.size > 16384 {
							return nil, errors.New("ragel: phrase graph exceeds table budget")
						}
					}
					w.m = tables[own]
				}
			}
			keySizes[0] = size
		}
		for bi := 0; bi < bankCount; bi++ {
			m := tables[keys[bi]]
			if m == nil {
				var err error
				m, err = CompileASCIIClassifier(keys[bi][:keySizes[bi]], 1024)
				if err != nil {
					return nil, fmt.Errorf("ragel: phrase row %q: %w", st.Name, err)
				}
				tables[keys[bi]] = m
				p.size += len(m.next)
				if p.size > 16384 {
					return nil, errors.New("ragel: phrase graph exceeds table budget")
				}
			}
			if bi == 0 {
				for _, w := range r.windows {
					if w.start&m.output[1] != 0 {
						return nil, errors.New("ragel: ambiguous empty window trigger")
					}
				}
				if m.output[1]&r.early != 0 {
					return nil, errors.New("ragel: nullable immediate action")
				}
				r.forms = m
			} else {
				if m.output[1]&r.extra[bi-1].early != 0 {
					return nil, errors.New("ragel: nullable immediate action")
				}
				r.extra[bi-1].forms = m
			}
		}
	}
	for c := 0; c < 256; c++ {
		r := p.Start()
		alive := r.Put(byte(c))
		if !alive && !r.cursor.over && r.cursor.entered == 0 && !r.cursor.usedCall && !r.cursor.usedMarks {
			p.dead0[c] = true
		}
	}
	return p, nil
}

// States reports the total number of classifier rows, counting a shared
// table once. The runtime visits one active row per byte at most.
func (p *PhrasePlan) States() int { return p.size }

// PhraseFacts contains no source capability. With status zero, Output
// describes a complete match (zero for a miss). Entered survives a miss
// but is never in itself acceptance. Overflow invalidates all outputs.
type PhraseFacts struct {
	Entered, Output uint64
	Status          GrammarStatus
}

// A machine can be checkpointed by value at a grammar-owned endpoint.
// It holds no chunks, token list, execution callbacks or string keys.
type phraseCursor struct {
	register                   phraseRegister
	marks                      [phraseWindows]windowMark
	word                       phraseWord
	entered                    uint64
	row, q, n, width           uint16
	qHi                        [maxPhraseBanks - 1]uint16
	tail, over                 bool
	usedMarks, usedCall        bool
	lastSep                    byte
	call                       callCursor
}

func (s *phraseCursor) reset(entry uint16) {
	s.register.size = 0
	if s.usedMarks {
		s.marks = [phraseWindows]windowMark{}
		s.usedMarks = false
	}
	if s.usedCall {
		s.call = callCursor{}
		s.usedCall = false
	}
	s.word = phraseWord{}
	s.entered = 0
	s.row, s.q, s.n, s.width = entry, 0, 0, 0
	s.qHi = [maxPhraseBanks - 1]uint16{}
	s.tail, s.over = false, false
	s.lastSep = 0
}

func (s *phraseCursor) resetStates(row *phraseRow) {
	if row.forms != nil {
		s.q = row.forms.initOff()
	} else {
		s.q = 1
	}
	for k := range row.extra {
		s.qHi[k] = row.extra[k].forms.initOff()
	}
}

func (s *phraseCursor) kill(row *phraseRow) {
	s.q = 0
	for k := range row.extra {
		s.qHi[k] = 0
	}
}

func (s *phraseCursor) alive(row *phraseRow) bool {
	if s.q != 0 {
		return true
	}
	for k := range row.extra {
		if s.qHi[k] != 0 {
			return true
		}
	}
	return false
}

func (a *phraseAction) enabled(s *phraseCursor, row *phraseRow) bool {
	return (a.quoting == 0 || s.word.quoting&a.quoting != 0) && s.width >= a.min && s.width <= a.max && s.entered&(a.require|a.exclude) == a.require && (a.windows == 0 || s.selected(row, a.windows))
}

func (s *phraseCursor) advance(p *PhrasePlan, b byte) {
	if s.n == p.limit {
		s.over = true
		return
	}
	row := &p.rows[s.row]
	if s.n == 0 {
		s.resetStates(row)
	}
	s.n++
	if p.reject[b] {
		s.kill(row)
		return
	}
	if !s.alive(row) {
		return
	}
	if s.width == 0 && row.skip && p.separator[b] && s.word.quoting == 0 {
		s.lastSep = b
		return
	}
	if row.end != nil {
		s.usedCall = true
		s.width++
		if plan := row.end.calls; plan != nil {
			if s.width == 1 {
				s.call.before = s.lastSep
			}
			s.call.advance(plan, b)
		} else {
			s.call.pair.put(row.end.endpoint, b)
		}
		return
	}
	if row.words != nil {
		s.advanceWord(p, row, b, p.separator[b])
		return
	}
	if p.separator[b] {
		if !s.tail && s.width > 0 && s.cross(p, row, b, row.edges, false) {
			return
		}
		s.tail = true
	}
	s.putLexical(p, row, b)
}

func (s *phraseCursor) cross(p *PhrasePlan, row *phraseRow, b byte, bank0Mask uint64, extraSep bool) bool {
	if !s.referenceOK(row) {
		return false
	}
	for edges := row.forms.outOff(s.q) & bank0Mask; edges != 0; edges &= edges - 1 {
		if s.takeEdge(p, row, b, bits.TrailingZeros64(edges)) {
			return true
		}
	}
	if !extraSep {
		for k := range row.extra {
			eb := &row.extra[k]
			for edges := eb.forms.outOff(s.qHi[k]) & eb.edges; edges != 0; edges &= edges - 1 {
				if s.takeEdge(p, row, b, (k+1)*64+bits.TrailingZeros64(edges)) {
					return true
				}
			}
		}
	}
	return false
}

func (s *phraseCursor) crossEarly(p *PhrasePlan, row *phraseRow, b byte) bool {
	if !s.referenceOK(row) {
		return false
	}
	for edges := row.forms.outOff(s.q) & row.early; edges != 0; edges &= edges - 1 {
		if s.takeEdge(p, row, b, bits.TrailingZeros64(edges)) {
			return true
		}
	}
	for k := range row.extra {
		eb := &row.extra[k]
		for edges := eb.forms.outOff(s.qHi[k]) & eb.early; edges != 0; edges &= edges - 1 {
			if s.takeEdge(p, row, b, (k+1)*64+bits.TrailingZeros64(edges)) {
				return true
			}
		}
	}
	return false
}

func (s *phraseCursor) takeEdge(p *PhrasePlan, row *phraseRow, b byte, idx int) bool {
	a := &row.actions[idx]
	if !a.enabled(s, row) {
		return false
	}
	s.lastSep = b
	s.tail = false
	s.entered |= a.entered
	if len(row.windows) != 0 {
		clear(s.marks[:len(row.windows)])
	}
	s.row, s.width = a.next, 0
	s.resetStates(&p.rows[a.next])
	if row.words != nil {
		s.word = phraseWord{count: s.word.count}
	}
	return true
}

func (s *phraseCursor) facts(p *PhrasePlan) PhraseFacts {
	if s.over {
		return PhraseFacts{Status: Overflow}
	}
	f := PhraseFacts{Entered: s.entered}
	r := &p.rows[s.row]
	q := s.q
	if s.n == 0 {
		q = r.forms.initOff()
	} else if !s.alive(r) {
		return f
	}
	if r.words != nil && (s.width == 0 || s.word.quote != 0 || !s.referenceOK(r)) {
		return f
	}
	if r.end != nil {
		if r.end.calls != nil {
			v := s.call.facts()
			if v.Status&Overflow != 0 {
				return PhraseFacts{Status: Overflow}
			}
			if v.Matched {
				f.Output = r.end.output
			}
		} else if s.call.pair.accepted(r.end.endpoint) {
			f.Output = r.end.output
		}
		return f
	}
	for hits := r.forms.outOff(q) & r.ends; hits != 0; hits &= hits - 1 {
		a := &r.actions[bits.TrailingZeros64(hits)]
		if a.enabled(s, r) {
			f.Output |= a.output
		}
	}
	for k := range r.extra {
		qh := s.qHi[k]
		eb := &r.extra[k]
		if s.n == 0 {
			qh = eb.forms.initOff()
		}
		for hits := eb.forms.outOff(qh) & eb.ends; hits != 0; hits &= hits - 1 {
			a := &r.actions[(k+1)*64+bits.TrailingZeros64(hits)]
			if a.enabled(s, r) {
				f.Output |= a.output
			}
		}
	}
	return f
}

type PhraseReader struct {
	plan   *PhrasePlan
	cursor phraseCursor
	done   bool
}

// PhraseEntry is a pre-resolved grammar position. It contains no request
// state. Compile entry references once for callers whose head token has
// already been classified. Only the unread suffix is passed to the reader.
type PhraseEntry struct {
	plan *PhrasePlan
	row  uint16
}

func (p *PhrasePlan) Entry(name string) (PhraseEntry, bool) {
	if p == nil {
		return PhraseEntry{}, false
	}
	row, ok := p.entries[name]
	if !ok {
		return PhraseEntry{}, false
	}
	return PhraseEntry{plan: p, row: row}, true
}

func (e PhraseEntry) Start() PhraseReader {
	return PhraseReader{plan: e.plan, cursor: phraseCursor{row: e.row}}
}

func (p *PhrasePlan) Start() PhraseReader { return PhraseReader{plan: p} }

func (r *PhraseReader) Active() bool { return r.plan != nil && len(r.plan.rows) > 0 && !r.done }

// Put advances an already owned cursor. False means no extension can
// match. Continuing is permitted to account for width and overflow.
func (r *PhraseReader) Put(b byte) bool {
	if !r.Active() {
		return false
	}
	r.cursor.advance(r.plan, b)
	return !r.cursor.over && r.cursor.alive(&r.plan.rows[r.cursor.row]) && !r.cursor.call.bad && !r.cursor.call.over
}

// Facts commits no source buffers. It may be used on a grammar-owned
// checkpoint without sealing the live reader.
func (r *PhraseReader) Facts() PhraseFacts {
	if !r.Active() {
		return PhraseFacts{Status: Invalid}
	}
	return r.cursor.facts(r.plan)
}

// Feed accepts arbitrary chunk boundaries. An overflow never exposes an
// accepted prefix. On a miss, the cursor remains responsible for the
// complete width even when the DFA is already dead.
func (r *PhraseReader) Feed(data []byte, final bool) PhraseFacts {
	if r.done || r.plan == nil || len(r.plan.rows) == 0 {
		return PhraseFacts{Status: Invalid}
	}
	for _, b := range data {
		r.cursor.advance(r.plan, b)
	}
	r.done = final
	if r.cursor.over {
		return PhraseFacts{Status: Overflow}
	}
	if !final {
		return PhraseFacts{Status: Partial | Pending}
	}
	return r.cursor.facts(r.plan)
}
