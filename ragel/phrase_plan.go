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

type PhrasePlan struct {
	reject    [256]bool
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
		if _, ok := ids[r.Name]; ok || r.Name == "" || (len(r.Rules) == 0) != (r.Tail != nil) || len(r.Rules) > 64 {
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
		var key tableKey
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
			if v.Immediate {
				if v.Next == "" || v.Output != 0 || v.On != "" || st.Words != nil && v.Quoting != WordBare {
					return nil, errors.New("ragel: invalid immediate action")
				}
				r.early |= 1 << j
			} else if v.On != "" {
				if err := r.addBoundary(p, &v, j); err != nil {
					return nil, err
				}
			} else if v.Next != "" {
				r.edges |= 1 << j
			}
			if v.Output != 0 {
				r.ends |= 1 << j
			}
			key[j] = v.Pattern
		}
		size := len(st.Rules)
		if len(st.Windows) != 0 {
			r.windows = make([]phraseWindow, len(st.Windows))
			for j, v := range st.Windows {
				w := &r.windows[j]
				if err := w.configure(v, s.MaxBytes); err != nil {
					return nil, err
				}
				if v.After != "" {
					k := 0
					for k < size && key[k] != v.After {
						k++
					}
					if k >= len(key) {
						return nil, errors.New("ragel: too many window triggers")
					}
					if k == size {
						key[k] = v.After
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
		}
		m := tables[key]
		if m == nil {
			var err error
			m, err = CompileASCIIClassifier(key[:size], 1024)
			if err != nil {
				return nil, fmt.Errorf("ragel: phrase row %q: %w", st.Name, err)
			}
			tables[key] = m
			p.size += len(m.next)
			if p.size > 16384 {
				return nil, errors.New("ragel: phrase graph exceeds table budget")
			}
		}
		for _, w := range r.windows {
			if w.start&m.output[1] != 0 {
				return nil, errors.New("ragel: ambiguous empty window trigger")
			}
		}
		if m.output[1]&r.early != 0 {
			return nil, errors.New("ragel: nullable immediate action")
		}
		r.forms = m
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
	register         phraseRegister
	marks            [phraseWindows]windowMark
	word             phraseWord
	entered          uint64
	row, q, n, width uint16
	tail, over       bool
	lastSep          byte
	call             callCursor
}

func (a *phraseAction) enabled(s *phraseCursor, row *phraseRow) bool {
	return (a.quoting == 0 || s.word.quoting&a.quoting != 0) && s.width >= a.min && s.width <= a.max && s.entered&(a.require|a.exclude) == a.require && (a.windows == 0 || s.selected(row, a.windows))
}

func (s *phraseCursor) advance(p *PhrasePlan, b byte) {
	if s.n == p.limit {
		s.over = true
		return
	}
	if s.n == 0 {
		s.q = 1
	}
	s.n++
	if p.reject[b] {
		s.q = 0
		return
	}
	if s.q == 0 {
		return
	}
	row := &p.rows[s.row]
	if s.width == 0 && row.skip && p.separator[b] && s.word.quoting == 0 {
		s.lastSep = b
		return
	}
	if row.end != nil {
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
		s.advanceWord(row, b, p.separator[b])
		return
	}
	if p.separator[b] {
		if !s.tail && s.width > 0 && s.cross(row, b, row.edges) {
			return
		}
		s.tail = true
	}
	s.putLexical(row, b)
}

func (s *phraseCursor) cross(row *phraseRow, b byte, mask uint64) bool {
	if !s.referenceOK(row) {
		return false
	}
	for edges := row.forms.output[s.q] & mask; edges != 0; edges &= edges - 1 {
		a := &row.actions[bits.TrailingZeros64(edges)]
		if !a.enabled(s, row) {
			continue
		}
		s.lastSep = b
		s.tail = false
		s.entered |= a.entered
		if len(row.windows) != 0 {
			clear(s.marks[:len(row.windows)])
		}
		s.row, s.q, s.width = a.next, 1, 0
		if row.words != nil {
			s.word = phraseWord{count: s.word.count}
		}
		return true
	}
	return false
}

func (s *phraseCursor) facts(p *PhrasePlan) PhraseFacts {
	if s.over {
		return PhraseFacts{Status: Overflow}
	}
	f := PhraseFacts{Entered: s.entered}
	q := s.q
	if s.n == 0 {
		q = 1
	} else if q == 0 {
		return f
	}
	r := &p.rows[s.row]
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
	for hits := r.forms.output[q] & r.ends; hits != 0; hits &= hits - 1 {
		a := &r.actions[bits.TrailingZeros64(hits)]
		if a.enabled(s, r) {
			f.Output |= a.output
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
	return !r.cursor.over && r.cursor.q != 0 && !r.cursor.call.bad && !r.cursor.call.over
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
