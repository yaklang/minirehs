package ragel

import (
	"fmt"
	"math/bits"
)

// JoinWords combines subscribers before the AC tables are built. An ID
// identifies a spelling including its case and boundary semantics. Distinct
// IDs may share a trie path and still have independent boundary predicates.
func JoinWords(groups ...[]Word) ([]Word, error) {
	var byID [65]int
	var out []Word
	for _, group := range groups {
		for _, w := range group {
			if w.ID == 0 || w.ID > 64 || w.Match > WordBoundary || len(w.Text) == 0 || len(w.Text) > 64 {
				return nil, fmt.Errorf("ragel: invalid word %d", w.ID)
			}
			if w.FoldASCII {
				b := []byte(w.Text)
				for i, c := range b {
					if c >= 'A' && c <= 'Z' {
						b[i] = c + 32
					}
				}
				w.Text = string(b)
			}
			if n := byID[w.ID]; n != 0 {
				old := &out[n-1]
				if old.Text != w.Text || old.Match != w.Match || old.FoldASCII != w.FoldASCII {
					return nil, fmt.Errorf("ragel: conflicting declarations for word %d", w.ID)
				}
				old.Class |= w.Class
				continue
			}
			out = append(out, w)
			byID[w.ID] = len(out)
		}
	}
	return out, nil
}

// IslandSpec describes a bounded identifier, gap, balanced group sequence.
// A sequence produces one node. Relations subscribe to the same node with
// predicates on its head, never on the union of labels across a field.
type IslandSpec struct {
	Sequences []GroupSequence
	Relations []HeadRelation
}
type GroupSequence struct {
	ID     FactID
	Open   byte
	Gap    string // zero or more bytes from this set before the opener
	MaxGap int
}
type HeadRelation struct {
	ID, Ref    FactID
	RequireAll Class
}

type islandTable struct {
	gap    byte
	width  int
	id     FactID
	byHead [65]uint64 // slot zero is an unclassified identifier
}
type islandProgram struct{ groups [256]*islandTable }

func compileIslands(spec *IslandSpec, lex *grammarLexicon) (*islandProgram, error) {
	if spec == nil {
		return nil, nil
	}
	if len(spec.Sequences) == 0 {
		return nil, fmt.Errorf("ragel: missing island sequence")
	}
	p := new(islandProgram)
	var ids [65]*islandTable
	var used uint64
	for _, seq := range spec.Sequences {
		bit := idBit(uint64(seq.ID))
		if bit == 0 || used&bit != 0 || (seq.Open != '(' && seq.Open != '[' && seq.Open != '{') || p.groups[seq.Open] != nil || seq.MaxGap < 0 {
			return nil, fmt.Errorf("ragel: invalid or repeated sequence %d", seq.ID)
		}
		t := &islandTable{id: seq.ID, width: seq.MaxGap}
		for i := 0; i < len(seq.Gap); i++ {
			b := seq.Gap[i]
			if b != ' ' && b != '\r' && b != '\n' && b != '\t' && b != '\v' && b != '\f' {
				return nil, fmt.Errorf("ragel: invalid sequence gap")
			}
			t.gap |= gapBit(b)
		}
		p.groups[seq.Open] = t
		ids[seq.ID] = t
		used |= bit
	}
	for _, r := range spec.Relations {
		bit := idBit(uint64(r.ID))
		if bit == 0 || bit&used != 0 || r.Ref > 64 || ids[r.Ref] == nil || r.RequireAll == 0 || r.RequireAll&^lex.classSet != 0 {
			return nil, fmt.Errorf("ragel: invalid relation %d", r.ID)
		}
		used |= bit
		for i, cls := range lex.classes {
			if cls&r.RequireAll == r.RequireAll {
				ids[r.Ref].byHead[i+1] |= bit
			}
		}
	}
	return p, nil
}

type grammarHead struct {
	span  GrammarSpan
	word  WordID
	valid bool
	gaps  byte
}

func gapBit(b byte) byte {
	switch b {
	case ' ':
		return 1
	case '\r':
		return 2
	case '\n':
		return 4
	case '\t':
		return 8
	case '\v':
		return 16
	case '\f':
		return 32
	}
	return 0
}

func (l *grammarLane) endIdentifier(s *GrammarStream, v *ViewFacts, end int) {
	l.haveIdent = false
	h := &l.candidate
	if !h.valid {
		return
	}
	h.span = GrammarSpan{l.identRaw, end, l.identStart, v.Bytes}
	ref := 0
	if s.emitting() {
		ref = s.emit(v, GrammarEvent{Kind: GrammarIdentifier, GrammarSpan: h.span, Word: h.word, Class: s.plan.labels(h.word)})
	}
	if v.Expr.State != Unsubscribed {
		l.expr.operand(s, v, exprOperand{kind: GrammarIdentifier, ref: ref, span: h.span})
	}
}

func (p *GrammarPlan) labels(id WordID) Class {
	if id == 0 {
		return 0
	}
	return p.lex.classes[id-1]
}

func (s *GrammarStream) completeIsland(v *ViewFacts, ev GrammarEvent, id WordID) int {
	t := s.plan.islands.groups[ev.Open]
	ev.Word = id
	ev.Class = s.plan.labels(id)
	ev.Rule = t.id
	rel := t.byHead[id]
	v.Islands |= idBit(uint64(t.id)) | rel
	if !s.emitting() {
		return 0
	}
	ev.Kind = GrammarArguments
	args := s.emit(v, ev)
	ev.Right = args
	ev.Kind = GrammarCall
	ev.Start = ev.Head.Start
	ev.RawStart = ev.Head.RawStart
	call := s.emit(v, ev)
	ev.Left = call
	for ; rel != 0; rel &= rel - 1 {
		ev.Kind = GrammarRelation
		ev.Rule = FactID(bits.TrailingZeros64(rel) + 1)
		s.emit(v, ev)
	}
	return call
}
