package ragel

import (
	"errors"
	"unicode/utf8"
)

// InlineOperands attaches an existing operand table to the first standalone
// start symbol. A continuation byte inside a valid text rune cannot start
// an instruction. Input after the start is opaque to the boundary check.
type InlineOperands struct {
	Lexicon *BinaryLexicon
	Views   uint16
	Start   [4]uint64
	Limit   int
}

func compileInlineOperands(s *InlineOperands, v []LanguageView) (*InlineOperands, error) {
	if s == nil {
		return nil, nil
	}
	if s.Lexicon == nil || s.Lexicon.operands == nil || s.Limit < 1 || s.Limit > 65536 || s.Start == [4]uint64{} || s.Views&1 == 0 || s.Views>>(len(v)+1) != 0 {
		return nil, errors.New("ragel: invalid inline operands")
	}
	for i, x := range v {
		if s.Views&(2<<i) != 0 && (x.Fold != nil || x.Parent < 0 || x.Parent > i || s.Views&(1<<x.Parent) == 0) {
			return nil, errors.New("ragel: inline operands missing parent")
		}
	}
	p := *s
	return &p, nil
}

type operandPrefix struct {
	run     *operandScan
	pending [utf8.UTFMax]byte
	width   uint8
}

func (r *languageCursor) operandSlot(i int) *operandScan {
	s := r.operandBank[i]
	if s == nil {
		s = new(operandScan)
		r.operandBank[i] = s
	} else {
		*s = operandScan{}
	}
	return s
}

type InlineFacts struct {
	Operands   OperandFacts
	Start, End int
	Status     GrammarStatus
}

func (r *languageCursor) observeInstruction(i int, b byte, end bool) {
	p := r.plan.inline
	z := &r.cells[i]
	w := &z.instructions
	f := &z.facts.Inline
	limit := z.facts.Bytes
	if !end {
		if w.run != nil {
			r.operandByte(i, b, limit-1)
			return
		}
		w.pending[w.width] = b
		w.width++
	}
	for w.width != 0 {
		a := w.pending[:w.width]
		if w.run == nil {
			if !end && !utf8.FullRune(a) {
				return
			}
			_, n := utf8.DecodeRune(a)
			if n == 1 && p.Start[a[0]>>6]&(1<<(a[0]&63)) != 0 {
				w.run = r.operandSlot(i)
				f.Start = limit - int(w.width)
			} else {
				w.width -= uint8(n)
				copy(w.pending[:w.width], a[n:])
				continue
			}
		}
		r.operandByte(i, a[0], limit-int(w.width))
		w.width--
		copy(w.pending[:w.width], a[1:])
	}
}
func (r *languageCursor) operandByte(i int, b byte, at int) {
	z, p := &r.cells[i], r.plan.inline
	f := &z.facts.Inline
	if f.Operands.End {
		return
	}
	if at-f.Start >= p.Limit {
		f.Status |= Truncated
		return
	}
	z.instructions.run.put(p.Lexicon.operands, &f.Operands, b, z.facts.Terms)
	f.End = at + 1
}
