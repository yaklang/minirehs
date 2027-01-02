package ragel

import "errors"

// TextViewFacts is a full dictionary observation on a requested spelling.
// TextSubscription is cheaper for consumers requiring only classes/forms.
type TextViewFacts struct {
	Bytes        int
	Words, Forms uint64
	Classes      Class
	Status       GrammarStatus
	Mask         [4]uint64
}

// A folded AC transition serves every subscriber. Exact literals require
// only the case of the last 64 positions (the compiler's max word length).
// Non-ASCII bytes remain distinct in the automaton alphabet.
const maxScopedText = 4

type scopedTextTerm struct {
	upper, filter, word uint64
	column              uint8
	prefix              int
}
type scopedTextPlan struct {
	text  [maxScopedText]*TextPlan
	count int
	terms []scopedTextTerm
}
type scopedTextStream struct {
	words [maxScopedText]uint64
	forms [maxScopedText]uint16
	upper uint64
	mask  [4]uint64
}

func (b *Builder) ObserveTextViews(p *TextPlan) error {
	if p == nil || p.wordStats || p.lex.ids != p.lex.modes[WordPrefix]|p.lex.modes[WordContains] ||
		len(p.declarations) == 0 && p.forms == nil {
		return errors.New("ragel: expected prefix and substring text outputs")
	}
	var q scopeProgram
	if b.viewTerms.scopes != nil {
		q = *b.viewTerms.scopes
	}
	d := &q.text
	for _, prior := range d.text[:d.count] {
		if prior == p {
			return nil
		}
	}
	if d.count >= maxScopedText {
		return errors.New("ragel: view text output budget exceeded")
	}
	d.terms = append([]scopedTextTerm(nil), d.terms...)
	for _, w := range p.declarations {
		t := scopedTextTerm{column: uint8(d.count), word: 1 << (w.ID - 1)}
		if w.Match == WordPrefix {
			t.prefix = len(w.Text)
		}
		if !w.FoldASCII {
			for i := 0; i < len(w.Text); i++ {
				bit := uint64(1) << (len(w.Text) - 1 - i)
				t.filter |= bit
				if w.Text[i]-'A' < 26 {
					t.upper |= bit
				}
			}
		}
		d.terms = append(d.terms, t)
	}
	d.text[d.count] = p
	d.count++
	b.viewTerms.scopes = &q
	return nil
}

func (d *scopedTextPlan) augment(a []acItem) []acItem {
	id := scopeTermSlots
	for _, p := range d.text[:d.count] {
		for _, w := range p.declarations {
			a = scopeTerm(a, id, w.Text)
			id++
		}
	}
	return a
}

func (s *scopedTextStream) begin(d *scopedTextPlan) {
	*s = scopedTextStream{}
	for i, p := range d.text[:d.count] {
		if p.forms != nil {
			s.forms[i] = 1
		}
	}
}

func (s *scopedTextStream) accept(d *scopedTextPlan, b byte, n int, m *scopeSymbols) {
	s.mask[b>>6] |= 1 << (b & 63)
	s.upper <<= 1
	if b-'A' < 26 {
		s.upper |= 1
	}
	for i, p := range d.text[:d.count] {
		if j := s.forms[i]; j != 0 {
			s.forms[i] = p.forms.next[j][b]
		}
	}
	if m != nil {
		for _, id := range m.terms {
			t := &d.terms[id]
			if (t.prefix == 0 || t.prefix == n) && s.upper&t.filter == t.upper {
				s.words[t.column] |= t.word
			}
		}
	}
}

// Capture returns a value snapshot. It never starts another reader or
// fetches the original spelling, including for an unbound plan.
func (p *TextPlan) Capture(f RegionFacts, v ViewSpec) (TextViewFacts, bool) {
	x := f.scope(v)
	if x == nil || x.text == nil || p == nil {
		return TextViewFacts{}, false
	}
	d := &x.plan.text
	for i, q := range d.text[:d.count] {
		if p != q {
			continue
		}
		bits := x.text.words[i]
		out := TextViewFacts{Bytes: x.width, Words: bits, Classes: p.lex.classify(bits), Mask: x.text.mask}
		if p.forms != nil {
			out.Forms = p.forms.output[x.text.forms[i]]
		}
		return out, true
	}
	return TextViewFacts{}, false
}
