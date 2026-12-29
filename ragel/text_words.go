package ragel

import "math/bits"

// A compact position set has two kinds of starts (field or anywhere)
// and two kinds of ends (immediate or field end). Position zero of an
// anchored word must never be reached from its left neighbor, even if
// that neighbor finishes immediately before a new chunk.
type fieldPositions struct {
	literalPositions
	anchored, terminal uint64
}

func buildFieldPositions(words []Word) *[2]fieldPositions {
	var total int
	for _, w := range words {
		total += len(w.Text)
		if w.Match == WordBoundary || total > 128 {
			return nil
		}
	}
	if total == 0 {
		return nil
	}
	p := new([2]fieldPositions)
	for _, w := range words {
		k := 0
		if bits.Len64(p[0].ends)+len(w.Text) > 64 {
			k = 1
		}
		r := &p[k]
		start := bits.Len64(r.ends)
		if start+len(w.Text) > 64 {
			return nil
		}
		r.appendWord(w.Text, int(w.ID-1), w.FoldASCII)
		if w.Match == WordExact || w.Match == WordPrefix {
			r.anchored |= 1 << start
			r.starts &^= 1 << start
		}
		if w.Match == WordSuffix || w.Match == WordExact {
			r.terminal |= 1 << (start + len(w.Text) - 1)
		}
	}
	return p
}

func (p *fieldPositions) advance(prev uint64, c byte) uint64 {
	return (prev<<1&^p.anchored | p.starts) & p.accept[c]
}

func (p *fieldPositions) wordBits(state uint64) uint64 {
	if state&p.ends == 0 {
		return 0
	}
	hits, _ := p.outputs(state)
	return hits
}

// WordClasses returns only the declared word IDs and classes of an
// immutable field. This is the word-only projection of TextReader, with
// no mutable input conversion, form DFA or extra byte statistics.
func (p *TextPlan) WordClasses(text string) (uint64, Class) {
	ids, classes, _ := p.classifyString(text, nil)
	return ids, classes
}

// ClassifyString projects the word IDs, their classes and whole-field forms
// together from an immutable spelling. An impossible form stops only the
// form DFA. Overlapping words and terminal matches still see the entire
// field. For chunked fields use Start and Feed.
func (p *TextPlan) ClassifyString(text string) (uint64, Class, uint64) {
	return p.classifyString(text, p.forms)
}

func (p *TextPlan) classifyString(text string, forms *ASCIIClassifier) (uint64, Class, uint64) {
	var ids, accepted uint64
	if forms != nil && forms.maxLenLimit > 0 && len(text) >= forms.maxLenLimit {
		forms = nil
	}
	if forms != nil && (len(text) == 0 || p.lex.ids == 0) {
		return 0, 0, forms.ClassifyString(text)
	}
	if forms != nil && p.fields == nil {
		// The ordinary text reducer handles boundary lookahead and the
		// general vocabulary. Finalize with no second input submission.
		s := p.Start(nil)
		for i := 0; i < len(text); i++ {
			s.step(text[i], nil)
		}
		s.Feed(nil, true, nil)
		return s.Words, s.Classes, s.Forms
	}
	switch {
	case len(text) == 0 || p.lex.ids == 0:
		return 0, 0, 0
	case p.contains != nil:
		var state, seen uint64
		q := p.contains
		for i := 0; i < len(text); i++ {
			state = (state<<1 | q.starts) & q.accept[text[i]]
			seen |= state
		}
		ids, _ = q.outputs(seen)
	case p.fields != nil:
		a, b := &p.fields[0], &p.fields[1]
		c := text[0]
		x, y := (a.starts|a.anchored)&a.accept[c], (b.starts|b.anchored)&b.accept[c]
		xs, ys := x, y
		if forms != nil {
			// State zero is the absorbing dead row. Once there no further
			// access to the form table is required.
			state := forms.next[1][c]
			for i := 1; i < len(text); i++ {
				c = text[i]
				x = a.advance(x, c)
				y = b.advance(y, c)
				xs |= x
				ys |= y
				if state != 0 {
					state = forms.next[state][c]
				}
			}
			accepted = forms.output[state]
		} else if b.ends == 0 {
			for i := 1; i < len(text); i++ {
				x = a.advance(x, text[i])
				xs |= x
			}
		} else {
			for i := 1; i < len(text); i++ {
				c = text[i]
				x = a.advance(x, c)
				y = b.advance(y, c)
				xs |= x
				ys |= y
			}
		}
		ids = a.wordBits(xs&^a.terminal|x) | b.wordBits(ys&^b.terminal|y)
	default:
		var s wordState
		for i := 0; i < len(text); i++ {
			ids |= s.textStep(&p.lex, text[i], i, ids)
		}
		ids |= s.right | s.suffix
	}
	return ids, p.lex.classify(ids), accepted
}

func (s *wordState) textStep(lex *grammarLexicon, c byte, offset int, seen uint64) uint64 {
	ident := grammarIdent(c)
	var direct uint64
	if s.right != 0 {
		if !ident {
			direct = s.right
		}
		s.right = 0
	}
	return direct | s.step(lex, c, offset, ident, seen|direct)
}

func (s *TextReader) stepFieldWords(c byte) {
	a, b := &s.plan.fields[0], &s.plan.fields[1]
	x, y := a.advance(s.positions, c), b.advance(s.positions2, c)
	if s.Bytes == 0 {
		x |= a.anchored & a.accept[c]
		y |= b.anchored & b.accept[c]
	}
	s.positions, s.positions2 = x, y
	s.Words |= a.wordBits(x&^a.terminal) | b.wordBits(y&^b.terminal)
}

// A complete prefix/substring view needs neither boundary history nor
// end-of-field lookahead. Keep the exact byte mask even on folded views.
func (l *grammarLexicon) prefixContainsView(data []byte) TextViewFacts {
	f := TextViewFacts{Bytes: len(data)}
	exact, folded := l.ac[0], l.ac[1]
	var a, b uint16
	for i, c := range data {
		f.Mask[c>>6] |= uint64(1) << (c & 63)
		var hits uint64
		if exact != nil {
			a, hits, _ = exact.Step(a, c)
		}
		if folded != nil {
			var more uint64
			b, more, _ = folded.Step(b, c)
			hits |= more
		}
		if hits == 0 {
			continue
		}
		f.Words |= hits & l.modes[WordContains]
		for q := hits & l.modes[WordPrefix]; q != 0; q &= q - 1 {
			k := bits.TrailingZeros64(q)
			if int(l.size[k]) == i+1 {
				f.Words |= 1 << k
			}
		}
	}
	f.Classes = l.classify(f.Words)
	return f
}
