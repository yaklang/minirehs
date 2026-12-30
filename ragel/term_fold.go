package ragel

import "errors"

// TermFold is a leaf of a language plan. It subscribes only to dictionary
// outputs after a transformation. It shares the parent's dictionary cursor
// and all matched terms until the first byte which could change the spelling.
// InputLimit is measured on the parent, OutputLimit after the transform.
type TermFold struct {
	Quotes, Operators       string
	Escape                  *EscapePlan
	Leaders                 int
	OctalDigits             int
	OctalMin, OctalMax      byte
	InputLimit, OutputLimit int
}

type termFoldPlan struct {
	TermFold
	quote, operator [4]uint64
}

func compileTermFold(s TermFold) (*termFoldPlan, error) {
	if s.OutputLimit <= 0 || s.OutputLimit > 1<<20 || s.InputLimit < 0 || s.InputLimit > 1<<20 ||
		(s.Quotes == "") != (s.Operators == "") || s.Quotes == "" && s.Escape == nil ||
		s.Escape != nil && (!s.Escape.keep || !s.Escape.byteOnly || s.Leaders < 1 || s.Leaders > 8) ||
		s.Escape == nil && (s.Leaders != 0 || s.OctalDigits != 0) ||
		s.OctalDigits < 0 || s.OctalDigits > 3 || s.OctalMin > s.OctalMax {
		return nil, errors.New("ragel: invalid term fold")
	}
	if s.OctalDigits > 0 {
		for b := '0'; b <= '7'; b++ {
			if s.Escape.action[b] != escapeLiteral {
				return nil, errors.New("ragel: ambiguous octal selector")
			}
		}
	}
	p := &termFoldPlan{TermFold: s, quote: BuildByteSetMask(s.Quotes), operator: BuildByteSetMask(s.Operators)}
	if p.matches(p.quote, 0) || p.matches(p.operator, 0) || p.matches(p.quote, ' ') || p.matches(p.operator, ' ') || p.matches(p.quote, '\\') || p.matches(p.operator, '\\') {
		return nil, errors.New("ragel: ambiguous fold delimiter")
	}
	for i, w := range p.quote {
		if w&p.operator[i] != 0 {
			return nil, errors.New("ragel: overlapping fold delimiters")
		}
	}
	return p, nil
}
func (p *termFoldPlan) matches(mask [4]uint64, b byte) bool { return mask[b>>6]&(1<<(b&63)) != 0 }
func (p *termFoldPlan) starts(b byte) bool {
	return b == '\\' && p.Escape != nil || p.matches(p.quote, b)
}

// FoldedTerms publishes a changed spelling's term masks only. An
// unchanged or untriggered spelling yields Changed=false and no terms.
// Status also reports an exhausted input or output window.
type FoldedTerms struct {
	Terms   [2]uint64
	Changed bool
	Status  GrammarStatus
}
type termFoldState struct {
	FoldedTerms
	input, output   int
	spaces          [2]int
	quote, operator byte
	word            uint16
}

func (s *termFoldState) emit(p *termFoldPlan, m *LiteralMask, b byte) {
	if s.output >= p.OutputLimit {
		s.Status |= Truncated
		return
	}
	s.output++
	state, a, c := m.Step(s.word, b)
	s.word = state
	s.Terms[0] |= a
	s.Terms[1] |= c
}
func (s *termFoldState) flushJoin(p *termFoldPlan, m *LiteralMask) {
	s.emit(p, m, s.quote)
	for j, n := range s.spaces {
		if j != 0 && s.operator != 0 {
			s.emit(p, m, s.operator)
		}
		for ; n > 0 && s.Status == 0; n-- {
			s.emit(p, m, ' ')
		}
	}
	s.quote, s.operator = 0, 0
	s.spaces = [2]int{}
}

// Every branch consumes the current symbol or keeps a bounded prefix.
// Failed joins retain only the repeated space counts, never user text.
func (f *languageFork) foldStep(p *termFoldPlan, m *LiteralMask, b byte, end bool) {
	s := &f.fold
	if s.Status != 0 {
		return
	}
	if !end {
		if s.input >= p.InputLimit && p.InputLimit > 0 {
			f.foldStep(p, m, 0, true)
			s.Status |= Truncated
			return
		}
		s.input++
		if f.n == 0 && s.quote == 0 && !p.starts(b) {
			s.emit(p, m, b)
			return
		}
		f.buf[f.n] = b
		f.n++
	}
	for f.n != 0 && s.Status == 0 {
		a := f.buf[:f.n]
		x, used := a[0], 1
		emit := true
		if s.quote != 0 {
			switch {
			case x == ' ':
				j := 0
				if s.operator != 0 {
					j++
				}
				if s.spaces[j] < p.OutputLimit {
					s.spaces[j]++
				}
				emit = false
			case s.operator == 0 && p.matches(p.operator, x):
				s.operator = x
				emit = false
			case s.operator != 0 && x == s.quote:
				s.operator, s.quote = 0, 0
				s.spaces = [2]int{}
				s.Changed = true
				emit = false
			default:
				s.flushJoin(p, m)
			}
		}
		if emit && s.Status == 0 {
			if p.matches(p.quote, x) {
				s.quote = x
			} else if x == '\\' && p.Escape != nil {
				var ready bool
				x, used, ready = p.unescape(a, end)
				if !ready {
					return
				}
				if used > 1 {
					s.Changed = true
				}
				s.emit(p, m, x)
			} else {
				s.emit(p, m, x)
			}
		}
		f.n -= uint8(used)
		if f.n != 0 {
			copy(f.buf[:f.n], a[used:])
		}
	}
	if end && s.quote != 0 && s.Status == 0 {
		s.flushJoin(p, m)
	}
}

// At most Leaders+5 bytes are pending. An invalid escape commits its first
// byte literally, allowing a subsequent independent escape to succeed.
func (p *termFoldPlan) unescape(a []byte, end bool) (byte, int, bool) {
	i := 1
	for i < len(a) && i < p.Leaders && a[i] == '\\' {
		i++
	}
	if i == len(a) {
		return a[0], 1, end
	}
	code := a[i]
	if p.OctalDigits > 0 && code >= '0' && code <= '7' {
		v, n := 0, 0
		for n < p.OctalDigits {
			if i+n == len(a) {
				if !end {
					return 0, 0, false
				}
				break
			}
			d := a[i+n]
			if d < '0' || d > '7' {
				break
			}
			next := v*8 + int(d-'0')
			if next > 127 {
				break
			}
			v = next
			n++
		}
		if v >= int(p.OctalMin) && v <= int(p.OctalMax) {
			return byte(v), i + n, true
		}
		return a[0], 1, true
	}
	take := 1
	switch p.Escape.action[code] {
	case escapeLiteral:
		return a[0], 1, true
	case escapePair:
		take = 3
	case escapeUnit:
		take = 5
	}
	if i+take > len(a) {
		return a[0], 1, end
	}
	var buf [1]byte
	_, _, _, used := p.Escape.decode(buf[:0], a[i-1:i+take], nil, nil, 0)
	if used < 2 {
		return a[0], 1, true
	}
	return buf[0], i + take, true
}

// FoldedTerms returns only the declared leaf's completed result.
func (a FlowActions) FoldedTerms(t TrackKind, view int) (FoldedTerms, bool) {
	n, ok := a.languageWidth(t, view)
	if !ok {
		return FoldedTerms{}, false
	}
	return a.state.lang[t].folded(view, n)
}
func (r *languageCursor) folded(i, width int) (FoldedTerms, bool) {
	if r == nil || !r.closed || i <= 0 || i >= len(r.cells) || r.cells[0].facts.Bytes != width || r.plan.nodes[i].fold == nil {
		return FoldedTerms{}, false
	}
	if r.active&(1<<i) == 0 {
		p := &r.plan.nodes[i]
		k := p.Parent
		for r.active&(1<<k) == 0 {
			k = r.plan.nodes[k].Parent
		}
		n := r.cells[k].facts.Bytes
		if n > p.fold.OutputLimit || p.fold.InputLimit > 0 && n > p.fold.InputLimit {
			return FoldedTerms{Status: Truncated}, true
		}
		return FoldedTerms{}, true
	}
	f := r.cells[i].fold.FoldedTerms
	if !f.Changed {
		f.Terms = [2]uint64{}
	}
	return f, true
}
