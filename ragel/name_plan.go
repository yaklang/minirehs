package ragel

import "errors"

// NameSpec declares a shared name grammar. Contains and Special are case
// insensitive over ASCII. Exact is case sensitive. The combined budget is
// 64 positions, including one position if Special is nonempty.
type NameSpec struct {
	Contains, Exact []string
	Special         string
}

// NamePlan is an immutable bit-parallel automaton. A field starts in
// the empty state. Exact and substring matches never share a start bit.
type NamePlan struct {
	key                          [256]nameByte
	starts, anchored, hit, exact uint64
	words                        []uint64
	width                        []uint8
}
type nameByte struct {
	positions         uint64
	shape             uint32
	invalid, alphabet uint8
}

func CompileNamePlan(s NameSpec) (*NamePlan, error) {
	p := new(NamePlan)
	for i := range p.key {
		c := byte(i)
		switch {
		case c >= 'a' && c <= 'z':
			p.key[i].alphabet = 2
		case c >= 'A' && c <= 'Z':
			p.key[i].alphabet = 1
		case c >= '0' && c <= '9':
			p.key[i].alphabet = 4
		case c == '+' || c == '/' || c == '-' || c == '_':
		default:
			p.key[i].alphabet = 8
		}
		switch {
		case c >= 'A' && c <= 'Z':
			p.key[i].shape = 1
		case c == '.':
			p.key[i].shape = 1 << 8
		case c >= 'a' && c <= 'z':
			p.key[i].shape = 1 << 16
		case c >= '0' && c <= '9' || c == '_':
			p.key[i].shape = 1 << 24
		default:
			if !cookieNameOctet(c) {
				p.key[i].invalid = 1
			}
		}
	}
	n := 0
	for group, words := range [][]string{s.Contains, s.Exact} {
		for _, w := range words {
			if len(w) == 0 || len(w) > 64-n {
				return nil, errors.New("ragel: empty or oversized field name pattern")
			}
			if group == 0 {
				p.starts |= 1 << n
			} else {
				p.anchored |= 1 << n
			}
			for i := 0; i < len(w); i++ {
				c := w[i]
				if c >= 128 {
					return nil, errors.New("ragel: invalid field name pattern")
				}
				p.key[c].positions |= 1 << n
				if group == 0 && isAlphaASCII(c) {
					p.key[c^32].positions |= 1 << n
				}
				n++
			}
			if group == 0 {
				p.words = append(p.words, 1<<(n-1))
				p.width = append(p.width, uint8(len(w)))
				p.hit |= 1 << (n - 1)
			} else {
				p.exact |= 1 << (n - 1)
			}
		}
	}
	if s.Special != "" {
		if n >= 64 {
			return nil, errors.New("ragel: field name matcher exceeds 64 positions")
		}
		p.starts |= 1 << n
		p.hit |= 1 << n
		for i := 0; i < len(s.Special); i++ {
			c := s.Special[i]
			if c >= 128 {
				return nil, errors.New("ragel: non-ASCII special field name character")
			}
			p.key[c].positions |= 1 << n
			if isAlphaASCII(c) {
				p.key[c^32].positions |= 1 << n
			}
		}
	}

	return p, nil
}

// NameFacts describes the original whole name. Shape packs counts of
// uppercase, dot, lowercase and digit-or-underscore into successive
// octets and is valid for names of up to 255 bytes. FirstShape is the
// same result at the first unanchored match, or Shape when none matched.
type NameFacts struct {
	Shape, FirstShape uint32
	Exact, Contains   bool
	first             uint64
}

// First reports whether Contains pattern i ended at the earliest match.
// Ties are allowed. A Special match also ends the search.
func (p *NamePlan) First(f NameFacts, i int) bool {
	return uint(i) < uint(len(p.words)) && f.first&p.words[i] != 0
}

// WholeFirst reports whether the earliest match for Contains pattern i
// covers the entire name. Length is the original byte width used to
// produce f (including '+' bytes when using form translation).
func (p *NamePlan) WholeFirst(f NameFacts, i, length int) bool {
	return p.First(f, i) && length == int(p.width[i])
}

// Inspect classifies an isolated name, with no form or URI conversion.
func (p *NamePlan) Inspect(name []byte) (f NameFacts) {
	state, starts := uint64(0), p.starts|p.anchored
	for _, c := range name {
		sym := &p.key[c]
		f.Shape += sym.shape
		state = (state<<1&^p.anchored | starts) & sym.positions
		starts = p.starts
		if bits := state & p.hit; bits != 0 && f.first == 0 {
			f.first = bits
			f.FirstShape = f.Shape
		}
	}
	f.Exact = state&p.exact != 0
	f.Contains = f.first != 0
	if !f.Contains {
		f.FirstShape = f.Shape
	}
	return
}

// Identifier recognizes a nonempty ASCII name with letters, digits,
// '_', '.' and '-'. It optionally treats a single percent-encoded join
// strictly between two nonempty components as a substring boundary.
// Exact matching is always over the literal name, never the joined name.
func (p *NamePlan) Identifier(name []byte, join byte) (f NameFacts, ok bool) {
	if len(name) == 0 {
		return
	}
	starts, state := p.starts|p.anchored, uint64(0)
	joined := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		sym := &p.key[c]
		if sym.shape == 0 && c != '-' {
			if join != 0 && !joined && i > 0 && i+3 < len(name) && c == '%' {
				if x, valid := escapeOctet(name[i+1:]); valid && x == uint16(join) {
					i += 2
					joined = true
					state = 0
					starts = p.starts
					continue
				}
			}
			return f, false
		}
		f.Shape += sym.shape
		state = (state<<1&^p.anchored | starts) & sym.positions
		starts = p.starts
		if bits := state & p.hit; bits != 0 && f.first == 0 {
			f.first = bits
			f.FirstShape = f.Shape
		}
	}
	f.Exact = !joined && state&p.exact != 0
	f.Contains = f.first != 0
	if !f.Contains {
		f.FirstShape = f.Shape
	}
	return f, true
}
