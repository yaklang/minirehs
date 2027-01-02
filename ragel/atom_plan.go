package ragel

import "errors"

// AtomTerm assigns composable classes to one complete ASCII spelling.
// Folded duplicates share one ID. ExactCase preserves letter case too.
type AtomTerm struct {
	Text      string
	Class     Class
	ExactCase bool
}

type AtomSpec struct {
	Terms []AtomTerm
	// DecimalBytes enables a signed, finite-width decimal with an optional
	// point and at least one digit. Zero disables numeric projection.
	DecimalBytes   int
	ExcludeInitial string
}

// AtomPlan projects a single token. Its compact trie uses one transition
// per live symbol, including when several classes use the same spelling.
type AtomPlan struct {
	words   *ExactWords
	outputs []atomOutput
	initial [256]bool
	decimal int
	chars   [256]bool
}
type atomOutput struct {
	class Class
	upper uint64
	exact bool
}

func CompileAtomPlan(s AtomSpec) (*AtomPlan, error) {
	if s.DecimalBytes < 0 || s.DecimalBytes > 64 || len(s.Terms) > 65535 {
		return nil, errors.New("ragel: invalid atom budget")
	}
	p := &AtomPlan{decimal: s.DecimalBytes, outputs: []atomOutput{{}}}
	for i := 0; i < len(s.ExcludeInitial); i++ {
		p.initial[s.ExcludeInitial[i]] = true
	}
	ids := make(map[string]int, len(s.Terms))
	var keys []string
	for _, t := range s.Terms {
		if len(t.Text) == 0 || len(t.Text) > 64 {
			return nil, errors.New("ragel: invalid atom spelling width")
		}
		var word [64]byte
		var upper uint64
		for j := 0; j < len(t.Text); j++ {
			c := t.Text[j]
			if c >= 128 {
				return nil, errors.New("ragel: non-ASCII atom spelling")
			}
			p.chars[c] = true
			if c >= 'A' && c <= 'Z' {
				upper |= 1 << j
				c += 'a' - 'A'
			}
			if c >= 'a' && c <= 'z' {
				p.chars[c] = true
				p.chars[c-32] = true
			}
			word[j] = c
		}
		name := string(word[:len(t.Text)])
		if i := ids[name]; i != 0 {
			old := &p.outputs[i]
			if old.exact != t.ExactCase || old.exact && old.upper != upper {
				return nil, errors.New("ragel: incompatible case declarations for atom")
			}
			old.class |= t.Class
			continue
		}
		keys = append(keys, name)
		ids[name] = len(keys)
		p.outputs = append(p.outputs, atomOutput{class: t.Class, upper: upper, exact: t.ExactCase})
	}
	trie, err := CompileExactWords(keys)
	if err != nil {
		return nil, err
	}
	p.words = trie
	return p, nil
}

// AtomFacts has no input lease. ID is the one-based distinct term index,
// or zero on a miss. A non-numeric token never exposes a partial number.
type AtomFacts struct {
	Class                              Class
	Number                             float64
	Width                              int
	ID                                 uint16
	Numeric, Unsigned, Point, Excluded bool
}

type atomCursor struct {
	n                                        int
	number, fraction                         float64
	upper                                    uint64
	trie                                     uint16
	invalid, excluded, sign, negative, digit bool
}

func (c *atomCursor) reset() { *c = atomCursor{trie: 1} }
func (c *atomCursor) put(p *AtomPlan, b byte) {
	if c.n == 0 {
		c.excluded = p.initial[b]
	}
	c.n++
	if c.trie != 0 {
		t := p.words
		x := b
		if x >= 'A' && x <= 'Z' {
			c.upper |= 1 << (c.n - 1)
			x += 32
		}
		c.trie = t.next[int(c.trie)*t.width+int(t.class[x])]
	}
	if c.invalid || c.n > p.decimal {
		return
	}
	switch {
	case b >= '0' && b <= '9':
		digit := float64(b - '0')
		c.digit = true
		if c.fraction == 0 {
			c.number = c.number*10 + digit
		} else {
			c.number += digit * c.fraction
			c.fraction *= .1
		}
	case c.n == 1 && (b == '+' || b == '-'):
		c.sign = true
		c.negative = b == '-'
	case b == '.' && c.fraction == 0:
		c.fraction = .1
	default:
		c.invalid = true
	}
}

func (c *atomCursor) facts(p *AtomPlan) AtomFacts {
	a := AtomFacts{Width: c.n, Excluded: c.excluded}
	if id := p.words.out[c.trie]; id != 0 {
		v := p.outputs[id]
		if !v.exact || v.upper == c.upper {
			a.Class = v.class
			a.ID = id
		}
	}
	if c.digit && !c.invalid && c.n <= p.decimal {
		a.Numeric = true
		a.Number = c.number
		if c.negative {
			a.Number = -a.Number
		}
		a.Point = c.fraction != 0
		a.Unsigned = !c.sign && !a.Point
	}
	return a
}

// Read owns a standalone token. Framing plans push symbols directly into
// the same cursor, without reading the completed span a second time.
func (p *AtomPlan) Read(token []byte) AtomFacts {
	var c atomCursor
	c.reset()
	for _, b := range token {
		c.put(p, b)
		if c.trie == 0 && (c.invalid || c.n > p.decimal) {
			c.n = len(token)
			break
		}
	}
	return c.facts(p)
}
