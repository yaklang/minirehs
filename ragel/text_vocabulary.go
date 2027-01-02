package ragel

import "errors"

// TextVocabulary declares an anchored dictionary on one text spelling.
// Matching may fold ASCII and consume one byte-escape layer. Trim bytes
// are legal only around the word. A miss is a terminal dictionary state,
// not a reason to stop the enclosing string or its other consumers.
type TextVocabulary struct {
	trie   *ExactWords
	escape *EscapePlan
	trim   [256]bool
}

// CompileTextVocabulary uses one-based IDs with first-declaration priority.
// Entries must be nonempty, contain no trim bytes and, if escape decoding
// is requested, contain no backslashes. The decoder must emit bytes.
func CompileTextVocabulary(words []string, fold bool, trim string, escape *EscapePlan) (*TextVocabulary, error) {
	if escape != nil && !escape.byteOnly {
		return nil, errors.New("ragel: expected a byte escape plan")
	}
	p := &TextVocabulary{escape: escape}
	for i := 0; i < len(trim); i++ {
		p.trim[trim[i]] = true
	}
	if p.trim['\\'] && escape != nil {
		return nil, errors.New("ragel: escape in trim set")
	}
	if len(words) > 65535 {
		return nil, errors.New("ragel: vocabulary too large")
	}
	table := make([]string, len(words))
	left := 1 << 20
	for i, w := range words {
		if len(w) > left {
			return nil, errors.New("ragel: vocabulary byte limit")
		}
		left -= len(w)
		data := []byte(w)
		for j, c := range data {
			if p.trim[c] || c == '\\' && escape != nil {
				return nil, errors.New("ragel: reserved dictionary byte")
			}
			if fold {
				data[j] = asciiLowerLUT[c]
			}
		}
		table[i] = string(data)
	}
	t, err := CompileExactWords(table)
	if err != nil {
		return nil, err
	}
	if fold {
		for a := byte('A'); a <= 'Z'; a++ {
			if p.trim[a] != p.trim[a+32] {
				return nil, errors.New("ragel: asymmetric fold in trim set")
			}
			t.class[a] = t.class[a+32]
		}
	}
	p.trie = t
	return p, nil
}

// QuotedWord is independent of the enclosing record's validity. Escaped
// describes consumed syntax even if the resulting bytes spell a plain key.
type QuotedWord struct {
	ID      uint16
	Escaped bool
}

type textTransition struct {
	q, unit        uint16
	left           byte
	escaped, trail bool
}

func (t *textTransition) feed(p *TextVocabulary, c byte) {
	if t.left != 0 {
		if t.left == 5 {
			t.left = 0
			switch a := p.escape.action[c]; a {
			case escapeLiteral:
				t.q = 0
				return
			case escapePair, escapeUnit:
				t.unit = 0
				t.left = 2
				if a == escapeUnit {
					t.left = 4
				}
				return
			default:
				c = byte(a)
			}
		} else {
			d := unhexByte(c)
			if d < 0 {
				t.q = 0
				return
			}
			t.unit = t.unit<<4 | uint16(d)
			t.left--
			if t.left > 0 {
				return
			}
			if t.unit > 255 {
				t.q = 0
				return
			}
			c = byte(t.unit)
		}
	} else if c == '\\' && p.escape != nil {
		t.escaped = true
		t.left = 5
		return
	}
	if p.trim[c] {
		t.trail = t.q != 1
		return
	}
	if t.trail {
		t.q = 0
		return
	}
	d := p.trie
	t.q = d.next[int(t.q)*d.width+int(d.class[c])]
}

func (t *textTransition) finish(p *TextVocabulary) QuotedWord {
	if p == nil || t.q == 0 || t.left != 0 {
		return QuotedWord{}
	}
	return QuotedWord{ID: p.trie.out[t.q], Escaped: t.escaped}
}

// Lookup is intended for individual fields without an enclosing grammar.
// QuotedCursor and JSONContainerReader can emit the result in flight.
func (p *TextVocabulary) Lookup(data []byte) QuotedWord {
	if p == nil {
		return QuotedWord{}
	}
	t := textTransition{q: 1}
	for _, c := range data {
		t.feed(p, c)
		if t.q == 0 {
			return QuotedWord{}
		}
	}
	return t.finish(p)
}

// WithWords binds the same dictionary to all double-quoted fields and to
// the JSON strings derived from this plan. The original plan is immutable.
func (p *QuotedPlan) WithWords(v *TextVocabulary) (*QuotedPlan, error) {
	if p == nil || v == nil || v.trie == nil || p.class['"'] != quotedMark || p.class['\\'] != quotedEscape {
		return nil, errGrammarLifecycle
	}
	q := *p
	q.words = v
	return &q, nil
}

// Word returns the completed span's whole-word classification.
func (c *QuotedCursor) Word() QuotedWord { return c.word }

// QuotedWord returns the classification for the most recent double-quoted
// key or value. Missing, incomplete and unmatched strings have ID zero.
func (r *JSONContainerReader) QuotedWord() QuotedWord {
	if r.str.plan == nil || !r.str.facts.Closed {
		return QuotedWord{}
	}
	return r.str.word.finish(r.str.plan.words)
}

// Exact matches a pre-trimmed, already decoded standalone spelling.
// It uses the same trie and fold policy without applying another escape.
func (p *TextVocabulary) Exact(data []byte) uint16 {
	if p == nil {
		return 0
	}
	return uint16(p.trie.Lookup(data))
}
