package ragel

import "errors"

// PhraseWords limits a row to one argument. A matched outer quote is
// excluded from its lexical spelling, but retained as a role. Interior
// punctuation can open a quoted suffix only after an explicitly enabled
// byte. Both suffix quotes belong to the lexical spelling in that case.
// A later word must cross a declared edge; a separator does not fall
// through to a whole-tail regex.
type PhraseWords struct {
	Quotes, EmbeddedAfter, Reject string
	// RejectQuoted excludes characters even inside an outer or embedded quote.
	RejectQuoted string
	// Max bounds the number of word rows in the current production.
	// It is a grammatical arity constraint, not a storage budget.
	Max int
}

type PhraseQuoting uint8

const (
	WordBare PhraseQuoting = 1 << iota
	WordSingleQuoted
	WordDoubleQuoted
	WordQuoted = WordSingleQuoted | WordDoubleQuoted
)

type phraseWords struct {
	kind   [256]uint8
	inside [256]bool
	max    uint16
}

const (
	pwEmbed uint8 = 1 << iota
	pwReject
	pwQuote
)

func compilePhraseWords(s PhraseWords, sep *[256]bool) (*phraseWords, error) {
	if s.Max < 0 || s.Max > 65535 {
		return nil, errors.New("ragel: invalid phrase word count")
	}
	m := &phraseWords{max: uint16(s.Max)}
	for _, set := range []struct {
		text string
		flag uint8
	}{{s.Quotes, pwQuote}, {s.Reject, pwReject}, {s.EmbeddedAfter, pwEmbed}} {
		for i := 0; i < len(set.text); i++ {
			b := set.text[i]
			if b >= 128 || sep[b] || set.flag == pwQuote && b != '\'' && b != '"' || m.kind[b]&^set.flag != 0 {
				return nil, errors.New("ragel: invalid word punctuation")
			}
			m.kind[b] |= set.flag
		}
	}
	for i := 0; i < len(s.RejectQuoted); i++ {
		b := s.RejectQuoted[i]
		if b >= 128 || m.kind[b]&pwQuote != 0 {
			return nil, errors.New("ragel: invalid quoted punctuation")
		}
		m.inside[b] = true
	}
	return m, nil
}

type phraseWord struct {
	count       uint16
	quoting     PhraseQuoting
	quote, prev byte
	closed      bool
}

func (s *phraseCursor) advanceWord(p *PhrasePlan, row *phraseRow, b byte, sep bool) {
	w := &s.word
	if w.quote != 0 {
		if row.words.inside[b] {
			s.kill(row)
			return
		}
		if b == w.quote {
			w.quote, w.closed = 0, true
			if w.quoting != WordBare {
				return
			}
		}
	} else {
		edges := row.edges
		customSep := false
		if row.boundaries != nil && b < 128 && row.boundaries[b] != 0 {
			edges = row.boundaries[b]
			sep = true
			customSep = true
		}
		if sep {
			if s.width == 0 || !s.cross(p, row, b, edges, customSep) {
				s.kill(row)
			}
			return
		}
		if w.closed || row.words.kind[b]&pwReject != 0 {
			s.kill(row)
			return
		}
		if s.width == 0 {
			if row.words.max != 0 && w.count >= row.words.max {
				s.kill(row)
				return
			}
			w.count++
			w.quoting = WordBare
			if row.words.kind[b]&pwQuote != 0 {
				w.quoting = WordSingleQuoted
				if b == '"' {
					w.quoting = WordDoubleQuoted
				}
				w.quote = b
				return
			}
		} else if row.words.kind[b]&pwQuote != 0 {
			if row.words.kind[w.prev]&pwEmbed == 0 {
				s.kill(row)
				return
			}
			w.quote = b
		}
	}
	if row.reference != noPhraseReference && !s.register.put(row.reference, s.width, b) {
		s.kill(row)
		return
	}
	w.prev = b
	s.putLexical(p, row, b)
}
