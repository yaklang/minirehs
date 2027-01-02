package ragel

import "errors"

// LexemePlan classifies a maximal run of alphabet bytes. The caller selects
// the grammar and the word boundary. A match never extends across a separator.
type LexemePlan struct {
	class *ASCIIClassifier
	spell [256]lexemeByte
}

// The low byte is the ASCII fold. The upper byte carries the original
// shape and a separate alphabet bit, so even NUL can be a word byte.
type lexemeByte uint16

const lexemeAccepted lexemeByte = 1 << 15

// Callers of PushASCII may supply a byte outside the compiled alphabet.
// Its spelling still contributes to the hashes and shape.
var lexemeSpelling = func() (table [256]lexemeByte) {
	for i, b := range syntaxBytes {
		var shape LexemeShape
		switch b.kind {
		case byteLetter:
			shape = LexemeUpper
			if b.fold == byte(i) {
				shape = LexemeLower
			}
		case byteDigit:
			shape = LexemeDigit
		case byteName:
			if i == '_' {
				shape = LexemeUnderscore
			}
		}
		table[i] = lexemeByte(shape)<<8 | lexemeByte(b.fold)
	}
	return
}()

// CompileLexemePlan binds a nonempty ASCII alphabet to an anchored classifier.
// The classifier and the resulting plan are immutable.
func CompileLexemePlan(alphabet string, class *ASCIIClassifier) (*LexemePlan, error) {
	if len(alphabet) == 0 || class == nil || len(class.next) < 2 {
		return nil, errors.New("ragel: missing lexeme alphabet or classifier")
	}
	p := &LexemePlan{class: class, spell: lexemeSpelling}
	for i := 0; i < len(alphabet); i++ {
		if alphabet[i] >= 128 {
			return nil, errors.New("ragel: non-ASCII lexeme alphabet")
		}
		p.spell[alphabet[i]] |= lexemeAccepted
	}
	return p, nil
}

// LexemeState belongs to a single token. Its fingerprint is a case-sensitive
// FNV-1a hint, never proof of equality. Classes come only from DFA transitions.
type LexemeState struct {
	state uint16
	hash  uint32
}

// Start initializes a token for use with this plan only.
func (p *LexemePlan) Start() LexemeState {
	return LexemeState{state: 1, hash: 2166136261}
}

// advance consumes an alphabet byte. State zero absorbs every suffix,
// but the fingerprint still includes the entire spelling.
func (s LexemeState) advance(table [][256]uint16, c byte) LexemeState {
	if s.state != 0 {
		s.state = table[s.state][c]
	}
	s.hash = (s.hash ^ uint32(c)) * 16777619
	return s
}

// Step rejects a separator without consuming it or changing the word.
// A rejected classification still consumes the rest of the same word.
func (p *LexemePlan) Step(s *LexemeState, c byte) bool {
	if !p.Accepts(c) {
		return false
	}
	*s = s.advance(p.class.next, c)
	return true
}

// Result returns all whole-word class bits and the fingerprint.
func (p *LexemePlan) Result(s LexemeState) (classes uint64, hash uint32) {
	return p.class.output[s.state], s.hash
}

// Prefix consumes the first token, leaving any separator to the caller.
// The result is identical to Start, repeated Step and Result on that token.
func (p *LexemePlan) Prefix(b []byte) (end int, classes uint64, hash uint32) {
	return p.prefix(b, nil)
}
func (p *LexemePlan) prefix(b []byte, keys *JSONKeyReader) (end int, classes uint64, hash uint32) {
	s := p.Start()
	table := p.class.next
	for end < len(b) {
		c := b[end]
		if !p.Accepts(c) {
			break
		}
		s = s.advance(table, c)
		if keys != nil {
			keys.push(c)
		}
		end++
	}
	classes, hash = p.Result(s)
	return
}
