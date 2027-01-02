package ragel

import "errors"

// SyntaxToken is one committed lexical event. Tokens do not point into
// the input. Spaces and tabs are represented by gaps between tokens.
// Offsets refer to the current track, with an exclusive end.
type SyntaxToken syntaxToken

func (t SyntaxToken) Start() uint32 { return t.from }
func (t SyntaxToken) End() uint32   { return t.to }
func (t SyntaxToken) Number() bool  { return syntaxToken(t).number() }
func (t SyntaxToken) Name() bool    { return syntaxToken(t).name() }

// ASCIIWord reports an exact one-to-ten-letter keyword candidate.
// Opaque identifiers, including mixed alphanumerics, return false.
func (t SyntaxToken) ASCIIWord() bool {
	return t.key&(lexNumber|lexWord) == lexWord
}

// WordID returns a stable, case-folded key for exact short ASCII words.
// Only equality and the zero sentinel (all other tokens) are meaningful.
func (t SyntaxToken) WordID() uint64 {
	if !t.ASCIIWord() {
		return 0
	}
	return syntaxToken(t).folded()
}

// ASCIIIdentifier accepts a nonempty run of ASCII letters, digits or
// underscores, including a run of digits with no letters.
func (t SyntaxToken) ASCIIIdentifier() bool {
	return t.key&lexWord != 0 && t.hint&hintNonASCII == 0
}

// ASCIIName reports an ASCII identifier starting with a letter. The
// complete token may contain digits or underscores after that letter.
func (t SyntaxToken) ASCIIName() bool {
	return t.ASCIIIdentifier() && (byte(t.hint)|32)-'a' < 26
}

// UpperIdentifier recognizes an ASCII capital followed only by capitals,
// digits and underscores. It does not rely on a short-word fingerprint.
func (t SyntaxToken) UpperIdentifier() bool {
	return t.ASCIIIdentifier() && byte(t.hint)-'A' < 26 && t.hint&hintLowerCase == 0
}

// UnicodeUnit returns the four hex digits of a leading uXXXX, even
// when more letters follow. The caller verifies the preceding escape
// delimiter, adjacency and any surrogate pairing required by the grammar.
func (t SyntaxToken) UnicodeUnit() (uint16, bool) {
	if byte(t.hint) == 'u' && t.to-t.from >= 5 && t.hint&hintBadHex == 0 {
		return t.unit, true
	}
	return 0, false
}

// Symbol distinguishes single punctuation bytes (including NUL and
// line breaks) from names and digit runs.
func (t SyntaxToken) Symbol() (byte, bool) {
	if t.key&lexWord != 0 {
		return 0, false
	}
	return byte(t.key), true
}

// EqualFold compares a short ASCII keyword. Long or mixed identifiers
// have only a fingerprint and never qualify for an exact comparison.
func (t SyntaxToken) EqualFold(word string) bool {
	if uint32(len(word)) != t.to-t.from || !t.ASCIIWord() {
		return false
	}
	return syntaxToken(t).folded() == keywordID(word)
}

// EvenHexLiteral reports whether the token is a contiguous 0x<hex> literal of
// even total length >= 4 consisting solely of hexadecimal digits after 0x.
func (t SyntaxToken) EvenHexLiteral() bool {
	return syntaxToken(t).evenHex()
}

// LexicalReducer runs once per committed token with up to 24 bytes of the
// current token's spelling on the reduced view (empty if >24 bytes) and
// whether the token has no overlapping decoder substitutions.
type LexicalReducer func(reg *TokenRegisters, t SyntaxToken, raw []byte, unedited bool)

// SetLexicalReducer installs an incremental single-pass reducer receiving each
// token with its bounded spelling and unedited flag.
func (s *SyntaxState) SetLexicalReducer(reduce LexicalReducer) {
	s.lexReduce = reduce
	if s.field != nil && s.field.dst != nil {
		s.field.dst.lexReduce = nil
	}
	s.Reset()
}

func keywordID(word string) uint64 {
	if len(word) == 0 || len(word) > 10 {
		return 0
	}
	for i := 0; i < len(word); i++ {
		if (word[i]|32)-'a' >= 26 {
			return 0
		}
	}
	return wordKey(word)
}

// TokenClasses is an immutable case-insensitive dictionary over the
// lexer's exact short words. The zero value maps every token to zero.
type TokenClasses struct {
	words map[uint64]byte
}

// NewTokenClasses accepts one to ten ASCII letters per word. Zero is
// reserved for unrecognized input. Duplicate folded keys are rejected.
func NewTokenClasses(words map[string]byte) (TokenClasses, error) {
	d := TokenClasses{words: make(map[uint64]byte, len(words))}
	for word, class := range words {
		key := keywordID(word)
		if key == 0 || class == 0 || d.words[key] != 0 {
			return TokenClasses{}, errors.New("ragel: invalid or duplicate token class")
		}
		d.words[key] = class
	}
	return d, nil
}

// Class returns zero for symbols, numbers, opaque names and unseen words.
func (d TokenClasses) Class(t SyntaxToken) byte {
	if !t.ASCIIWord() {
		return 0
	}
	return d.words[syntaxToken(t).folded()]
}

// TokenRegisters are local to one region and track. They start at zero
// and fork by value along with the lexer on the first field substitution.
// A reducer should retain only bounded counts, states and offsets.
type TokenRegisters [12]uint64

// TokenReducer runs once for each committed token within the configured
// limits. Keep all mutable state in the supplied registers. A field view
// shares the prefix with raw, so side effects and retained pointers would
// not describe either view. Do not reenter the scanner from a reducer.
type TokenReducer func(*TokenRegisters, SyntaxToken)

// SetTokenReducer resets an incremental observer with the given reducer.
// The regular syntax event callback and configured limits stay in effect.
func (s *SyntaxState) SetTokenReducer(reduce TokenReducer) {
	s.reduce = reduce
	if s.field != nil && s.field.dst != nil {
		s.field.dst.reduce = nil
	}
	s.Reset()
}

// Reduction borrows the completed registers until Reset. Check the
// corresponding summary for truncation before interpreting the result.
func (s *SyntaxState) Reduction() *TokenRegisters {
	if s == nil || (s.reduce == nil && s.lexReduce == nil) || !s.done {
		return nil
	}
	return &s.registers
}

// FieldReduction borrows the registers for FieldSyntax. If no field
// conversion occurred these are the original track's registers.
func (s *SyntaxState) FieldReduction() *TokenRegisters {
	v := s.FieldSyntax()
	if v == nil || (s.reduce == nil && s.lexReduce == nil) {
		return nil
	}
	if v.Summary == &s.out {
		return s.Reduction()
	}
	return s.field.dst.Reduction()
}

// TrackReduction follows the lifetime and presence rules of TrackSyntax.
func (sc *Scratch) TrackReduction(track TrackKind) *TokenRegisters {
	if sc.TrackSyntax(track) == nil {
		return nil
	}
	return sc.trackPtr(track).grammar.Reduction()
}

// FieldReduction returns nil if the field view or reducer was disabled.
func (sc *Scratch) FieldReduction() *TokenRegisters {
	if sc == nil || sc.FieldSyntax() == nil {
		return nil
	}
	return sc.rawTrack.grammar.FieldReduction()
}
