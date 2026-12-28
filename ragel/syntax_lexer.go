package ragel

// The two scanners share this pointer-free layout. The C kernel batches
// tokens it has committed, not speculative trie or runner transitions.
// A partial word stays in the track across kernel returns and chunk ends.
type syntaxLexer struct {
	key          uint64
	start, limit uint32
	hint, unit   uint16
	tabs         uint32
}

type syntaxToken struct {
	key        uint64
	from, to   uint32
	hint, unit uint16
}

const tokEvenHexUnit = 0x8001

// Keep the first byte, up to four hex digits after u, x or an
// initial digit (JSON escapes and numeric references), and prefix
// facts needed to recognize escapes and numbers inside a mixed word.
const (
	hintBadHex uint16 = 1 << (iota + 8)
	hintExponent
	hintNeedsDigits
	hintLeadingZero
	hintDuration
	hintMinutes
	hintNonASCII
	hintLowerCase
)

// Ten six-bit letters plus a leading one fit in 61 bits. Keep case
// for XML and JavaScript. An opaque identifier uses a separate space
// for its fingerprint. It can never match a keyword. A fingerprint
// match is not sufficient to certify a matching XML element name.
const (
	lexNumber     uint64 = 1 << 62
	lexIdentifier        = lexNumber + 1
	lexWord       uint64 = 1 << 63
	lexUpper      uint64 = ((1 << 60) - 1) / 63 * 32
	lexLongEvent  uint64 = 1 << 61
)

func wordKey(s string) uint64 {
	key := uint64(1)
	for i := 0; i < len(s); i++ {
		key = key<<6 | uint64(s[i]&31)
	}
	return key | lexWord
}

func (t syntaxToken) name() bool   { return t.key&lexWord != 0 && t.key != lexWord|lexNumber }
func (t syntaxToken) number() bool { return t.key == lexWord|lexNumber }
func (t syntaxToken) folded() uint64 {
	if t.key&(lexWord|lexNumber) == lexWord {
		return t.key &^ lexUpper
	}
	return t.key
}
func (t syntaxToken) word(s string) bool {
	return len(s) <= 10 && int(t.to-t.from) == len(s) && t.folded() == wordKey(s)
}

func (t syntaxToken) evenHex() bool {
	return !t.number() && byte(t.hint) == '0' && t.unit == tokEvenHexUnit &&
		t.hint&hintBadHex == 0 && t.to-t.from >= 4 && ((t.to-t.from)&1) == 0
}

func (t syntaxToken) firstByte() (byte, bool) {
	if t.key&lexWord != 0 {
		return byte(t.hint), true
	}
	if t.to == t.from+1 && t.key < 256 {
		return byte(t.key), true
	}
	return 0, false
}

func (l *syntaxLexer) finish(i uint32) syntaxToken {
	t := syntaxToken{l.key | lexWord, l.start, i, l.hint, l.unit}
	l.key = 0
	return t
}

// Classify byte spellings once for the lexer, grammar sequence and
// field grams. The lexer sees the original byte. Grams fold ASCII case
// and collapse digits in word hashes only, never in their byte window.
type syntaxByte struct {
	hint           uint16
	hex, sequence  byte
	fold, gramWord byte
	kind           byte
	gramToken      bool
}

const (
	bytePunct byte = iota
	byteLetter
	byteDigit
	byteName
)

var syntaxBytes = func() (table [256]syntaxByte) {
	for i := range table {
		b := byte(i)
		x := &table[i]
		x.hex = 16
		x.sequence = sequenceByte(b)
		x.fold = b
		switch {
		case (b|32)-'a' < 26:
			x.kind = byteLetter
			x.fold = b | 32
			x.gramWord = x.fold
			if b >= 'a' {
				x.hint = hintLowerCase
			}
			if x.fold <= 'f' {
				x.hex = x.fold - 'a' + 10
			}
		case b-'0' < 10:
			x.kind = byteDigit
			x.gramWord = '0'
			x.hex = b - '0'
		case b == '_' || b >= 0x80:
			x.kind = byteName
			x.gramWord = b
			if b >= 0x80 {
				x.hint = hintNonASCII
			}
		default:
			x.gramToken = b > ' ' || b < '\t' || b == '\n' || b == '\r'
		}
	}
	return
}()

// push is also used by the incremental input API. Whitespace separates
// words but only line breaks need their own token. Spaces are recoverable
// from adjacent half-open spans. Keep punctuation separate, including NUL.
func (l *syntaxLexer) push(b byte, i uint32, s *SyntaxState) {
	info := syntaxBytes[b]
	if info.kind != bytePunct {
		letter := info.kind == byteLetter
		digit := info.kind == byteDigit
		if l.key == 0 {
			l.start = i
			l.hint = uint16(b)
			l.unit = 0
			if s != nil {
				s.tokRaw[0] = b
				s.tokLen = 1
			}
			if digit {
				l.key = lexNumber
				return
			}
			l.key = 1
		} else {
			if s != nil {
				if int(s.tokLen) < len(s.tokRaw) {
					s.tokRaw[s.tokLen] = b
					s.tokLen++
				} else {
					s.tokLen = 255
				}
			}
			pos := i - l.start
			if pos == 1 && byte(l.hint) == '0' && (b|32) == 'x' {
				l.unit = 0x8000
			} else if pos >= 2 && byte(l.hint) == '0' && (l.unit&0x8000) != 0 {
				if info.hex >= 16 {
					l.hint |= hintBadHex
				} else {
					l.unit = tokEvenHexUnit
				}
			} else if pos <= 4 {
				if info.hex >= 16 {
					l.hint |= hintBadHex
				} else if byte(l.hint) == 'u' || byte(l.hint)|32 == 'x' || l.key == lexNumber {
					l.unit = l.unit<<4 | uint16(info.hex)
				}
			}
			if l.key == lexNumber {
				if digit {
					if byte(l.hint) == '0' {
						l.hint |= hintLeadingZero
					}
					return
				}
				if b|32 == 'e' {
					l.hint |= hintExponent | hintNeedsDigits
				}
				switch b {
				case 'm':
					l.hint |= hintMinutes | hintDuration
				case 's', 'h', 'd', 'w', 'y':
					l.hint |= hintDuration
				}
			} else if l.hint&hintDuration != 0 {
				if b != 's' || l.hint&hintMinutes == 0 {
					l.hint &^= hintDuration
				}
				l.hint &^= hintMinutes
			} else if l.hint&hintExponent != 0 {
				l.hint &^= hintNeedsDigits
				if !digit {
					l.hint &^= hintExponent
				}
			}
		}
		l.hint |= info.hint
		if !letter || l.key >= lexNumber || i-l.start >= 10 {
			event := l.key & lexLongEvent
			if l.key < lexNumber && i-l.start == 10 && ((l.key&^lexUpper)>>48) == (1<<12|15<<6|14) {
				event = lexLongEvent
			}
			l.key = lexIdentifier | event | (((l.key ^ uint64(b)) * 1099511628211) & (lexLongEvent - 1))
		} else {
			l.key = l.key<<6 | uint64((b^32)&63)
		}
		return
	}
	if l.key != 0 {
		s.token(l.finish(i))
	}
	if b == '\t' {
		l.tabs++
	} else if b != ' ' {
		s.token(syntaxToken{key: uint64(b), from: i, to: i + 1})
	}
}

// Only public ScanStream and the region visitor expose complete tracks.
// The incremental API owns its own lexer (no program, scratch or C state).
func (s *SyntaxState) Push(chunk []byte) {
	if s == nil || s.done {
		return
	}
	start := s.bytes
	if ^uint64(0)-start < uint64(len(chunk)) {
		s.bytes = ^uint64(0)
	} else {
		s.bytes += uint64(len(chunk))
	}
	stopOnFull := s.opts.Field == FieldIdentity && !s.opts.FieldProfile
	if start >= uint64(s.lex.limit) || (s.full() && stopOnFull) {
		return
	}
	n := min(len(chunk), int(s.lex.limit-uint32(start)))
	if s.opts.FieldAlternatives != 0 {
		pushFieldBytes(s, chunk[:n], &s.lex, s.declaredLexer())
		return
	}
	for i, b := range chunk[:n] {
		if s.opts.Field != FieldIdentity {
			s.field.decoder.push(b, uint32(start)+uint32(i), &s.lex, s)
		}
		if s.opts.FieldProfile && (s.opts.Field == FieldIdentity || s.field.decoder.state == fieldPrefix) {
			s.profile.push(b)
		}
		s.lex.push(b, uint32(start)+uint32(i), s)
		if s.full() && stopOnFull {
			break
		}
	}
}

// Finish closes the current field. It is idempotent. A word cut at a
// budget is not a completed identifier or an implicit grammar delimiter.
func (s *SyntaxState) Finish() *SyntaxSummary {
	if s == nil {
		return nil
	}
	if !s.done {
		s.finish(&s.lex, s.bytes, false)
		if s.opts.Field != FieldIdentity {
			s.finishField(&s.field.decoder, s.bytes > uint64(s.lex.limit))
		}
		if s.opts.FieldProfile {
			s.finishProfile()
		}
		if s.opts.FieldAlternatives != 0 {
			s.finishAlternatives()
		}
	}
	return &s.out
}
