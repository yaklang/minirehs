package ragel

// LexemeShape summarizes the original ASCII spelling, independently of
// whole-word classification. The same byte can contribute to several
// consumers without giving a fingerprint the semantics of an exact match.
type LexemeShape uint8

const (
	LexemeLower LexemeShape = 1 << iota
	LexemeUpper
	LexemeDigit
	LexemeUnderscore
)

// LexemeMatch is the continuation of an anchored classifier. Copying it
// forks a spelling at the current boundary, without rescanning the prefix.
// A non-alphabet symbol rejects this spelling, including future suffixes.
type LexemeMatch struct {
	plan  *LexemePlan
	state uint16
}

// Advance feeds one already delimited symbol. An unrecognized character
// cannot be discarded in the middle of an exact word.
func (m *LexemeMatch) Advance(c rune) {
	if m.state == 0 {
		return
	}
	if uint32(c) >= 128 || !m.plan.accept[c] {
		m.state = 0
		return
	}
	m.state = m.plan.class.next[m.state][c]
}

// Classes returns the matching expressions if the word ends here.
func (m LexemeMatch) Classes() uint64 {
	if m.state == 0 {
		return 0
	}
	return m.plan.class.output[m.state]
}

// LexemeFacts is a resumable, bounded projection of one identifier.
// RawHash and FoldHash are independent FNV-1a hints on original and
// ASCII-lowercased bytes. Keep the original span for verified equality.
type LexemeFacts struct {
	RawHash, FoldHash uint64
	Match             LexemeMatch
	Shape             LexemeShape
}

const (
	lexemeOffset64 uint64 = 14695981039346656037
	lexemePrime64  uint64 = 1099511628211
)

// StartFacts starts a projection at a known word boundary.
func (p *LexemePlan) StartFacts() LexemeFacts {
	return LexemeFacts{RawHash: lexemeOffset64, FoldHash: lexemeOffset64, Match: LexemeMatch{plan: p, state: 1}}
}

// Accepts reports membership in the plan's compiled alphabet.
func (p *LexemePlan) Accepts(c byte) bool { return p.accept[c] }

// PushASCII consumes one byte accepted by the caller's token grammar.
// A byte outside the plan's alphabet invalidates only the classifier.
// The returned byte is the ASCII fold for a parallel comparison spelling.
func (f *LexemeFacts) PushASCII(c byte) byte {
	f.Match.Advance(rune(c))
	return f.project(c)
}

func (f *LexemeFacts) project(c byte) byte {
	info := &syntaxBytes[c]
	switch info.kind {
	case byteLetter:
		if info.fold == c {
			f.Shape |= LexemeLower
		} else {
			f.Shape |= LexemeUpper
		}
	case byteDigit:
		f.Shape |= LexemeDigit
	case byteName:
		if c == '_' {
			f.Shape |= LexemeUnderscore
		}
	}
	f.RawHash = (f.RawHash ^ uint64(c)) * lexemePrime64
	f.FoldHash = (f.FoldHash ^ uint64(info.fold)) * lexemePrime64
	return info.fold
}

// Extend consumes only the next run in the plan's alphabet. It can be
// suspended at every byte. No bytes are retained and the separator stays
// with the enclosing grammar.
func (f *LexemeFacts) Extend(b []byte) int {
	p := f.Match.plan
	for i, c := range b {
		if !p.accept[c] {
			return i
		}
		f.Match.state = p.class.next[f.Match.state][c]
		f.project(c)
	}
	return len(b)
}

// ExtendParallel feeds an already aligned stretch to continuations which
// may have different prefixes. Both projections must accept the byte.
// Optional comparison spellings receive exactly the ASCII fold of this
// stretch. Identical histories need only Extend followed by a state copy.
func (f *LexemeFacts) ExtendParallel(b []byte, other *LexemeFacts, alt, otherAlt *LexemeMatch) int {
	p := f.Match.plan
	for i, c := range b {
		if !p.accept[c] || other != nil && other.Match.plan != p && !other.Match.plan.accept[c] {
			return i
		}
		f.Match.state = p.class.next[f.Match.state][c]
		fold := f.project(c)
		if alt != nil {
			alt.Advance(rune(fold))
		}
		if other != nil {
			other.Match.state = other.Match.plan.class.next[other.Match.state][c]
			other.project(c)
			if otherAlt != nil {
				otherAlt.Advance(rune(fold))
			}
		}
	}
	return len(b)
}
