package morpheme

import "github.com/yaklang/minirehs/ragel"

type proofAdj uint8

const (
	proofGap proofAdj = iota
	proofSigil
	proofAngle
	proofCloseAngle
	proofCloseName
)

type proofState uint8

const (
	proofBase proofState = iota
	proofWord
	proofNumber
	proofQuoted
	proofLineStart
	proofLine
	proofBlock
)

type proofScope struct {
	parent limitChain
	close  byte
}

// limitProof is the bounded expression capacity check. It reduces the
// already selected transport's symbols. A negative answer is inconclusive.
// The actual grammar alone owns the overflow flag.
type limitProof struct {
	proofCursor
	frames [MaxExprStackDepth]proofScope
}
type proofCursor struct {
	chain                                                          limitChain
	word                                                           ragel.LexemeMatch
	depth, cut, steps                                              uint8
	adjacent, wordPrev                                             proofAdj
	state                                                          proofState
	pending, quote, sourceWidth                                    byte
	pendingTransform, diverged, exposed, near                      bool
	operand, expectsString, colon, adjacentWord, clause, lostClose bool
	escaped, star, firstZero, dot, double, hex, exponent, sign     bool
	failed                                                         bool
}

func (p *limitProof) reset() {
	// Unopened stack slots are never read.
	p.proofCursor = proofCursor{}
}

// The transport can diverge after a long literal prefix. Keep a witness
// for the two slots which would have been needed at that boundary. A
// sibling that stays literal can still use the whole stack.
func (p *limitProof) within() bool {
	n := p.chain.slots()
	if !p.diverged && n > MaxExprStackDepth-2 {
		p.near = true
	}
	return n <= MaxExprStackDepth
}

func (p *limitProof) emit(c, width byte, changed bool) bool {
	if p.failed {
		return false
	}
	if c >= 0x7f || c < ' ' && c != '\t' && c != '\n' && c != '\r' {
		p.failed = true
		return false
	}
	if changed {
		p.exposed = true
	}
	if p.pending != 0 {
		p.pendingInput(c)
		if p.failed {
			return false
		}
		if p.pending != 0 {
			p.pending = 0
			return true
		}
	}
	p.pending, p.sourceWidth, p.pendingTransform = c, width, changed
	return true
}

// Leave a nonzero pending byte only when the lookahead was consumed.
func (p *limitProof) pendingInput(next byte) {
	b := p.pending
	p.pending = 0
	if !p.accept(b, next) {
		p.failed = true
	}
}

func (p *limitProof) finish() bool {
	if !p.failed && p.pending != 0 {
		p.pendingInput(0)
	}
	if !p.failed && p.state == proofWord {
		p.failed = !p.closeWord()
	}
	return !p.failed && p.depth == 0 && !(p.exposed && p.near) &&
		p.state != proofBlock && p.state != proofQuoted
}

func (p *limitProof) beginWord(match ragel.LexemeMatch, prev proofAdj) {
	p.state, p.word, p.wordPrev = proofWord, match, prev
}

func (p *limitProof) closeWord() bool {
	p.state = proofBase
	prev := p.wordPrev
	spec := structuralClass(p.word.Classes())
	if prev == proofSigil {
		spec = nil
	}
	if prev == proofCloseAngle && (spec == nil || spec.op != OpNot) {
		p.adjacent = proofCloseName
	}
	p.adjacentWord, p.colon, p.clause, p.expectsString = true, false, false, false
	if spec != nil && spec.op != OpNone {
		if prev != proofAngle && prev != proofCloseAngle || spec.op == OpNot {
			p.chain.shift(spec.precedence, p.operand && spec.op != OpNot)
		}
		if !p.within() {
			return false
		}
		p.operand = false
		p.expectsString = spec.op == OpLike || spec.op == OpIn
	} else {
		p.operand = true
		p.clause = spec != nil && spec.roles&(RoleProjection|RoleFilterClause) != 0
		if spec != nil && spec.roles&RoleFilterClause != 0 && p.lostClose {
			return false
		}
	}
	p.lostClose = false
	return true
}

func (p *limitProof) digit(b byte) bool {
	first := p.firstZero
	p.firstZero = false
	switch {
	case b-'0' <= 9:
		p.sign = false
	case p.hex:
		return hexVal(b) >= 0
	case first && (b == 'x' || b == 'X'):
		p.hex = true
	case !p.exponent && b == '.':
		p.double, p.dot = p.dot, true
	case !p.exponent && !p.double && (b == 'e' || b == 'E'):
		p.exponent, p.sign = true, true
	case p.sign && (b == '-' || b == '+'):
		p.sign = false
	default:
		return false
	}
	return true
}

func (p *limitProof) accept(b, c byte) bool {
	switch p.state {
	case proofWord:
		if asciiIdentByte(b) {
			p.word.Advance(rune(b))
			return true
		}
		if !p.closeWord() {
			return false
		}
	case proofNumber:
		if p.digit(b) {
			return true
		}
		p.state = proofBase
	case proofQuoted:
		// The opening context controls whether the ordinary quote
		// lookahead can expire before a closing event arrives.
		if !p.expectsString && (p.steps > maxQuoteLookahead ||
			p.sourceWidth > 1 && p.steps+p.sourceWidth > maxQuoteLookahead) {
			return false
		}
		if !p.expectsString {
			p.steps++
		}
		if !p.escaped && b == p.quote {
			p.state = proofBase
			p.operand, p.expectsString, p.colon, p.clause, p.lostClose = true, false, false, false, false
		} else {
			p.escaped = !p.escaped && b == '\\'
		}
		return true
	case proofLineStart:
		if b == '/' {
			return false
		}
		p.state = proofLine
		fallthrough
	case proofLine:
		if b != '\n' && b != '\r' {
			return true
		}
		p.state = proofBase
	case proofBlock:
		if p.star && b == '/' {
			p.state = proofBase
		}
		p.star = b == '*'
		return true
	}
	p.diverged = p.diverged || p.pendingTransform
	prev := p.adjacent
	p.adjacent = proofGap
	if b == ' ' || b == '\t' || b == '\n' || b == '\r' {
		p.adjacentWord = false
		if p.clause {
			p.operand = false
		}
		return true
	}
	if b == '"' || b == '\'' {
		if p.adjacentWord {
			return false
		}
		p.state, p.quote, p.steps, p.escaped = proofQuoted, b, 0, false
		return true
	}
	if b|32 >= 'a' && b|32 <= 'z' || b == '_' {
		p.beginWord(identifierWords.StartFacts().Match, prev)
		p.word.Advance(rune(b))
		return true
	}
	if p.lostClose && b == '.' {
		return false
	}
	if b-'0' <= 9 || b == '.' && !p.operand && c-'0' <= 9 {
		p.state = proofNumber
		p.dot, p.double, p.hex, p.exponent, p.sign, p.firstZero = b == '.', false, false, false, false, b == '0'
		if p.dot {
			p.pending = c
		}
		p.operand, p.adjacentWord, p.colon, p.expectsString, p.clause, p.lostClose = true, true, false, false, false, false
		return true
	}
	p.adjacentWord = false
	if b == '/' && (c == '*' || c == '/' && !p.colon) {
		p.pending = c
		if c == '*' {
			p.state, p.star = proofBlock, false
		} else {
			p.state = proofLineStart
		}
		return true
	}
	return p.operator(b, c, prev)
}

func (p *limitProof) operator(b, c byte, prev proofAdj) bool {
	infix := p.operand
	p.lostClose = false
	p.operand, p.expectsString, p.colon, p.clause = false, false, false, false
	var prec uint16
	switch b {
	case '`', '~':
		// A line-leading run can reset the lexer and its scopes.
		return false
	case '#':
		// Like --, an explicit boundary only reduces pending operators.
	case '@':
		p.adjacent = proofSigil
	case '(', '[', '{', '$':
		if b == '$' {
			if c != '(' && c != '{' {
				p.adjacent = proofSigil
				return true
			}
			b, p.pending, c = c, c, 0
		}
		close := b + 2
		if b == '(' {
			close = ')'
		} else if b == '{' && c == '{' {
			// The lexer uses a single frame for a doubled delimiter.
			close, p.pending = '{', c
		}
		if int(p.depth) >= len(p.frames)-1 {
			return false
		}
		p.frames[p.depth] = proofScope{p.chain, close}
		p.depth++
		p.chain = limitChain{frozen: p.chain.slots() + 1, mayTag: p.chain.mayTag}
		p.expectsString = true
	case ')', ']', '}':
		if p.depth == 0 {
			return false
		}
		p.depth--
		s := p.frames[p.depth]
		if s.close == '{' && b == '}' && c == '}' {
			p.pending = c
		} else if b != s.close {
			return false
		}
		if p.depth < p.cut {
			// A statement boundary may have discarded this opener.
			// Never refund its slots or assume a resulting value.
			p.cut, p.lostClose = p.depth, true
			p.chain.shift(0, false)
		} else {
			p.chain = s.parent
			p.operand = true
		}
	case ',':
		if p.depth == 0 {
			p.chain = limitChain{frozen: 1, mayTag: p.chain.mayTag}
		} else if p.depth > p.cut {
			parent := p.frames[p.depth-1].parent
			p.chain = limitChain{frozen: parent.slots() + 1, mayTag: parent.mayTag}
		}
		p.expectsString = true
	case ';':
		// The reducer keeps at most one node, even inside a group.
		p.chain = limitChain{frozen: 1, mayTag: p.chain.mayTag}
		p.cut = p.depth
	case '!':
		if c == '=' {
			prec, p.pending, p.expectsString = ovPrec40, c, true
		} else {
			p.chain.shift(0, false)
		}
	case '.':
		prec = ovPrec70
	case '+', '-':
		switch {
		case b == '-' && c == '-':
			p.pending = c
		case b == '-' && c == '>':
			prec, p.pending = ovPrec70, c
		case c == '=':
			prec, p.pending, p.expectsString = ovPrec15, c, true
		default:
			prec, p.expectsString = ovPrec50, b == '+'
		}
	case '<':
		switch c {
		case '=':
			prec, p.pending = ovPrec40, c
		case '<':
			prec, p.pending = ovPrec45, c
		default:
			p.adjacent = proofAngle
			if c == '/' {
				p.pending, p.adjacent = c, proofCloseAngle
			} else if c == '>' {
				p.pending, p.expectsString = c, true
			}
			// It may become a tag barrier instead of a comparison.
			// Keep that slot even if a later angle closes the tag.
			p.chain.shift(0, false)
			p.chain.mayTag = true
		}
	case '/', '*', '%', '>':
		switch {
		case b == '>' && c == '=':
			prec, p.pending = ovPrec40, c
		case b == '>' && c == '>':
			prec, p.pending = ovPrec45, c
		case b == '>' && c == '&':
			prec, p.pending = ovPrec10, c
		case b == '>' || b == '/' && c == '>':
			// A close reaching through a group can remove its opener.
			if p.depth > 0 && p.frames[p.depth-1].parent.mayTag {
				return false
			}
			if b == '/' {
				p.pending = c
			} else if prev != proofCloseName {
				prec = ovPrec40
			}
			// In </name> the tag closes, or a non-tag lhs blocked
			// promotion and > reduces < before shifting. After an
			// operator word, > replaces the pending operator instead.
			// With markup disabled </ has no operator of its own.
		default:
			prec = ovPrec60
		}
	case '=':
		prec, p.expectsString = ovPrec40, true
		if c == '>' {
			prec, p.pending, p.expectsString = ovPrec70, c, false
		} else if c == '=' {
			p.pending = c
		}
	case '^':
		prec = ovPrec22
	case '&':
		prec = ovPrec5
		if c == '&' {
			prec, p.pending = ovPrec25, c
		}
	case '|':
		prec = ovPrec10
		if c == '|' {
			prec, p.pending = ovPrec20, c
		}
	case ':':
		prec, p.expectsString, p.colon = ovPrec15, true, true
		if c == ':' {
			prec, p.pending, p.expectsString, p.colon = ovPrec70, c, false, false
		} else if c == '=' {
			p.pending, p.colon = c, false
		}
	}
	if prec != 0 {
		p.chain.shift(prec, infix)
	}
	return p.within()
}

// ProveLimits is the independent field API. Streaming owners subscribe
// to the same proof instead of running this entry on a delivered field.
// An existing literal word span can advance the reducer in one step.
func (f *IdentifierField) ProveLimits(field []byte, mode InputMode, st *ragel.StreamStats) bool {
	n := len(field)
	if mode < ModeQuery || mode > ModeHTTPField || n > maxLimitProofBytes {
		return false
	}
	projected := f != nil && f.field.HasSpans() && st != nil && st.BytesTotal == n && st.RawByteMask != [4]uint64{} && literalTrack(mode, st)
	var cursor ragel.LexemeCursor
	if projected {
		cursor = f.field.Cursor(field, 0)
	}
	var p limitProof
	for i := 0; i < n; {
		c, next, ok := nextDeclaredASCIIByte(field, i, mode)
		if !ok {
			return false
		}
		if projected && (c|32 >= 'a' && c|32 <= 'z' || c == '_') {
			if p.pending != 0 {
				p.pendingInput(c)
				if p.failed {
					return false
				}
				if p.pending != 0 {
					p.pending = 0
					i = next
					continue
				}
			}
			if p.state == proofBase {
				var word ragel.LexemeFacts
				if span := cursor.Word(&word, i, i, n-i); span > 0 {
					p.beginWord(word.Match, p.adjacent)
					p.adjacent = proofGap
					i += span
					continue
				}
			}
		}
		if !p.emit(c, byte(next-i), next != i+1 || c != field[i]) {
			return false
		}
		i = next
	}
	return p.finish()
}
