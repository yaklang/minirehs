package ragel

// A trigger can first appear only once. Keep its event and position,
// and materialize diagnostic strings only when a caller requests them.
type activationTrace struct {
	rows  [32]activationCue
	count int
}
type activationCue struct {
	label      string
	start, end int
	bits       uint32
	width      byte
	text       [activationPrefixSize + 1]byte
}

func (t *activationTrace) appendTo(dst *[]ActivationHit) {
	if dst == nil {
		return
	}
	for i := 0; i < t.count; i++ {
		c := &t.rows[i]
		msg := c.label
		if c.width != 0 {
			msg = string(c.text[:c.width])
		}
		*dst = append(*dst, ActivationHit{Bits: c.bits, Start: c.start, End: c.end, Logical: msg})
	}
}

type activationState struct {
	plan    *ActivationPlan
	trace   *activationTrace
	lit     uint32
	decoded bool

	eqKeyHashes                                    [16]uint32
	lastWordHash                                   uint32
	eqKeyCount                                     int
	state, prevLB, firstTrimLB, lastTrimLB         byte
	openTagDepth, bareCallDepth                    int
	bracketDepth, maxBracketDepth                  int
	minusCount, detachedSigns, spaceRuns, wordRuns int

	inURLQueryEq, seenQMark                            bool
	doubleQuoted, sawColon, sawComma, sawWideQuote     bool
	sawSemi, sawQuote, sawAmpOrSemiAfterEq, sawFirstEq bool
	prevIsWord, prevHead, sawDottedWord                bool
}

func (a *activationState) begin(p *ActivationPlan, decoded bool, tr *activationTrace) {
	*a = activationState{plan: p, decoded: decoded, bareCallDepth: -1, trace: tr}
	if tr != nil {
		tr.count = 0
	}
}

func (a *activationState) add(bits uint32, start, end int) *activationCue {
	first := bits &^ a.lit
	a.lit |= bits
	if first == 0 || a.trace == nil {
		return nil
	}
	r := &a.trace.rows[a.trace.count]
	a.trace.count++
	r.start, r.end, r.bits, r.width = start, end, first, 0
	r.label = ""
	return r
}

func (a *activationState) mark(bits uint32, start, end int, label string) {
	if c := a.add(bits, start, end); c != nil {
		c.label = label
	}
}

func (a *activationState) wordMark(bits uint32, t *activationToken, end int, attr bool) {
	if c := a.add(bits, t.first.Start, end); c != nil {
		n := min(t.count, len(t.prefix))
		copy(c.text[:], t.prefix[:n])
		if attr {
			c.text[n] = '='
			n++
		}
		c.width = byte(n)
	}
}
func (a *activationState) transition(ec byte) uint32 {
	p := a.plan
	edge := p.next[a.state][ec]
	a.state = byte(edge)
	if edge >= 256 {
		return p.emit[edge>>8]
	}
	return 0
}
func (a *activationState) step(ec byte, start, end int, label string) {
	if em := a.transition(ec); em != 0 {
		a.mark(em, start, end, label)
	}
}

// The lexer delivers a complete token and at most one following symbol.
// A zero-width lookahead means EOF. Punctuation events keep their own
// source end, even for a compound token or a multibyte substitution.
func (a *activationState) accept(t *activationToken, next Symbol) {
	p := a.plan
	e := &p.effects
	tokStart, i, lb := t.first.Start, t.first.End, t.first.Byte
	esc := t.first.Source != SymbolRaw
	more := next.End != next.Start
	if a.decoded {
		switch t.first.Class {
		case ActivationInvalid:
			a.mark(e.Invalid, tokStart, i, "<invalid-utf8-ctrl>")
			a.prevLB, a.prevIsWord, a.prevHead = 0, false, false
			return
		case ActivationSpace:
			a.step(p.space, tokStart, i, " ")
			a.prevLB, a.prevIsWord, a.prevHead = ' ', false, false
			return
		case ActivationNatural, ActivationAlternate:
			if t.ascii && t.mixed {
				a.mark(e.Mixed, tokStart, t.end, "<mixed-script-token>")
			}
			a.step(p.word, tokStart, t.end, "<Word>")
			a.prevLB, a.prevIsWord, a.prevHead = 'a', false, false
			return
		}
		if t.first.Tags&p.wide != 0 && (lb == '\'' || lb == '"' || lb == ';') {
			a.sawWideQuote = true
		}
	}

	if lb > ' ' {
		if a.firstTrimLB == 0 {
			a.firstTrimLB = lb
		}
		a.lastTrimLB = lb
	}

	if lb == '?' {
		a.seenQMark = true
		a.inURLQueryEq = false
	} else if lb == '&' && a.seenQMark {
		a.inURLQueryEq = false
	} else if lb == '=' && a.seenQMark && !a.inURLQueryEq {
		a.inURLQueryEq = true
	} else if a.inURLQueryEq && (lb == '/' || lb == '\\' || (lb == '%' && esc)) {
		a.mark(e.QuerySeparator, tokStart, i, "query_value_separator")
		a.inURLQueryEq = false
	}

	switch lb {
	case '=':
		if a.prevLB == ']' {
			a.mark(e.IndexWrite, max(0, tokStart-1), i, "]=")
		}
		if a.prevIsWord {
			dupKey := a.eqKeyCount >= len(a.eqKeyHashes)
			for k := 0; k < a.eqKeyCount && !dupKey; k++ {
				if a.eqKeyHashes[k] == a.lastWordHash {
					dupKey = true
				}
			}
			if dupKey {
				if a.sawAmpOrSemiAfterEq {
					a.mark(e.RepeatedKey, tokStart, i, "&k=")
				}
			} else {
				a.eqKeyHashes[a.eqKeyCount] = a.lastWordHash
				a.eqKeyCount++
			}
		}
		if !a.sawFirstEq {
			a.sawFirstEq = true
		}
	case '&':
		if a.sawFirstEq {
			a.sawAmpOrSemiAfterEq = true
		}
	case ';':
		a.sawSemi = true
		if a.sawFirstEq {
			a.sawAmpOrSemiAfterEq = true
		}
	case '-':
		a.minusCount++
		nextIsAlnum := false
		nextNonSpace := false
		if more {
			uk2, lb2 := next.Class, next.Byte
			nextNonSpace = uk2 != ActivationSpace && !(uk2 == ActivationASCII && (lb2 == ' ' || lb2 == '\t' || lb2 == '\r' || lb2 == '\n'))
			nextIsAlnum = uk2 == ActivationASCII && ((lb2 >= 'a' && lb2 <= 'z') || (lb2 >= 'A' && lb2 <= 'Z') || (lb2 >= '0' && lb2 <= '9') || lb2 == '_')
		}
		if !((a.prevIsWord || a.prevLB == '0') && nextIsAlnum) {
			a.detachedSigns++
		}
		if a.prevLB == ' ' && a.wordRuns >= 1 && (a.spaceRuns <= 2 || a.prevHead || a.sawSemi) {
			if a.prevHead || nextNonSpace {
				a.mark(e.Option, tokStart, i, " -")
			}
		}
	case '#':
		if a.prevLB == ' ' && (a.wordRuns >= 2 || (a.wordRuns >= 1 && a.spaceRuns >= 2)) {
			a.mark(e.HashSuffix, tokStart, i, " #")
		}
	case '/':
		if a.prevLB == ' ' && a.wordRuns >= 1 && ((a.firstTrimLB|0x20) == p.initial || a.prevHead || a.sawSemi || a.spaceRuns == 1) {
			a.mark(e.SlashArgument, tokStart, i, " /")
		}
	case '"':
		a.sawQuote = true
		a.doubleQuoted = true
		if a.bareCallDepth >= 0 {
			em := e.DoubleCall
			if a.sawSemi {
				em |= e.SequenceCall
			}
			a.mark(em, tokStart, i, `call("...")`)
		}
	case '\'':
		a.sawQuote = true
		if a.bareCallDepth >= 0 {
			em := e.SingleCall
			if a.sawSemi {
				em |= e.SequenceCall
			}
			a.mark(em, tokStart, i, `call('...')`)
		}
	case ':':
		a.sawColon = true
	case ',':
		a.sawComma = true
	case '<':
		if more {
			uk2, lb2 := next.Class, next.Byte
			if uk2 == ActivationASCII && ((lb2 >= 'a' && lb2 <= 'z') || (lb2 >= 'A' && lb2 <= 'Z') || lb2 == '/') {
				a.openTagDepth++
			}
		}
	case '(':
		if a.prevLB == '-' || a.prevLB == ';' {
			a.mark(e.AfterSign, max(0, tokStart-1), i, "-(")
		}
		wasBareWord := p.calls&(1<<a.state) != 0
		a.bracketDepth++
		if a.bracketDepth > a.maxBracketDepth {
			a.maxBracketDepth = a.bracketDepth
		}
		if wasBareWord && a.bareCallDepth < 0 {
			a.bareCallDepth = a.bracketDepth
			if a.sawSemi {
				a.mark(e.SequenceCall, tokStart, i, ";call(")
			}
		} else if a.bareCallDepth >= 0 {
			a.mark(e.NestedCall, tokStart, i, "nested_call(")
		}
	case '[', '{':
		a.bracketDepth++
		if a.bracketDepth > a.maxBracketDepth {
			a.maxBracketDepth = a.bracketDepth
		}
	case ')':
		if a.bareCallDepth == a.bracketDepth {
			a.bareCallDepth = -1
		}
		if a.bracketDepth > 0 {
			a.bracketDepth--
		}
	case ']', '}':
		if a.bracketDepth > 0 {
			a.bracketDepth--
		}
	}

	if row := p.pairs.base[a.prevLB]; row != 0 {
		if em := p.pairs.masks[row+uint32(p.pairs.col[lb])]; em != 0 {
			if c := a.add(em, max(0, tokStart-1), i); c != nil {
				c.text[0], c.text[1], c.width = a.prevLB, lb, 2
			}
		}
	}
	if a.prevLB == '.' {
		// The direct track can prove both path separators using a
		// one-octet lookahead. Symbols use the completed DFA prefix.
		if a.decoded && lb == '/' && a.state == p.doubleDot {
			a.mark(e.Relative, max(0, tokStart-2), i, "../")
		} else if !a.decoded && lb == '.' && more && (next.Byte == '/' || next.Byte == '\\') {
			ex := "../"
			if next.Byte == '\\' {
				ex = "..\\"
			}
			a.mark(e.Relative, max(0, tokStart-1), i+1, ex)
		}
	}
	if a.prevLB == '!' && (lb == '!' || lb == '<') {
		a.mark(e.Modifier, max(0, tokStart-1), i, "!!")
	}

	// Arrow '->' / '=>' and HTML '<tag ...>' close '>' disambiguation
	if lb == '>' && (a.prevLB == '-' || a.prevLB == '=' || a.openTagDepth > 0) {
		if a.openTagDepth > 0 && a.prevLB != '-' && a.prevLB != '=' {
			a.openTagDepth--
		}
		a.state = uint8(0)
		a.prevLB = lb
		a.prevIsWord = false
		a.prevHead = false
		return
	}

	ec := p.byteClass[lb]
	switch ec {
	case p.space:
		a.spaceRuns++
		if a.sawDottedWord {
			a.mark(e.Qualified, tokStart, t.end, "qualified_word ")
		}
		a.step(p.space, tokStart, t.end, " ")
		a.prevLB, a.prevIsWord = ' ', false
	case p.number:
		a.lastTrimLB = t.last
		a.step(p.number, tokStart, t.end, "<Num>")
		a.prevLB, a.prevIsWord, a.prevHead = '0', false, false
	case p.word:
		a.wordRuns++
		if a.state == p.qualified {
			a.sawDottedWord = true
		}
		a.lastTrimLB = t.last
		if t.mixed {
			a.mark(e.Mixed, tokStart, t.end, "<mixed-script-token>")
			a.step(p.word, tokStart, t.end, "<MixedScriptWord>")
			a.prevLB, a.prevIsWord, a.prevHead = 'a', false, false
			return
		}
		classes, hash := p.source.words.Result(t.word)
		wec, event := p.WordClass(classes)
		if event && more && next.Class == ActivationASCII && (next.Byte == '=' || next.Byte == ' ' || next.Byte == '\t') {
			a.wordMark(e.Attribute, t, next.End, true)
		}
		if em := a.transition(wec); em != 0 {
			a.wordMark(em, t, t.end, false)
		}
		a.prevLB, a.lastWordHash, a.prevIsWord, a.prevHead = t.tail, hash, true, p.heads&(1<<wec) != 0
	default:
		if em := a.transition(ec); em != 0 {
			if c := a.add(em, tokStart, i); c != nil {
				c.text[0], c.width = lb, 1
			}
		}
		a.prevLB, a.prevIsWord, a.prevHead = lb, false, false
	}
}

func (a *activationState) finish(n int) uint32 {
	p := a.plan
	e := &p.effects
	if (a.sawWideQuote || a.firstTrimLB == '\'' || a.firstTrimLB == '"') && (a.lastTrimLB == '-' || a.lastTrimLB == '#' || a.sawSemi || a.decoded && a.sawColon) {
		a.mark(e.QuotedTail, 0, n, "<quoted-sequence-operand>")
	} else if a.sawQuote && a.sawSemi && a.minusCount >= 1 {
		em := e.QuotedSign
		if a.detachedSigns >= 1 {
			em |= e.DetachedSign
		}
		a.mark(em, 0, n, "<quoted-sequence-operand>")
	}
	if a.sawDottedWord && a.spaceRuns >= 1 {
		a.mark(e.Qualified, 0, n, "<qualified-word-app>")
	}
	if a.detachedSigns >= 2 && a.spaceRuns >= 2 && a.wordRuns >= 1 {
		a.mark(e.SpacedSigns, 0, n, "<scalar-filter>")
	}
	if a.firstTrimLB == '{' && a.lastTrimLB == '}' && a.doubleQuoted && a.sawColon && a.sawComma {
		a.mark(e.ObjectMembers, 0, n, "{...members...}")
	}
	if a.maxBracketDepth >= p.depthLimit {
		a.mark(e.Depth, 0, n, p.depthLabel)
	}
	return a.lit
}
