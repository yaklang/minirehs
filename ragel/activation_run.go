package ragel

import "strconv"

const activationPrefixSize = 24

// Activate runs one DFA over the projection's own field. A nil decoder
// selects an existing byte track (raw or normalized). The logical path
// changes tokenization only, retaining physical offsets and literal
// identifier facts in the same pass. An incompatible or stale binding is
// reported to the caller, never treated as an empty match.
func (words *LexemeField) Activate(p *ActivationPlan, decoder *SymbolPlan, hitsOut *[]ActivationHit) (uint32, bool) {
	if !words.live() || p == nil || p.source != words.p || words.next != words.base ||
		decoder != nil && words.mapping != nil {
		return 0, false
	}
	if words.keys.plan != nil && !words.keys.ready {
		return words.activateKeys(p, decoder, hitsOut)
	}
	return words.activate(p, decoder, hitsOut, nil)
}

func (words *LexemeField) activate(p *ActivationPlan, decoder *SymbolPlan, hitsOut *[]ActivationHit, keys *JSONKeyReader) (uint32, bool) {
	raw := words.src
	n := len(raw)
	e := &p.effects
	var lit uint32
	state := uint8(0)
	var wordBuf [activationPrefixSize]byte
	var prevLB byte
	openTagDepth := 0
	bareCallDepth := -1
	inURLQueryEq := false
	seenQMark := false
	firstTrimLB := byte(0)
	lastTrimLB := byte(0)
	doubleQuoted := false
	sawColon := false
	sawComma := false
	sawWideQuote := false
	bracketDepth := 0
	maxBracketDepth := 0
	sawSemi := false
	sawQuote := false
	sawAmpOrSemiAfterEq := false
	sawFirstEq := false
	prevIsWord := false
	prevHead := false
	var lastWordHash uint32
	var eqKeyHashes [16]uint32
	eqKeyCount := 0
	minusCount := 0
	detachedSigns := 0
	spaceRuns := 0
	wordRuns := 0
	sawDottedWord := false

	recordEmit := func(em uint32, start, end int, logical string) {
		if bits := em &^ lit; bits != 0 && hitsOut != nil {
			*hitsOut = append(*hitsOut, ActivationHit{Bits: bits, Start: start, End: end, Logical: logical})
		}
		lit |= em
	}

	step := func(ec uint8, wStart, wEnd int, logicalEx string) {
		edge := p.next[state][ec]
		state = uint8(edge)
		if edge >= 256 {
			recordEmit(p.emit[edge>>8], wStart, wEnd, logicalEx)
		}
	}

	var symbols LexemeSymbols
	decoded := decoder != nil
	if decoded {
		symbols = words.Symbols(decoder)
		symbols.keys = keys
	}
	i := 0
	for i < n {
		tokStart := i
		var cur Symbol
		var lb byte
		var esc bool
		if !decoded {
			lb = raw[i]
			if keys != nil {
				switch p.byteClass[lb] {
				case p.word, p.number, p.space: // The run consumes its own initial.
				default:
					keys.push(lb)
				}
			}
			i++
		} else {
			cur = symbols.Next()
			lb = cur.Byte
			esc = cur.Source != SymbolRaw
			uk, wideFold := cur.Class, cur.Tags&p.wide != 0
			i = cur.End
			switch uk {
			case ActivationElide:
				continue
			case ActivationInvalid:
				recordEmit(e.Invalid, tokStart, i, "<invalid-utf8-ctrl>")
				prevLB = 0
				prevIsWord = false
				prevHead = false
				continue
			case ActivationSpace:
				step(p.space, tokStart, i, " ")
				prevLB = ' '
				prevIsWord = false
				continue
			case ActivationNatural, ActivationAlternate:
				// Natural and mixed-script runs share logical lookahead.
				sawASCII := false
				sawConfusable := (uk == ActivationAlternate)
				for i < n {
					peek := symbols.Peek()
					uk2, lb2 := peek.Class, peek.Byte
					if uk2 == ActivationElide {
						i = symbols.Next().End
						continue
					}
					if uk2 == ActivationNatural || uk2 == ActivationAlternate {
						if uk2 == ActivationAlternate {
							sawConfusable = true
						}
						i = symbols.Next().End
						continue
					}
					if uk2 == ActivationASCII && ((lb2 >= 'a' && lb2 <= 'z') || (lb2 >= 'A' && lb2 <= 'Z') || lb2 == '_' || (lb2 >= '0' && lb2 <= '9')) {
						sawASCII = true
						i = symbols.Next().End
						continue
					}
					break
				}
				if sawASCII && sawConfusable {
					recordEmit(e.Mixed, tokStart, i, "<mixed-script-homoglyph>")
				}
				step(p.word, tokStart, i, "<Word>")
				prevLB = 'a'
				prevIsWord = false
				prevHead = false
				continue
			}

			if wideFold && (lb == '\'' || lb == '"' || lb == ';') {
				sawWideQuote = true
			}
		}
		if lb > ' ' {
			if firstTrimLB == 0 {
				firstTrimLB = lb
			}
			lastTrimLB = lb
		}

		if lb == '?' {
			seenQMark = true
			inURLQueryEq = false
		} else if lb == '&' && seenQMark {
			inURLQueryEq = false
		} else if lb == '=' && seenQMark && !inURLQueryEq {
			inURLQueryEq = true
		} else if inURLQueryEq && (lb == '/' || lb == '\\' || (lb == '%' && esc)) {
			recordEmit(e.QuerySeparator, tokStart, i, "route_target_slash")
			inURLQueryEq = false
		}

		switch lb {
		case '=':
			if prevLB == ']' {
				recordEmit(e.IndexWrite, max(0, tokStart-1), i, "]=")
			}
			if prevIsWord {
				dupKey := eqKeyCount >= len(eqKeyHashes)
				for k := 0; k < eqKeyCount && !dupKey; k++ {
					if eqKeyHashes[k] == lastWordHash {
						dupKey = true
					}
				}
				if dupKey {
					if sawAmpOrSemiAfterEq {
						recordEmit(e.RepeatedKey, tokStart, i, "&k=")
					}
				} else {
					eqKeyHashes[eqKeyCount] = lastWordHash
					eqKeyCount++
				}
			}
			if !sawFirstEq {
				sawFirstEq = true
			}
		case '&':
			if sawFirstEq {
				sawAmpOrSemiAfterEq = true
			}
		case ';':
			sawSemi = true
			if sawFirstEq {
				sawAmpOrSemiAfterEq = true
			}
		case '-':
			minusCount++
			nextIsAlnum := false
			nextNonSpace := false
			if i < n {
				uk2, lb2 := ActivationASCII, raw[i]
				if decoded {
					peek := symbols.Peek()
					uk2, lb2 = peek.Class, peek.Byte
				}
				nextNonSpace = uk2 != ActivationSpace && !(uk2 == ActivationASCII && (lb2 == ' ' || lb2 == '\t' || lb2 == '\r' || lb2 == '\n'))
				nextIsAlnum = uk2 == ActivationASCII && ((lb2 >= 'a' && lb2 <= 'z') || (lb2 >= 'A' && lb2 <= 'Z') || (lb2 >= '0' && lb2 <= '9') || lb2 == '_')
			}
			if !((prevIsWord || prevLB == '0') && nextIsAlnum) {
				detachedSigns++
			}
			if prevLB == ' ' && wordRuns >= 1 && (spaceRuns <= 2 || prevHead || sawSemi) {
				if prevHead || nextNonSpace {
					recordEmit(e.Option, tokStart, i, " -")
				}
			}
		case '#':
			if prevLB == ' ' && (wordRuns >= 2 || (wordRuns >= 1 && spaceRuns >= 2)) {
				recordEmit(e.HashSuffix, tokStart, i, " #")
			}
		case '/':
			if prevLB == ' ' && wordRuns >= 1 && ((firstTrimLB|0x20) == p.initial || prevHead || sawSemi || spaceRuns == 1) {
				recordEmit(e.SlashArgument, tokStart, i, " /")
			}
		case '"':
			sawQuote = true
			doubleQuoted = true
			if bareCallDepth >= 0 {
				em := e.DoubleCall
				if sawSemi {
					em |= e.SequenceCall
				}
				recordEmit(em, tokStart, i, `call("...")`)
			}
		case '\'':
			sawQuote = true
			if bareCallDepth >= 0 {
				em := e.SingleCall
				if sawSemi {
					em |= e.SequenceCall
				}
				recordEmit(em, tokStart, i, `call('...')`)
			}
		case ':':
			sawColon = true
		case ',':
			sawComma = true
		case '<':
			if i < n {
				uk2, lb2 := ActivationASCII, raw[i]
				if decoded {
					peek := symbols.Peek()
					uk2, lb2 = peek.Class, peek.Byte
				}
				if uk2 == ActivationASCII && ((lb2 >= 'a' && lb2 <= 'z') || (lb2 >= 'A' && lb2 <= 'Z') || lb2 == '/') {
					openTagDepth++
				}
			}
		case '(':
			if prevLB == '-' || prevLB == ';' {
				recordEmit(e.AfterSign, max(0, tokStart-1), i, "-(")
			}
			wasBareWord := p.calls&(1<<state) != 0
			bracketDepth++
			if bracketDepth > maxBracketDepth {
				maxBracketDepth = bracketDepth
			}
			if wasBareWord && bareCallDepth < 0 {
				bareCallDepth = bracketDepth
				if sawSemi {
					recordEmit(e.SequenceCall, tokStart, i, ";call(")
				}
			} else if bareCallDepth >= 0 {
				recordEmit(e.NestedCall, tokStart, i, "nested_call(")
			}
		case '[', '{':
			bracketDepth++
			if bracketDepth > maxBracketDepth {
				maxBracketDepth = bracketDepth
			}
		case ')':
			if bareCallDepth == bracketDepth {
				bareCallDepth = -1
			}
			if bracketDepth > 0 {
				bracketDepth--
			}
		case ']', '}':
			if bracketDepth > 0 {
				bracketDepth--
			}
		}

		if row := p.pairs.base[prevLB]; row != 0 {
			if em := p.pairs.masks[row+uint32(p.pairs.col[lb])]; em != 0 {
				var ex string
				if hitsOut != nil {
					ex = string([]byte{prevLB, lb})
				}
				recordEmit(em, max(0, tokStart-1), i, ex)
			}
		}
		if prevLB == '.' {
			// The direct track can prove both path separators using a
			// one-octet lookahead. Symbols use the completed DFA prefix.
			if decoded && lb == '/' && state == p.doubleDot {
				recordEmit(e.Relative, max(0, tokStart-2), i, "../")
			} else if !decoded && lb == '.' && i < n && (raw[i] == '/' || raw[i] == '\\') {
				ex := "../"
				if raw[i] == '\\' {
					ex = "..\\"
				}
				recordEmit(e.Relative, max(0, tokStart-1), i+1, ex)
			}
		}
		if prevLB == '!' && (lb == '!' || lb == '<') {
			recordEmit(e.Modifier, max(0, tokStart-1), i, "!!")
		}

		// Arrow '->' / '=>' and HTML '<tag ...>' close '>' disambiguation
		if lb == '>' && (prevLB == '-' || prevLB == '=' || openTagDepth > 0) {
			if openTagDepth > 0 && prevLB != '-' && prevLB != '=' {
				openTagDepth--
			}
			state = uint8(0)
			prevLB = lb
			prevIsWord = false
			prevHead = false
			continue
		}

		ec := p.byteClass[lb]
		switch ec {
		case p.space:
			spaceRuns++
			if !decoded {
				i = tokStart + words.horizontal(words.base+tokStart, keys)
			} else {
				for i < n {
					peek := symbols.Peek()
					uk2, lb2 := peek.Class, peek.Byte
					if uk2 == ActivationElide {
						i = symbols.Next().End
						continue
					}
					if (uk2 == ActivationASCII && (lb2 == ' ' || lb2 == '\t')) || uk2 == ActivationSpace {
						i = symbols.Next().End
						continue
					}
					break
				}
			}
			if sawDottedWord {
				recordEmit(e.Qualified, tokStart, i, "qualified_word ")
			}
			step(p.space, tokStart, i, " ")
			prevLB = ' '
			prevIsWord = false

		case p.number:
			if !decoded {
				i = tokStart + words.decimal(words.base+tokStart, keys)
				lastTrimLB = raw[i-1]
			} else {
				for i < n {
					peek := symbols.Peek()
					uk2, lb2 := peek.Class, peek.Byte
					if uk2 == ActivationElide {
						i = symbols.Next().End
						continue
					}
					if uk2 != ActivationASCII || lb2 < '0' || lb2 > '9' {
						break
					}
					lastTrimLB = lb2
					i = symbols.Next().End
				}
			}
			step(p.number, tokStart, i, "<Num>")
			prevLB = '0'
			prevIsWord = false
			prevHead = false

		case p.word:
			wordRuns++
			if state == p.qualified {
				sawDottedWord = true
			}
			var classes uint64
			var wHash uint32
			var sub []byte
			var lastPrefix byte
			if !decoded {
				size, c, h := words.word(words.base+tokStart, keys)
				i = tokStart + size
				lastTrimLB = raw[i-1]
				lastPrefix = lastTrimLB
				classes, wHash = c, h
				if hitsOut != nil {
					sub = raw[tokStart:min(i, tokStart+len(wordBuf))]
				}
			} else {
				var prefix *[activationPrefixSize]byte
				if hitsOut != nil {
					prefix = &wordBuf
				}
				var wLen int
				var mixed bool
				classes, wHash, wLen, lastPrefix, lastTrimLB, mixed = symbols.activationWord(cur, prefix, lastTrimLB)
				i = symbols.cursor.pos
				if mixed {
					recordEmit(e.Mixed, tokStart, i, "<mixed-script-homoglyph>")
					step(p.word, tokStart, i, "<HomoglyphWord>")
					prevLB = 'a'
					prevIsWord = false
					prevHead = false
					continue
				}
				sub = wordBuf[:min(wLen, len(wordBuf))]
			}
			wec, event := p.WordClass(classes)
			if event && i < n {
				kind, b, end := ActivationASCII, raw[i], i+1
				if decoded {
					next := symbols.Peek()
					kind, b, end = next.Class, next.Byte, next.End
				}
				if kind == ActivationASCII && (b == '=' || b == ' ' || b == '\t') {
					var ex string
					if hitsOut != nil {
						ex = string(sub) + "="
					}
					recordEmit(e.Attribute, tokStart, end, ex)
				}
			}
			var wordEx string
			if hitsOut != nil {
				wordEx = string(sub)
			}
			step(wec, tokStart, i, wordEx)
			prevLB = lastPrefix
			lastWordHash = wHash
			prevIsWord = true
			prevHead = p.heads&(1<<wec) != 0

		default:
			var ex string
			if hitsOut != nil {
				ex = string([]byte{lb})
			}
			step(ec, tokStart, i, ex)
			prevLB = lb
			prevIsWord = false
			prevHead = false
		}
	}

	if (sawWideQuote || firstTrimLB == '\'' || firstTrimLB == '"') && (lastTrimLB == '-' || lastTrimLB == '#' || sawSemi || decoded && sawColon) {
		recordEmit(e.QuotedTail, 0, n, "<quoted-sequence-operand>")
	} else if sawQuote && sawSemi && minusCount >= 1 {
		em := e.QuotedSign
		if detachedSigns >= 1 {
			em |= e.DetachedSign
		}
		recordEmit(em, 0, n, "<quoted-sequence-operand>")
	}
	if sawDottedWord && spaceRuns >= 1 {
		recordEmit(e.Qualified, 0, n, "<qualified-word-app>")
	}
	if detachedSigns >= 2 && spaceRuns >= 2 && wordRuns >= 1 {
		recordEmit(e.SpacedSigns, 0, n, "<scalar-filter>")
	}
	if firstTrimLB == '{' && lastTrimLB == '}' && doubleQuoted && sawColon && sawComma {
		recordEmit(e.ObjectMembers, 0, n, "{...members...}")
	}
	if maxBracketDepth >= p.depthLimit {
		var ex string
		if hitsOut != nil {
			ex = "depth>=" + strconv.Itoa(p.depthLimit)
		}
		recordEmit(e.Depth, 0, n, ex)
	}
	return lit, true
}

// activationWord continues a consumed word initial. Only an identity
// dispatch can advance the lexer and symbol cursor together. A transform
// still owns its wire span, form projection and any pending lookahead.
func (s *LexemeSymbols) activationWord(first Symbol, prefix *[activationPrefixSize]byte, lastTrim byte) (classes uint64, hash uint32, length int, tail, last byte, mixed bool) {
	f, cur := s.field, &s.cursor
	w := f.StartSymbolWord(f.base + first.Start)
	w.Step(first)
	last, tail, length = lastTrim, first.Byte, 1
	if prefix != nil {
		prefix[0] = tail
	}
	p, data := f.p.words, cur.data
	table := p.class.next
	pos := cur.pos
	for pos < len(data) {
		c := data[pos]
		if cur.plan.action[c] == symByte {
			info := p.spell[c]
			if info&lexemeAccepted == 0 {
				// The separator belongs to the next transition. Do not
				// publish its key or token effects until it is consumed.
				cur.look = Symbol{Start: pos, End: pos + 1, SymbolValue: SymbolValue{Byte: c}}
				break
			}
			if s.keys != nil {
				s.keys.push(c)
			}
			w.state = w.state.advance(table, c)
			if w.exact {
				w.facts.project(c, info)
				w.next++
			}
			pos++
		} else {
			// The initial (and every preceding symbol) has already been
			// consumed. Cache this decode for Next or the enclosing DFA.
			next := cur.plan.decode(data, pos)
			cur.look = next
			if next.Class == ActivationElide || next.Class == ActivationAlternate {
				w.exact = false
				if next.Class == ActivationAlternate {
					mixed = true
					length++
				}
				pos = s.Next().End
				continue
			}
			if next.Class != ActivationASCII || !w.Step(next) {
				break
			}
			c, pos = next.Byte, s.Next().End
		}
		// The trigger uses the last byte of a bounded logical prefix.
		// The trailing field predicate uses the full word instead.
		if length < activationPrefixSize {
			tail = c
			if prefix != nil {
				prefix[length] = c
			}
		}
		length++
		last = c
	}
	cur.pos = pos
	if !mixed {
		classes, hash = w.Finish(f.base + pos)
	}
	return
}
