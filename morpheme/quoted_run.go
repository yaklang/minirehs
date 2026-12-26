package morpheme

import "github.com/yaklang/minirehs/ragel"

// feedQuotedRun consumes a complete literal projection from the current
// physical chunk. The identifier alphabet, decimals and spaces cannot
// contain quote, escape or transport introducers. A pending escape or
// an unresolved quote horizon must still go through the rune machine.
func (w *Workspace) feedQuotedRun(l *laneLexer, b []byte, tokens *ragel.LexemeCursor, derived bool) int {
	if l.spelling.left != 0 {
		return 0
	}
	at, limit := int(w.rawPos), len(b)
	buffered := l.mode == lexQuoteBuf
	room := maxQuoteLookahead - int(l.quoteBufLen)
	if buffered && !l.quoteAfterValOp {
		limit = min(limit, room)
	}
	if limit == 0 {
		return 0
	}
	var n int
	var word ragel.LexemeFacts
	first := b[0]
	switch {
	case first == ' ':
		n = tokens.Spaces(at, limit)
	case first-'0' <= 9:
		_, n = tokens.Decimal(at, limit)
	case asciiIdentByte(first):
		n = tokens.Word(&word, at, at, limit)
	}
	if n == 0 {
		return 0
	}
	closed := n < len(b) && b[n] == byte(l.quoteChar)
	text := b[:n]
	if l.quoteAfterValOp || buffered && l.quoteOpenVStart == 0 {
		l.literal.feedRun(text)
	}
	l.spelling.addRun(text, word.Shape&(ragel.LexemeLower|ragel.LexemeUpper) != 0)
	if buffered {
		qn := int(l.quotedNameLen)
		l.quotedNameLen = 0
		if qn == int(l.quoteBufLen) && first != ' ' && (qn != 0 || first-'0' > 9) {
			if copy(l.inlineBuf[qn:], text) == n {
				l.quotedNameLen = uint8(qn + n)
			}
		}
		if n > room {
			// Only a value-position opener may become a long literal.
			l.mode, l.quoteBufLen = lexQuoteLong, 0
		}
	}

	// A word hash has a different seed from the enclosing quote. Feed
	// the literal bytes to that hash once, retaining only the unresolved
	// recovery prefix. A confirmed close never needs replay storage.
	raw, fold := l.rawHash, l.foldHash
	if !closed && l.mode == lexQuoteBuf {
		dst := l.quoteBuf[l.quoteBufLen:][:n]
		for j, c := range text {
			pos := w.rawPos + uint32(j)
			dst[j] = runeEvent{r: rune(c), rawStart: pos, rawEnd: pos + 1, validUTF8: true}
			raw, fold = fnvStep(raw, c), fnvStep(fold, lowerASCII(c))
			l.observeHexRune(rune(c))
		}
		l.quoteBufLen += uint8(n)
	} else {
		for _, c := range text {
			raw, fold = fnvStep(raw, c), fnvStep(fold, lowerASCII(c))
			if l.hexValid {
				l.observeHexRune(rune(c))
			}
		}
	}
	l.rawHash, l.foldHash = raw, fold
	return w.advanceQuoted(l, n, closed, derived)
}

// Consume unprojected text as it arrives. Never search for a closing
// quote before committing the prefix. The 49th content rune and any
// escape still belong to the ordinary recovery/transport transition.
func (w *Workspace) feedRawQuote(l *laneLexer, b []byte, checkFork, plus, projected bool) int {
	buffered := l.mode == lexQuoteBuf
	// No state can revive an exhausted spelling or term budget within
	// a literal ASCII interval. Escape transitions end the interval.
	feedLit := !l.literal.unsupported && (l.quoteAfterValOp || buffered && l.quoteOpenVStart == 0)
	spell := !l.spelling.unknown && (l.spelling.left != 0 || l.spelling.n <= MaxVerifySpanBytes)
	previousIdent := false
	i := 0
	for ; i < len(b); i++ {
		c := b[i]
		if c == byte(l.quoteChar) {
			l.spelling.observe(l.quoteChar, false, l.quoteChar)
			return w.advanceQuoted(l, i, true, false)
		}
		if c < ' ' || c >= 0x7f || c == '\\' || checkFork && (c == '%' || c == '&' || plus && c == '+') ||
			buffered && int(l.quoteBufLen) == maxQuoteLookahead {
			break
		}
		if projected {
			ident := asciiIdentByte(c)
			if i != 0 && (c == ' ' || ident && !previousIdent) {
				break
			}
			previousIdent = ident
		}
		l.rawHash, l.foldHash = fnvStep(l.rawHash, c), fnvStep(l.foldHash, lowerASCII(c))
		if l.hexValid {
			l.observeHexRune(rune(c))
		}
		if feedLit {
			l.literal.feed(rune(c))
		}
		if spell {
			l.spelling.observe(rune(c), false, l.quoteChar)
		}
		if buffered {
			qn := l.quotedNameLen
			if qn == l.quoteBufLen && qn < MaxVerifySpanBytes && asciiIdentByte(c) && (qn != 0 || c-'0' > 9) {
				l.inlineBuf[qn] = c
				l.quotedNameLen++
			} else {
				l.quotedNameLen = 0
			}
			pos := w.rawPos + uint32(i)
			l.quoteBuf[l.quoteBufLen] = runeEvent{r: rune(c), rawStart: pos, rawEnd: pos + 1, validUTF8: true}
			l.quoteBufLen++
		}
	}
	if i == 0 {
		return 0
	}
	return w.advanceQuoted(l, i, false, false)
}

// One physical run can close at most one token. The closing delimiter
// owns any emitted event, exactly as in the scalar dispatch.
func (w *Workspace) advanceQuoted(l *laneLexer, n int, closed, derived bool) int {
	if closed {
		l.rawHash = fnvStep(l.rawHash, byte(l.quoteChar))
		l.foldHash = fnvStep(l.foldHash, byte(l.quoteChar))
		n++
		l.quoteBufLen = 0
	}
	l.inlineLen += uint16(min(n, 65535-int(l.inlineLen)))
	k := uint32(n)
	w.rawPos += k
	w.Ledger.BytesScanned += k
	w.eventsByte = 0
	if derived {
		w.derived.drv.outBytes += k
		w.Ledger.DerivedBytesDecoded += k
	} else {
		w.Ledger.RunesDecoded += k
	}
	l.viewPos += k
	l.tokRawEnd, l.tokViewEnd = w.rawPos, l.viewPos
	if closed {
		w.finishQuoteAtom(l, true)
		if w.eventsByte > w.Ledger.MaxEventsOnSingleByte {
			w.Ledger.MaxEventsOnSingleByte = w.eventsByte
		}
	}
	return n
}

// A projected word starts with a letter or underscore. A projected
// decimal has only digits. The first byte therefore decides all joins.
func (v *LiteralForm) feedRun(text []byte) {
	v.feed(rune(text[0]))
	if v.unsupported || text[0] == ' ' || len(text) == 1 {
		return
	}
	t := &v.terms[v.n-1]
	n := min(len(text)-1, MaxVerifySpanBytes-int(t.size), len(v.data)-int(v.used))
	copy(v.data[v.used:], text[1:1+n])
	v.used += uint8(n)
	t.size += uint8(n)
	v.unsupported = n != len(text)-1
}

func (s *quotedSpelling) addRun(text []byte, latin bool) {
	if s.unknown || int(s.n) > len(s.data) {
		return
	}
	if text[0] == ' ' {
		s.n = MaxVerifySpanBytes + 1
		return
	}
	n := copy(s.data[s.n:], text)
	s.n += uint8(n)
	s.latin = s.latin || latin && n != 0
	if n != len(text) {
		s.n = MaxVerifySpanBytes + 1
	}
}
