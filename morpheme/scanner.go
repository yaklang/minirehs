package morpheme

import (
	"math"
	"math/bits"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

const (
	fnvOffset64 = 14695981039346656037
	fnvPrime64  = 1099511628211
)

func fnvStep(h uint64, b byte) uint64 {
	return (h ^ uint64(b)) * fnvPrime64
}

func fnvRune(h uint64, r rune) uint64 {
	if uint32(r) < utf8.RuneSelf {
		return (h ^ uint64(r)) * fnvPrime64
	}
	var buf [4]byte
	n := utf8.EncodeRune(buf[:], r)
	for i := 0; i < n; i++ {
		h = (h ^ uint64(buf[i])) * fnvPrime64
	}
	return h
}

// SymbolEntry stores a bounded local symbol in Workspace for collision-safe
// O(1) identity & repeat-reference tracking across arbitrary chunk splits.
type SymbolEntry struct {
	RawHash     uint64
	FoldHash    uint64
	ByteLen     uint16
	FieldID     uint16
	ScopeID     uint8
	RepeatCount uint16
	FirstAtomID uint32
	InlineBytes [MaxVerifySpanBytes]byte
}

// lexMode tracks the active single-pass token accumulation state inside one lane.
type lexMode uint8

const (
	lexIdle lexMode = iota
	lexFence
	lexNumber
	lexIdent
	lexQuoteBuf     // Bounded 48-rune delayed-commit quote disambiguator
	lexQuoteLong    // Verified value-position long string literal (> 48 runes)
	lexBlockComment // /* ... */
	lexLineComment  // -- ... or # ... or // ... until \n
	lexOperator     // 1-2 char operator lookahead (<, >, =, !, &, |, :, -, +, /, $, {)
	lexPercentHex   // one hex digit after a percent from a declared escape
)

const maxQuoteLookahead = 48

// laneLexer maintains O(1) streaming lexical + boundary state for one view lane.
// Completely deterministic per runeEvent: zero dependency on chunk boundaries.
type laneLexer struct {
	laneLexerCore
	quoteBuf [maxQuoteLookahead]runeEvent
}

type laneLexerCore struct {
	view           ViewKind
	fieldID        uint16
	scopeID        uint8
	templateScopes uint64 // scopes opened by a double brace, not nested records
	viewPos        uint32

	mode lexMode

	// Pending boundary accumulated between previous emitted Atom and next Atom
	pendBound     BoundaryEvidence
	hasPrevAtom   bool
	prevAtomEnd   uint32
	prevViewEnd   uint32
	prevAtomFam   AtomFamily
	inFenceRegion bool
	fence         fenceRun

	// Active token span & provenance
	tokRawStart  uint32
	tokRawEnd    uint32
	tokViewStart uint32
	tokViewEnd   uint32
	tokTransform TransformMask
	tokFlags     AtomFlags
	tokScripts   ScriptMask

	// Numeric accumulator (handles arbitrary-length digits without heap allocation)
	numNeg          bool
	numExplicitSign bool
	numHex          bool
	numHasDot       bool
	numDotCount     uint8
	numPart         uint16
	numPartDigits   uint8
	numTuple        bool
	numHasExp       bool
	numExpAwaitSign bool
	numExpHasDigits bool
	numLeadZero     bool
	numOverflow     bool
	numDigits       uint16
	numSigDigits    uint16
	numFracDigits   uint16
	numU64          uint64
	wide            wideInteger
	numTop14        uint64
	numTop14Count   uint8
	numExpSign      int8
	numExpVal       int32

	// Identifier / string accumulator
	rawHash       uint64
	foldHash      uint64
	ident         ragel.LexemeFacts
	comparison    ragel.LexemeMatch
	inlineBuf     [MaxVerifySpanBytes]byte
	inlineLen     uint16
	quotedNameLen uint8
	spelling      quotedSpelling
	literal       LiteralForm
	sigil         byte

	// Quoted string / bounded lookahead disambiguation state
	quoteChar       rune
	hexHalf         byte
	hexValid        bool
	hexOdd          bool
	quoteEsc        bool
	quoteAfterValOp bool
	quoteOpenEv     runeEvent
	quoteOpenVStart uint32
	quoteOpenVEnd   uint32
	quoteBufLen     uint8
	replayingQuote  bool
	commentStar     bool
	commentKind     byte // '*', '-', '#', '/'

	// 1-2 character operator lookahead
	opFirst     rune
	percentHex  runeEvent
	opRawStart  uint32
	opRawEnd    uint32
	opViewStart uint32
	opViewEnd   uint32
	opTransform TransformMask
	opFlags     AtomFlags
}

func (l *laneLexer) reset(view ViewKind, fieldID uint16) {
	l.view = view
	l.fieldID = fieldID
	l.scopeID = 0
	l.templateScopes = 0
	l.viewPos = 0
	l.mode = lexIdle
	l.hasPrevAtom = false
	l.prevAtomEnd = 0
	l.prevViewEnd = 0
	l.prevAtomFam = FamilyNone
	l.inFenceRegion = false
	l.fence = fenceRun{}
	l.quoteBufLen = 0
	l.replayingQuote = false
	l.resetPendingBoundary(0, 0)
}

func (l *laneLexer) resetPendingBoundary(rawPos, viewPos uint32) {
	l.pendBound = BoundaryEvidence{
		RawStart:  rawPos,
		RawEnd:    rawPos,
		ViewStart: viewPos,
		ViewEnd:   viewPos,
		Strength:  StrengthLexical,
		View:      l.view,
		FieldID:   l.fieldID,
		Flags:     BoundFlagComplete | BoundFlagAllowsCombine,
	}
}

func (l *laneLexer) addBoundaryRune(ev runeEvent, viewStart, viewEnd uint32, kind BoundaryMask, extraFlags BoundaryFlags) {
	if l.pendBound.KindMask == 0 && l.pendBound.RawStart == l.pendBound.RawEnd {
		l.pendBound.RawStart = ev.rawStart
		l.pendBound.ViewStart = viewStart
	}
	if ev.rawEnd > l.pendBound.RawEnd {
		l.pendBound.RawEnd = ev.rawEnd
	}
	l.pendBound.ViewEnd = viewEnd
	if l.pendBound.KindMask&BoundWhitespace != 0 && kind&BoundWhitespace != 0 {
		kind |= BoundWhitespaceRun
	}
	if ev.transform&TransformControl != 0 {
		kind |= BoundControlChar
		extraFlags |= BoundFlagLowersConfidence
	}
	if ev.transform&TransformUnicodeCompat != 0 && kind&(BoundLineBreak|BoundWhitespace) != 0 {
		kind |= BoundUnicodeSeparator
	}
	l.pendBound.KindMask |= kind
	l.pendBound.Flags |= BoundFlagExplicit | extraFlags
	l.pendBound.Transform |= ev.transform
	if ev.transform != 0 {
		l.pendBound.Flags |= BoundFlagDecoded
		l.pendBound.KindMask |= BoundEncodingEscape
	}
}

func isASCIIDigit(r rune) bool {
	return r >= '0' && r <= '9'
}

func isASCIIAlpha(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

func isIdentStartRune(r rune) bool {
	if r < 0x80 {
		return isASCIIAlpha(r) || r == '_'
	}
	if isUnicodeSpace(r) || isControlOrZeroWidth(r) || isCJKProsePunct(r) {
		return false
	}
	// Compatibility fullwidth operators/punctuation (U+FF01..U+FF0F, U+FF1A..U+FF20,
	// U+FF3B..U+FF40, U+FF5B..U+FF65) and small variants MUST NOT start identifiers!
	if (r >= 0xFF01 && r <= 0xFF0F) || (r >= 0xFF1A && r <= 0xFF20) ||
		(r >= 0xFF3B && r <= 0xFF40) || (r >= 0xFF5B && r <= 0xFF65) ||
		(r >= 0xFE50 && r <= 0xFE6B) {
		return false
	}
	switch r {
	case 0x2044, 0x2215, 0x2216, 0x2212, 0x2018, 0x2019, 0x201C, 0x201D, 0x2223:
		return false
	}
	return r != utf8.RuneError
}

func isIdentContRune(r rune) bool {
	if r < 0x80 {
		return isASCIIAlpha(r) || isASCIIDigit(r) || r == '_'
	}
	// Fullwidth digits U+FF10..U+FF19 or letters U+FF21..U+FF3A / U+FF41..U+FF5A
	return isIdentStartRune(r) || (r >= 0xFF10 && r <= 0xFF19) || (r >= 0x1D7CE && r <= 0x1D7FF)
}

func (l *laneLexer) canAppendASCII() bool {
	return l.mode == lexIdent && l.tokViewEnd == l.viewPos && l.tokScripts&(ScriptHanCJK|ScriptKanaHangul) == 0
}

func asciiIdentByte(b byte) bool {
	return identifierWords.Accepts(b)
}

// feedLaneRune advances the single-pass lane lexer by one runeEvent.
func (w *Workspace) feedLaneRune(l *laneLexer, ev runeEvent) {
	w.feedLaneInput(l, ev, nil)
}

// Only a literal run in the current physical chunk can offer a longer
// token. Delayed quote, fence and escape events always dispatch one rune.
func (w *Workspace) feedLaneInput(l *laneLexer, ev runeEvent, run *literalRun) {
	// Feed observers before taking this path. Controls, mixed CJK
	// boundaries and decoded transforms require the normal reducer.
	if l.canAppendASCII() && ev.transform == 0 && uint32(ev.r) < utf8.RuneSelf && asciiIdentByte(byte(ev.r)) && ev.validUTF8 {
		l.viewPos++
		l.tokViewEnd = l.viewPos
		l.tokRawEnd = ev.rawEnd
		l.appendIdentASCII(byte(ev.r))
		return
	}
	if l.mode == lexFence && w.continueFence(l, ev) {
		return
	}
	// The document delimiter owns its line even when a code sample has
	// an unterminated literal or comment. Do not let that sample swallow
	// the closer or the next independent region.
	if l.inFenceRegion && (ev.r == '\n' || ev.r == '\r') &&
		(l.mode == lexQuoteBuf || l.mode == lexQuoteLong || l.mode == lexBlockComment) {
		w.flushInFlightToken(l, l.viewPos, ev.rawStart)
	}
	vStart := l.viewPos
	vWidth := uint32(1)
	if ev.r >= 0x80 && ev.validUTF8 {
		vWidth = uint32(utf8.RuneLen(ev.r))
	}
	vEnd := vStart + vWidth
	l.viewPos = vEnd

	if !ev.validUTF8 {
		w.flushInFlightToken(l, vStart, ev.rawStart)
		l.addBoundaryRune(ev, vStart, vEnd, BoundUnparseable, BoundFlagLowersConfidence|BoundFlagAmbiguous)
		atom := Atom{
			Kind:      AtomInvalidEncoding,
			View:      l.view,
			Transform: ev.transform,
			Flags:     AtomFlagComplete | AtomFlagMappingExact,
			RawStart:  ev.rawStart,
			RawEnd:    ev.rawEnd,
			ViewStart: vStart,
			ViewEnd:   vEnd,
			ByteLen:   uint16(ev.rawEnd - ev.rawStart),
			FieldID:   l.fieldID,
			ScopeID:   l.scopeID,
		}
		w.Status |= StatusInvalidEncoding
		w.emitLaneAtom(l, atom)
		return
	}

	// Handle active multi-rune modes first (QuoteBuf, QuoteLong, BlockComment, LineComment, Operator, Number, Ident)
	for {
		switch l.mode {
		case lexQuoteBuf:
			l.tokRawEnd = ev.rawEnd
			l.tokViewEnd = vEnd
			l.tokTransform |= ev.transform
			if l.inlineLen != ^uint16(0) {
				l.inlineLen++
			}
			l.rawHash = fnvRune(l.rawHash, ev.r)
			l.foldHash = fnvRune(l.foldHash, rune(lowerASCII(byte(ev.r))))
			if ev.r >= 0x80 {
				l.tokFlags |= AtomFlagNonASCII
				l.tokScripts |= classifyScript(ev.r)
			}
			if ev.r != l.quoteChar {
				l.observeHexRune(ev.r)
				// A field-initial quote can also be the external
				// opener of a delimited scalar expression.
				if l.quoteAfterValOp || l.quoteOpenVStart == 0 {
					l.literal.feed(ev.r)
				}
			}
			l.spelling.observe(ev.r, l.quoteEsc, l.quoteChar)
			if ev.r < 0x20 {
				l.tokFlags |= AtomFlagEmbeddedControl
			}
			if l.quoteEsc {
				l.quoteEsc = false
				l.tokFlags |= AtomFlagContainsEscape
			} else if ev.r == '\\' {
				l.quoteEsc = true
				l.tokFlags |= AtomFlagContainsEscape
			} else if ev.r == l.quoteChar {
				// Matched closing quote within bounded lookahead window -> commit complete StringLiteralCandidate!
				l.quoteBufLen = 0
				w.finishQuoteAtom(l, true)
				return
			}
			// No escapes, whitespace or non-ASCII bytes are admitted into
			// this optional, bounded identifier-valued literal.
			n := l.quotedNameLen
			if n == l.quoteBufLen && n < MaxVerifySpanBytes && (isASCIIAlpha(ev.r) || ev.r == '_' || n > 0 && ev.r >= '0' && ev.r <= '9') {
				l.inlineBuf[n] = byte(ev.r)
				l.quotedNameLen++
			} else {
				l.quotedNameLen = 0
			}
			if int(l.quoteBufLen) < maxQuoteLookahead {
				l.quoteBuf[l.quoteBufLen] = ev
				l.quoteBufLen++
				return
			}
			// Reached 48-rune horizon without closing quote:
			// If preceded by value-assignment/container operator (=, :, (, [, {, ,), stream as long string;
			// otherwise disambiguate as unmatched breakout quote and replay buffered runes!
			if l.quoteAfterValOp {
				l.mode = lexQuoteLong
				l.quotedNameLen = 0
				l.quoteBufLen = 0
				return
			}
			w.replayUnclosedQuoteBuf(l)
			w.feedLaneRune(l, ev)
			return

		case lexQuoteLong:
			if ev.r != l.quoteChar {
				l.observeHexRune(ev.r)
				if l.quoteAfterValOp {
					l.literal.feed(ev.r)
				}
			}
			l.tokRawEnd = ev.rawEnd
			l.tokViewEnd = vEnd
			l.tokTransform |= ev.transform
			if l.inlineLen != ^uint16(0) {
				l.inlineLen++
			}
			l.rawHash = fnvRune(l.rawHash, ev.r)
			l.foldHash = fnvRune(l.foldHash, rune(lowerASCII(byte(ev.r))))
			if ev.r >= 0x80 {
				l.tokFlags |= AtomFlagNonASCII
				l.tokScripts |= classifyScript(ev.r)
			}
			l.spelling.observe(ev.r, l.quoteEsc, l.quoteChar)
			if ev.r < 0x20 {
				l.tokFlags |= AtomFlagEmbeddedControl
			}
			if l.quoteEsc {
				l.quoteEsc = false
				l.tokFlags |= AtomFlagContainsEscape
				return
			}
			if ev.r == '\\' {
				l.quoteEsc = true
				l.tokFlags |= AtomFlagContainsEscape
				return
			}
			if ev.r == l.quoteChar {
				w.finishQuoteAtom(l, true)
			}
			return

		case lexBlockComment:
			l.pendBound.RawEnd = ev.rawEnd
			l.pendBound.ViewEnd = vEnd
			l.pendBound.Transform |= ev.transform
			if l.commentStar && ev.r == '/' {
				l.pendBound.Flags |= BoundFlagComplete
				l.pendBound.Flags &^= BoundFlagAmbiguous
				l.mode = lexIdle
				return
			}
			l.commentStar = (ev.r == '*')
			return

		case lexLineComment:
			if ev.r == '\n' || ev.r == '\r' || ev.r == 0x0085 {
				l.addBoundaryRune(ev, vStart, vEnd, BoundLineBreak, 0)
				if l.pendBound.Strength < StrengthSemantic {
					l.pendBound.Strength = StrengthSemantic
				}
				l.mode = lexIdle
				return
			}
			l.pendBound.RawEnd = ev.rawEnd
			l.pendBound.ViewEnd = vEnd
			l.pendBound.Transform |= ev.transform
			return

		case lexPercentHex:
			if ev.r < 128 && hexVal(byte(ev.r)) >= 0 {
				// A triplet survived the declared transform. Retain its
				// original interval as opaque syntax. Do not decode a
				// second time or fold an expression through the triplet.
				l.mode = lexIdle
				l.pendBound.KindMask |= BoundEncodingEscape
				l.pendBound.Flags |= BoundFlagAmbiguous | BoundFlagLowersConfidence | BoundFlagHardBarrier
				l.pendBound.Flags &^= BoundFlagAllowsCombine
				w.emitLaneAtom(l, Atom{Kind: AtomEscapeSequence, Roles: RoleEscape, View: l.view,
					Transform: l.opTransform | l.percentHex.transform | ev.transform,
					Flags:     AtomFlagComplete | AtomFlagMappingExact, RawStart: l.opRawStart, RawEnd: ev.rawEnd,
					ViewStart: l.opViewStart, ViewEnd: vEnd, ByteLen: uint16(ev.rawEnd - l.opRawStart),
					FieldID: l.fieldID, ScopeID: l.scopeID})
				return
			}
			w.flushPercentPrefix(l)
			continue
		case lexOperator:
			if l.opFirst == '%' && ev.r < 128 && hexVal(byte(ev.r)) >= 0 {
				l.percentHex, l.mode = ev, lexPercentHex
				return
			}
			if w.tryCombineTwoCharOperator(l, ev, vStart, vEnd) {
				return
			}
			// Flush single-char pending operator, then re-dispatch current ev in lexIdle!
			w.flushPendingOperator(l)
			continue

		case lexNumber:
			if w.tryContinueNumber(l, ev, vStart, vEnd) {
				return
			}
			// Number ended; check zero-gap NumIdent transition (e.g. 1e0UNION, 100px)
			wasViewEnd := l.tokViewEnd
			w.finishNumberAtom(l)
			if vStart == wasViewEnd && (isIdentStartRune(ev.r) || ev.r == '$') {
				l.pendBound.KindMask |= BoundNumIdent | BoundTypeChange
				l.pendBound.Flags |= BoundFlagContinuous | BoundFlagInferred
			}
			continue

		case lexIdent:
			if w.tryContinueIdent(l, ev, vStart, vEnd) {
				return
			}
			wasViewEnd := l.tokViewEnd
			w.finishIdentAtom(l)
			if vStart == wasViewEnd && isASCIIDigit(ev.r) {
				l.pendBound.KindMask |= BoundNumIdent | BoundTypeChange
				l.pendBound.Flags |= BoundFlagContinuous | BoundFlagInferred
			}
			continue

		case lexIdle:
			w.feedIdleRune(l, ev, vStart, vEnd, run)
			return
		}
	}
}

func (w *Workspace) feedIdleRune(l *laneLexer, ev runeEvent, vStart, vEnd uint32, run *literalRun) {
	r := ev.r

	if (r == 0x60 || r == '~') && !l.fence.replay && (!l.hasPrevAtom && l.prevViewEnd == 0 || l.pendBound.KindMask&(BoundLineBreak|BoundHTTPField) != 0) {
		l.fence = fenceRun{first: ev, start: vStart, count: 1}
		l.mode = lexFence
		return
	}

	var fullwidthFlag AtomFlags
	if r >= ' ' && r < 0x7f {
		if r == ' ' {
			l.addBoundaryRune(ev, vStart, vEnd, BoundWhitespace, 0)
			return
		}
		if r == '\'' || r == '"' || r == '`' {
			if !l.replayingQuote && w.isImmediatePostOperandBreakoutQuote(l, vStart, ev) {
				return
			}
			afterValOp := w.prevAtomExpectsStringValue(l.view)
			l.pendBound.KindMask |= BoundQuote | BoundString
			l.startQuote(r, afterValOp, ev, vStart, vEnd)
			return
		}
		if r >= '0' && r <= '9' {
			l.startNumber(r, false, false, ev, vStart, vEnd)
			return
		}
		if (r|0x20) >= 'a' && (r|0x20) <= 'z' || r == '_' {
			// The preceding token has committed. Only now may its lookahead
			// become an identifier, and never past an intervening stop.
			if run != nil && !((w.overflowOnly || w.cfg.StopOnOverflow) && w.Status.HasOverflow()) {
				run.extra = l.openLiteral(run.b, ev.rawStart, vStart, run.tokens) - 1
				return
			}
			l.startIdent(r, 0, ev, vStart, vEnd)
			return
		}
	} else {
		// 1. ASCII Whitespace & Line breaks
		switch r {
		case '\t':
			l.addBoundaryRune(ev, vStart, vEnd, BoundWhitespace, 0)
			return
		case '\v', '\f':
			l.addBoundaryRune(ev, vStart, vEnd, BoundWhitespace|BoundControlChar, BoundFlagLowersConfidence)
			return
		case '\n', '\r':
			l.addBoundaryRune(ev, vStart, vEnd, BoundLineBreak, 0)
			if l.pendBound.Strength < StrengthSemantic {
				l.pendBound.Strength = StrengthSemantic
			}
			return
		}

		// 2. Non-ASCII Unicode spaces
		if r >= 0x80 && isUnicodeSpace(r) {
			bmask := BoundUnicodeSeparator | BoundWhitespace
			if r == 0x2028 || r == 0x2029 {
				bmask |= BoundLineBreak
			}
			l.addBoundaryRune(ev, vStart, vEnd, bmask, 0)
			return
		}

		// 3. Control characters, C1 controls (including U+0085 NEL), Zero-Width & Bidi
		if isControlOrZeroWidth(r) {
			bmask := BoundControlChar
			if r == 0x0085 {
				bmask |= BoundLineBreak | BoundUnicodeSeparator
			}
			l.addBoundaryRune(ev, vStart, vEnd, bmask, BoundFlagLowersConfidence)
			// Also emit an explicit ControlCharacter atom when NUL or Bidi/Tag smuggling occurs
			if r == 0 || (r >= 0x202A && r <= 0x202E) || (r >= 0xE0000 && r <= 0xE007F) {
				atom := Atom{
					Kind:      AtomControlCharacter,
					Roles:     RoleControlOrZeroW,
					View:      l.view,
					Transform: ev.transform,
					Flags:     AtomFlagComplete | AtomFlagMappingExact,
					RawStart:  ev.rawStart,
					RawEnd:    ev.rawEnd,
					ViewStart: vStart,
					ViewEnd:   vEnd,
					IntVal:    int64(r),
					ByteLen:   uint16(ev.rawEnd - ev.rawStart),
					FieldID:   l.fieldID,
					ScopeID:   l.scopeID,
				}
				w.emitLaneAtom(l, atom)
			}
			return
		}

		// 4. Pure CJK prose punctuation ('。', '、', '「', '」', '【', '】', '《', '》')
		if isCJKProsePunct(r) {
			atom := Atom{
				Kind:      AtomDelimiter,
				Roles:     RoleDelimiter | RoleSeparator,
				View:      l.view,
				Transform: ev.transform,
				Flags:     AtomFlagComplete | AtomFlagMappingExact | AtomFlagNonASCII | AtomFlagCJKOrIntlWord,
				RawStart:  ev.rawStart,
				RawEnd:    ev.rawEnd,
				ViewStart: vStart,
				ViewEnd:   vEnd,
				ByteLen:   uint16(ev.rawEnd - ev.rawStart),
				Scripts:   ScriptHanCJK,
				FieldID:   l.fieldID,
				ScopeID:   l.scopeID,
			}
			w.emitLaneAtom(l, atom)
			return
		}

		// 5. Fullwidth / compatibility punctuation in Raw lane: map to structural roles with
		// AtomFlagFullwidthFolded instead of letting non-ASCII bytes fuse into Identifier!
		if r >= 0x80 {
			if folded, ok := foldCompatibilityRune(r); ok && folded < 0x80 && !isASCIIAlpha(folded) && !isASCIIDigit(folded) && folded != ' ' && folded != '\n' {
				r = folded
				fullwidthFlag = AtomFlagNonASCII | AtomFlagFullwidthFolded
			}
		}

		if (r == '\'' || r == '"' || r == '`') && fullwidthFlag != 0 {
			// Fullwidth quote in Raw lane: emit explicit Quote atom with FullwidthFolded flag
			role := RoleQuoteSingle
			if r == '"' {
				role = RoleQuoteDouble
			} else if r == '`' {
				role = RoleQuoteBacktick
			}
			w.emitLaneAtom(l, Atom{
				Kind:      AtomQuote,
				Roles:     role,
				View:      l.view,
				Transform: ev.transform,
				Flags:     AtomFlagComplete | AtomFlagMappingExact | fullwidthFlag,
				RawStart:  ev.rawStart,
				RawEnd:    ev.rawEnd,
				ViewStart: vStart,
				ViewEnd:   vEnd,
				ByteLen:   uint16(ev.rawEnd - ev.rawStart),
				Scripts:   ScriptFullwidth,
				FieldID:   l.fieldID,
				ScopeID:   l.scopeID,
			})
			return
		}

		// 8. Non-ASCII Identifiers (CJK words, MathAlnum, etc.)
		if isIdentStartRune(r) {
			l.startIdent(r, 0, ev, vStart, vEnd)
			return
		}
	}

	// 9. Brackets & single-char delimiters
	switch r {
	case '(', '[', '{':
		l.pendBound.KindMask |= BoundBracket
		if r == '{' {
			// Lookahead for '{{' template delimiter
			l.startOperator(r, ev, vStart, vEnd, fullwidthFlag)
			return
		}
		if l.scopeID < 250 {
			l.scopeID++
		}
		role := RoleParenOpen
		if r == '[' {
			role = RoleSquareOpen
			l.pendBound.KindMask |= BoundJSONContainer
		}
		w.emitLaneAtom(l, Atom{
			Kind:      AtomBracketOpen,
			Roles:     role,
			View:      l.view,
			Transform: ev.transform,
			Flags:     AtomFlagComplete | AtomFlagMappingExact | fullwidthFlag,
			RawStart:  ev.rawStart,
			RawEnd:    ev.rawEnd,
			ViewStart: vStart,
			ViewEnd:   vEnd,
			ByteLen:   uint16(ev.rawEnd - ev.rawStart),
			FieldID:   l.fieldID,
			ScopeID:   l.scopeID,
		})
		return

	case ')', ']', '}':
		l.pendBound.KindMask |= BoundBracket
		if r == '}' {
			l.startOperator(r, ev, vStart, vEnd, fullwidthFlag)
			return
		}
		role := RoleParenClose
		if r == ']' {
			role = RoleSquareClose
			l.pendBound.KindMask |= BoundJSONContainer
		}
		sc := l.scopeID
		if l.scopeID > 0 {
			l.templateScopes &^= 1 << l.scopeID
			l.scopeID--
		}
		w.emitLaneAtom(l, Atom{
			Kind:      AtomBracketClose,
			Roles:     role,
			View:      l.view,
			Transform: ev.transform,
			Flags:     AtomFlagComplete | AtomFlagMappingExact | fullwidthFlag,
			RawStart:  ev.rawStart,
			RawEnd:    ev.rawEnd,
			ViewStart: vStart,
			ViewEnd:   vEnd,
			ByteLen:   uint16(ev.rawEnd - ev.rawStart),
			FieldID:   l.fieldID,
			ScopeID:   sc,
		})
		return

	case ',':
		l.pendBound.KindMask |= BoundJSONContainer
		w.emitLaneAtom(l, Atom{
			Kind:      AtomComma,
			Op:        OpComma,
			Roles:     RoleComma | RoleSeparator | RoleDelimiter,
			View:      l.view,
			Transform: ev.transform,
			Flags:     AtomFlagComplete | AtomFlagMappingExact | fullwidthFlag,
			RawStart:  ev.rawStart,
			RawEnd:    ev.rawEnd,
			ViewStart: vStart,
			ViewEnd:   vEnd,
			ByteLen:   uint16(ev.rawEnd - ev.rawStart),
			FieldID:   l.fieldID,
			ScopeID:   l.scopeID,
		})
		return

	case ';':
		if l.pendBound.Strength < StrengthSemantic {
			l.pendBound.Strength = StrengthSemantic
		}
		w.emitLaneAtom(l, Atom{
			Kind:      AtomStatementBoundary,
			Op:        OpSemi,
			Roles:     RoleStmtBoundary | RoleSeparator | RoleDelimiter,
			View:      l.view,
			Transform: ev.transform,
			Flags:     AtomFlagComplete | AtomFlagMappingExact | fullwidthFlag,
			RawStart:  ev.rawStart,
			RawEnd:    ev.rawEnd,
			ViewStart: vStart,
			ViewEnd:   vEnd,
			ByteLen:   uint16(ev.rawEnd - ev.rawStart),
			FieldID:   l.fieldID,
			ScopeID:   l.scopeID,
		})
		return

	case '#':
		// Comment candidate in SQL/Shell/Python/Config OR URL fragment / CSS hex
		l.pendBound.KindMask |= BoundCommentCandidate
		w.emitLaneAtom(l, Atom{
			Kind:      AtomCommentBoundary,
			Roles:     RoleCommentBoundary | RoleSeparator | RolePrefixOp,
			View:      l.view,
			Transform: ev.transform,
			Flags:     AtomFlagComplete | AtomFlagMappingExact | fullwidthFlag,
			RawStart:  ev.rawStart,
			RawEnd:    ev.rawEnd,
			ViewStart: vStart,
			ViewEnd:   vEnd,
			ByteLen:   uint16(ev.rawEnd - ev.rawStart),
			FieldID:   l.fieldID,
			ScopeID:   l.scopeID,
		})
		return

	case '\\':
		w.emitLaneAtom(l, Atom{
			Kind:      AtomEscape,
			Roles:     RoleEscape | RolePathSlash | RoleNamespaceCand,
			View:      l.view,
			Transform: ev.transform,
			Flags:     AtomFlagComplete | AtomFlagMappingExact | fullwidthFlag,
			RawStart:  ev.rawStart,
			RawEnd:    ev.rawEnd,
			ViewStart: vStart,
			ViewEnd:   vEnd,
			ByteLen:   uint16(ev.rawEnd - ev.rawStart),
			FieldID:   l.fieldID,
			ScopeID:   l.scopeID,
		})
		return

	case '*', '%', '^', '~', '?':
		kind := AtomArithmeticOp
		op := OpNone
		roles := RoleNone
		switch r {
		case '*':
			op = OpMul
			roles = RoleArithOp | RoleWildcard | RolePrefixOp
		case '%':
			// Numeric lhs retains modulo precedence. Only an escaped
			// percent in a declared transport may start a residual escape.
			if w.cfg.DeclaredOnly && ev.transform&TransformURLPercent != 0 && l.prevAtomFam != FamilyNumeric {
				l.startOperator(r, ev, vStart, vEnd, fullwidthFlag)
				return
			}
			op = OpMod
			roles = RoleArithOp | RoleVarSigil
		case '^':
			op = OpXor
			roles = RoleBitwiseOp | RoleLogicalOp | RoleRegexMeta
			kind = AtomBitwiseOpCandidate
		case '~':
			roles = RoleBitwiseOp | RolePrefixOp | RolePathSlash
			kind = AtomPrefixOp
		case '?':
			roles = RoleWildcard | RoleSeparator | RoleRegexMeta
			kind = AtomSeparator
			l.pendBound.KindMask |= BoundParameter
		}
		l.pendBound.KindMask |= BoundOperator
		w.emitLaneAtom(l, Atom{
			Kind:      kind,
			Op:        op,
			Roles:     roles,
			View:      l.view,
			Transform: ev.transform,
			Flags:     AtomFlagComplete | AtomFlagMappingExact | fullwidthFlag,
			RawStart:  ev.rawStart,
			RawEnd:    ev.rawEnd,
			ViewStart: vStart,
			ViewEnd:   vEnd,
			ByteLen:   uint16(ev.rawEnd - ev.rawStart),
			FieldID:   l.fieldID,
			ScopeID:   l.scopeID,
		})
		return

	default:
		// Multi-role / multi-character candidate operators:
		// <, >, =, !, &, |, :, ., +, -, /, $, @
		l.startOperator(r, ev, vStart, vEnd, fullwidthFlag)
	}
}

func (l *laneLexer) startOperator(r rune, ev runeEvent, vStart, vEnd uint32, extraFlags AtomFlags) {
	l.mode = lexOperator
	l.opFirst = r
	l.opRawStart = ev.rawStart
	l.opRawEnd = ev.rawEnd
	l.opViewStart = vStart
	l.opViewEnd = vEnd
	l.opTransform = ev.transform
	l.opFlags = extraFlags
}

func (w *Workspace) tryCombineTwoCharOperator(l *laneLexer, ev runeEvent, vStart, vEnd uint32) bool {
	// Only combine if adjacent in the active view stream (no whitespace/boundary rune intervened)
	if vStart != l.opViewEnd {
		return false
	}
	c1, c2 := l.opFirst, ev.r
	combTransform := l.opTransform | ev.transform
	combFlags := AtomFlagComplete | AtomFlagMappingExact | l.opFlags

	// 1. Block comment /* ... */ or line comment // ... or -- (when followed by space/ctrl/EOF)
	if c1 == '/' && c2 == '*' {
		l.mode = lexBlockComment
		l.commentStar = false
		if l.pendBound.KindMask == 0 && l.pendBound.RawStart == l.pendBound.RawEnd {
			l.pendBound.RawStart = l.opRawStart
			l.pendBound.ViewStart = l.opViewStart
		}
		l.pendBound.RawEnd = ev.rawEnd
		l.pendBound.ViewEnd = vEnd
		l.pendBound.KindMask |= BoundCommentCandidate
		l.pendBound.Flags |= BoundFlagExplicit | BoundFlagAmbiguous | BoundFlagLowersConfidence
		l.pendBound.Flags &^= BoundFlagComplete
		l.pendBound.Transform |= combTransform
		return true
	}
	if c1 == '/' && c2 == '/' {
		// Distinguish protocol '://' from '//' comment!
		if l.hasPrevAtom && w.lastLaneAtomKind(l.view) == AtomColon {
			return false
		}
		l.mode = lexLineComment
		if l.pendBound.KindMask == 0 && l.pendBound.RawStart == l.pendBound.RawEnd {
			l.pendBound.RawStart = l.opRawStart
			l.pendBound.ViewStart = l.opViewStart
		}
		l.pendBound.RawEnd = ev.rawEnd
		l.pendBound.ViewEnd = vEnd
		l.pendBound.KindMask |= BoundCommentCandidate
		l.pendBound.Flags |= BoundFlagExplicit | BoundFlagLowersConfidence
		l.pendBound.Transform |= combTransform
		return true
	}
	if c1 == '-' && c2 == '-' {
		l.pendBound.KindMask |= BoundCommentCandidate
		w.emitLaneAtom(l, Atom{
			Kind:      AtomCommentBoundary,
			Roles:     RoleCommentBoundary | RoleSuffixOp | RolePrefixOp,
			View:      l.view,
			Transform: combTransform,
			Flags:     combFlags,
			RawStart:  l.opRawStart,
			RawEnd:    ev.rawEnd,
			ViewStart: l.opViewStart,
			ViewEnd:   vEnd,
			ByteLen:   uint16(ev.rawEnd - l.opRawStart),
			FieldID:   l.fieldID,
			ScopeID:   l.scopeID,
		})
		l.mode = lexIdle
		return true
	}

	// 2. Signed number candidate: unary '+' or '-' immediately before digit when no value atom precedes!
	if (c1 == '+' || c1 == '-') && isASCIIDigit(c2) && !w.prevAtomIsValueOperand(l.view) {
		rawS, viewS, xf := l.opRawStart, l.opViewStart, combTransform
		l.mode = lexIdle
		l.startNumber(c2, c1 == '-', true, runeEvent{
			r: c2, rawStart: rawS, rawEnd: ev.rawEnd, transform: xf, validUTF8: true,
		}, viewS, vEnd)
		return true
	}
	// Leading-dot decimal (.5)
	if c1 == '.' && isASCIIDigit(c2) && !w.prevAtomIsValueOperand(l.view) {
		rawS, viewS, xf := l.opRawStart, l.opViewStart, combTransform
		l.mode = lexIdle
		l.startLeadingDotDecimal(c2, rawS, ev.rawEnd, viewS, vEnd, xf)
		return true
	}
	// Sigil variable ($foo, @bar)
	if (c1 == '$' || c1 == '@') && isIdentStartRune(c2) {
		rawS, viewS, xf := l.opRawStart, l.opViewStart, combTransform
		l.mode = lexIdle
		l.startIdent(c2, byte(c1), runeEvent{
			r: c2, rawStart: rawS, rawEnd: ev.rawEnd, transform: xf, validUTF8: true,
		}, viewS, vEnd)
		return true
	}

	// 3. Compound 2-char operators
	var kind AtomKind
	var op OperatorCode
	var roles RoleMask
	matched := true

	switch {
	case c1 == '<' && c2 == '=':
		kind, op, roles = AtomComparisonOp, OpLte, RoleCmpOp
	case c1 == '>' && c2 == '=':
		kind, op, roles = AtomComparisonOp, OpGte, RoleCmpOp
	case c1 == '<' && c2 == '>':
		kind, op, roles = AtomComparisonOp, OpNeq, RoleCmpOp|RoleTagOpen|RoleTagClose
	case c1 == '!' && c2 == '=':
		kind, op, roles = AtomComparisonOp, OpNeq, RoleCmpOp
	case c1 == '=' && c2 == '=':
		kind, op, roles = AtomComparisonOp, OpEq, RoleCmpOp
	case c1 == ':' && c2 == '=':
		kind, op, roles = AtomAssignmentOp, OpAssign, RoleAssignOp
	case c1 == '+' && c2 == '=' || c1 == '-' && c2 == '=':
		kind, op, roles = AtomAssignmentOp, OpAssign, RoleAssignOp
	case c1 == '&' && c2 == '&':
		kind, op, roles = AtomLogicalOp, OpAnd, RoleLogicalOp
	case c1 == '|' && c2 == '|':
		kind, op, roles = AtomLogicalOp, OpOr, RoleLogicalOp|RoleArithOp
	case c1 == ':' && c2 == ':':
		kind, op, roles = AtomMemberAccessOp, OpNamespace, RoleMemberAccess|RoleNamespaceCand
	case c1 == '-' && c2 == '>' || c1 == '=' && c2 == '>':
		kind, op, roles = AtomMemberAccessOp, OpArrow, RoleMemberAccess
	case c1 == '<' && c2 == '<':
		kind, op, roles = AtomBitwiseOpCandidate, OpBitShift, RoleBitwiseOp|RoleRedirectOp
	case c1 == '>' && c2 == '>':
		kind, op, roles = AtomBitwiseOpCandidate, OpBitShift, RoleBitwiseOp|RoleRedirectOp
	case c1 == '>' && c2 == '&':
		kind, op, roles = AtomBitwiseOpCandidate, OpRedirect, RoleRedirectOp
	case c1 == '<' && c2 == '/':
		kind, op, roles = AtomTagOpenCandidate, OpNone, RoleTagOpen|RoleTagClose
		l.pendBound.KindMask |= BoundTag
	case c1 == '/' && c2 == '>':
		kind, op, roles = AtomTagCloseCandidate, OpNone, RoleTagClose
		l.pendBound.KindMask |= BoundTag
	case c1 == '{' && c2 == '{':
		kind, op, roles = AtomBracketOpen, OpNone, RoleTemplateDelim|RoleBraceOpen
		if l.scopeID < 250 {
			l.scopeID++
		}
		l.templateScopes |= 1 << l.scopeID
	case c1 == '}' && c2 == '}' && l.templateScopes&(1<<l.scopeID) != 0:
		kind, op, roles = AtomBracketClose, OpNone, RoleTemplateDelim|RoleBraceClose
		if l.scopeID > 0 {
			l.templateScopes &^= 1 << l.scopeID
			l.scopeID--
		}
	case c1 == '$' && c2 == '{' || c1 == '$' && c2 == '(':
		open := RoleParenOpen
		if c2 == '{' {
			open = RoleBraceOpen
		}
		kind, op, roles = AtomBracketOpen, OpNone, RoleTemplateDelim|RoleVarSigil|open
		if l.scopeID < 250 {
			l.scopeID++
		}
	default:
		matched = false
	}

	if !matched {
		return false
	}
	l.pendBound.KindMask |= BoundOperator
	l.mode = lexIdle
	w.emitLaneAtom(l, Atom{
		Kind:      kind,
		Op:        op,
		Roles:     roles,
		View:      l.view,
		Transform: combTransform,
		Flags:     combFlags,
		RawStart:  l.opRawStart,
		RawEnd:    ev.rawEnd,
		ViewStart: l.opViewStart,
		ViewEnd:   vEnd,
		ByteLen:   uint16(ev.rawEnd - l.opRawStart),
		FieldID:   l.fieldID,
		ScopeID:   l.scopeID,
	})
	return true
}

// An incomplete triplet is the ordinary operator and one already buffered
// digit. Feed that digit once at its own position, including at EOF.
func (w *Workspace) flushPercentPrefix(l *laneLexer) {
	pos, digit := l.viewPos, l.percentHex
	l.viewPos, l.mode = l.opViewEnd, lexOperator
	w.flushPendingOperator(l)
	w.feedLaneRune(l, digit)
	l.viewPos = pos
}

func (w *Workspace) flushPendingOperator(l *laneLexer) {
	if l.mode != lexOperator {
		return
	}
	l.mode = lexIdle
	r := l.opFirst
	kind := AtomArithmeticOp
	op := OpNone
	roles := RoleNone

	switch r {
	case '%':
		kind, op, roles = AtomArithmeticOp, OpMod, RoleArithOp|RoleVarSigil
	case '+':
		kind, op, roles = AtomArithmeticOp, OpAdd, RoleArithOp|RolePrefixOp|RoleRegexMeta
	case '-':
		// Multi-role '-': arithmetic minus, unary prefix sign, or word/flag joiner
		kind, op, roles = AtomArithmeticOp, OpSub, RoleArithOp|RolePrefixOp|RoleIdentJoiner
	case '/':
		// Multi-role '/': division, path slash, tag close slash, or regex delimiter
		kind, op, roles = AtomArithmeticOp, OpDiv, RoleArithOp|RolePathSlash|RoleTagClose|RoleCommentBoundary
	case '=':
		// Multi-role '=': comparison, assignment, or KV separator (deferred disambiguation!)
		kind, op, roles = AtomComparisonOp, OpEq, RoleCmpOp|RoleAssignOp|RoleSeparator
	case '<':
		// Multi-role '<': less-than comparison, HTML/XML tag open, or input redirect
		kind, op, roles = AtomComparisonOp, OpLt, RoleCmpOp|RoleTagOpen|RoleRedirectOp
		l.pendBound.KindMask |= BoundTag
	case '>':
		// Multi-role '>': greater-than comparison, HTML/XML tag close, or output redirect
		kind, op, roles = AtomComparisonOp, OpGt, RoleCmpOp|RoleTagClose|RoleRedirectOp
		l.pendBound.KindMask |= BoundTag
	case '!':
		kind, op, roles = AtomPrefixOp, OpNot, RoleLogicalOp|RolePrefixOp|RoleDelimiter
	case '&':
		// Multi-role '&': query parameter separator, shell background/chain, bitwise AND, entity prefix
		kind, op, roles = AtomBitwiseOpCandidate, OpBitAnd, RoleBitwiseOp|RoleSeparator|RoleStmtBoundary
		l.pendBound.KindMask |= BoundParameter
	case '|':
		// Multi-role '|': shell pipe, bitwise OR, regex alternation, or Markdown table column separator
		kind, op, roles = AtomBitwiseOpCandidate, OpPipe, RolePipeOrAlternation|RoleBitwiseOp|RoleLogicalOp|RoleSeparator|RoleStmtBoundary
	case ':':
		kind, op, roles = AtomColon, OpColonKV, RoleColon|RoleSeparator|RoleNamespaceCand
		l.pendBound.KindMask |= BoundJSONContainer
	case '.':
		kind, op, roles = AtomMemberAccessOp, OpDot, RoleMemberAccess|RolePathSlash|RoleDelimiter
	case '{':
		if l.scopeID < 250 {
			l.scopeID++
		}
		kind, op, roles = AtomBracketOpen, OpNone, RoleBraceOpen
		l.pendBound.KindMask |= BoundBracket | BoundJSONContainer
	case '}':
		sc := l.scopeID
		if l.scopeID > 0 {
			l.templateScopes &^= 1 << l.scopeID
			l.scopeID--
		}
		l.pendBound.KindMask |= BoundBracket | BoundJSONContainer
		w.emitLaneAtom(l, Atom{
			Kind:      AtomBracketClose,
			Roles:     RoleBraceClose,
			View:      l.view,
			Transform: l.opTransform,
			Flags:     AtomFlagComplete | AtomFlagMappingExact | l.opFlags,
			RawStart:  l.opRawStart,
			RawEnd:    l.opRawEnd,
			ViewStart: l.opViewStart,
			ViewEnd:   l.opViewEnd,
			ByteLen:   uint16(l.opRawEnd - l.opRawStart),
			FieldID:   l.fieldID,
			ScopeID:   sc,
		})
		return
	case '$', '@':
		kind, op, roles = AtomPrefixOp, OpNone, RoleVarSigil|RoleRegexMeta
	default:
		kind, op, roles = AtomDelimiter, OpNone, RoleDelimiter
	}

	l.pendBound.KindMask |= BoundOperator
	w.emitLaneAtom(l, Atom{
		Kind:      kind,
		Op:        op,
		Roles:     roles,
		View:      l.view,
		Transform: l.opTransform,
		Flags:     AtomFlagComplete | AtomFlagMappingExact | l.opFlags,
		RawStart:  l.opRawStart,
		RawEnd:    l.opRawEnd,
		ViewStart: l.opViewStart,
		ViewEnd:   l.opViewEnd,
		ByteLen:   uint16(l.opRawEnd - l.opRawStart),
		FieldID:   l.fieldID,
		ScopeID:   l.scopeID,
	})
}

// A quote can carry a radix literal. Track the octet shape while
// consuming its runes, without retaining or decoding a second string.
func (l *laneLexer) observeHexRune(r rune) {
	if !l.hexValid {
		return
	}
	v := hexVal(byte(r))
	if r > 127 || v < 0 {
		l.hexValid = false
		return
	}
	if !l.hexOdd {
		l.hexHalf = byte(v) << 4
	} else {
		b := l.hexHalf | byte(v)
		l.hexValid = b >= 32 && b <= 126
	}
	l.hexOdd = !l.hexOdd
}

func (l *laneLexer) startQuote(q rune, afterValOp bool, ev runeEvent, vStart, vEnd uint32) {
	l.mode = lexQuoteBuf
	l.quoteChar = q
	l.literal.reset()
	l.spelling = quotedSpelling{}
	l.quotedNameLen = 0
	l.hexValid, l.hexOdd = true, false
	l.quoteEsc = false
	l.quoteAfterValOp = afterValOp
	l.quoteOpenEv = ev
	l.quoteOpenVStart = vStart
	l.quoteOpenVEnd = vEnd
	l.quoteBufLen = 0
	l.tokRawStart = ev.rawStart
	l.tokRawEnd = ev.rawEnd
	l.tokViewStart = vStart
	l.tokViewEnd = vEnd
	l.tokTransform = ev.transform
	l.tokFlags = AtomFlagMappingExact
	l.tokScripts = ScriptASCII
	l.rawHash = fnvRune(fnvOffset64, q)
	l.foldHash = fnvRune(fnvOffset64, q)
	l.inlineLen = 1
}

// isImmediatePostOperandBreakoutQuote detects quotes immediately adjoining a preceding
// number (`1'`, `42"`) or multi-letter word (`admin'`, `company's`) with zero gap, where an
// opening string literal is syntactically impossible across SQL/JS/JSON/HTML/Shell.
func (w *Workspace) isImmediatePostOperandBreakoutQuote(l *laneLexer, vStart uint32, ev runeEvent) bool {
	q := ev.r
	if !l.hasPrevAtom || vStart != l.prevViewEnd {
		return false
	}
	ln := &w.lanes[w.laneIndex(l.view)]
	if ln.ringCount == 0 {
		return false
	}
	last := &ln.atomRing[(int(ln.ringHead)+AtomRingSize-1)%AtomRingSize]
	isNumPrefix := last.IsNumeric()
	// Allow 1-char SQL/Python string prefixes (N'...', X'...', B'...', E'...', r'...', b'...', u'...') to enter lexQuoteBuf!
	isMultiCharWord := last.IsIdentifierLike() && last.ByteLen >= 2
	if !isNumPrefix && !isMultiCharWord {
		return false
	}

	// If single quote after multi-char alphabetic word in prose, distinguish contraction/possessive
	// (handled gently unless followed by operators) vs numeric breakout (`1'` -> definite breakout quote!).
	role := RoleQuoteSingle
	if q == '"' {
		role = RoleQuoteDouble
	} else if q == '`' {
		role = RoleQuoteBacktick
	}
	flags := AtomFlagComplete | AtomFlagMappingExact
	if isNumPrefix || q == '"' {
		flags |= AtomFlagUnclosedQuote
	}
	l.pendBound.KindMask |= BoundQuote
	w.emitLaneAtom(l, Atom{
		Kind:      AtomQuote,
		Roles:     role,
		View:      l.view,
		Transform: l.pendBound.Transform | ev.transform,
		Flags:     flags,
		RawStart:  ev.rawStart,
		RawEnd:    ev.rawEnd,
		ViewStart: vStart,
		ViewEnd:   vStart + 1,
		ByteLen:   uint16(ev.rawEnd - ev.rawStart),
		Scripts:   ScriptASCII,
		FieldID:   l.fieldID,
		ScopeID:   l.scopeID,
	})
	return true
}

func (w *Workspace) prevAtomExpectsStringValue(v ViewKind) bool {
	ln := &w.lanes[w.laneIndex(v)]
	if ln.ringCount == 0 {
		return false
	}
	last := &ln.atomRing[(int(ln.ringHead)+AtomRingSize-1)%AtomRingSize]
	if last.Kind == AtomColon || last.Kind == AtomComma || last.Kind == AtomBracketOpen {
		return true
	}
	if last.Op == OpEq || last.Op == OpNeq || last.Op == OpAssign || last.Op == OpLike || last.Op == OpIn || last.Op == OpAdd || last.Op == OpConcat {
		return true
	}
	// Single-char string prefix (N'...', X'...', r'...')
	if last.IsIdentifierLike() && last.ByteLen == 1 {
		return true
	}
	return false
}

// replayUnclosedQuoteBuf converts an unclosed buffered quote into an explicit AtomQuote(UnclosedQuote)
// and replays the <= 48 buffered runes in single-pass order so inner syntax (`OR 1=1--`) is preserved!
func (w *Workspace) replayUnclosedQuoteBuf(l *laneLexer) {
	n := int(l.quoteBufLen)
	var saved [maxQuoteLookahead]runeEvent
	copy(saved[:n], l.quoteBuf[:n])
	openEv := l.quoteOpenEv
	q := l.quoteChar

	l.mode = lexIdle
	l.quoteBufLen = 0
	// Rewind lane viewPos back to right after the opening quote before replaying buffered runes
	l.viewPos = l.quoteOpenVEnd

	role := RoleQuoteSingle
	if q == '"' {
		role = RoleQuoteDouble
	} else if q == '`' {
		role = RoleQuoteBacktick
	}
	flags := AtomFlagComplete | AtomFlagMappingExact | AtomFlagUnclosedQuote
	if openEv.transform != 0 {
		flags |= AtomFlagFromDecoded
	}
	w.emitLaneAtom(l, Atom{
		Kind:      AtomQuote,
		Roles:     role,
		View:      l.view,
		Transform: openEv.transform,
		Flags:     flags,
		RawStart:  openEv.rawStart,
		RawEnd:    openEv.rawEnd,
		ViewStart: l.quoteOpenVStart,
		ViewEnd:   l.quoteOpenVEnd,
		ByteLen:   uint16(maxU32(openEv.rawEnd-openEv.rawStart, 1)),
		Scripts:   ScriptASCII,
		FieldID:   l.fieldID,
		ScopeID:   l.scopeID,
	})

	l.replayingQuote = true
	for i := 0; i < n; i++ {
		w.feedLaneRune(l, saved[i])
	}
	l.replayingQuote = false
}

func (w *Workspace) finishQuoteAtom(l *laneLexer, closed bool) {
	l.mode = lexIdle
	roles := RoleStringLiteral
	switch l.quoteChar {
	case '\'':
		roles |= RoleQuoteSingle
	case '"':
		roles |= RoleQuoteDouble
	case '`':
		roles |= RoleQuoteBacktick | RoleIdentifier
	}
	flags := l.tokFlags
	kind := AtomStringLiteralCandidate
	if closed {
		flags |= AtomFlagComplete
		if l.hexValid && !l.hexOdd && l.inlineLen > 2 && flags&AtomFlagContainsEscape == 0 && l.tokViewEnd-l.tokViewStart == uint32(l.inlineLen) {
			flags |= AtomFlagHexOctets
		}
	} else {
		flags |= AtomFlagUnclosedQuote
		kind = AtomQuotedSpan
	}
	if l.tokTransform != 0 {
		flags |= AtomFlagFromDecoded
	}
	w.emitLaneAtom(l, Atom{
		Kind:      kind,
		Roles:     roles,
		View:      l.view,
		Transform: l.tokTransform,
		Flags:     flags,
		RawStart:  l.tokRawStart,
		RawEnd:    l.tokRawEnd,
		ViewStart: l.tokViewStart,
		ViewEnd:   l.tokViewEnd,
		RawHash:   l.rawHash,
		FoldHash:  l.foldHash,
		ByteLen:   uint16(minU32(l.tokRawEnd-l.tokRawStart, 0xffff)),
		Scripts:   l.tokScripts,
		FieldID:   l.fieldID,
		ScopeID:   l.scopeID,
	})
	l.pendBound.KindMask |= BoundQuote | BoundString
}

func (l *laneLexer) startNumber(firstDigit rune, neg, explicitSign bool, ev runeEvent, vStart, vEnd uint32) {
	d := uint64(firstDigit - '0')
	l.mode = lexNumber
	l.tokRawStart = ev.rawStart
	l.tokRawEnd = ev.rawEnd
	l.tokViewStart = vStart
	l.tokViewEnd = vEnd
	l.tokTransform = ev.transform
	l.tokFlags = AtomFlagMappingExact
	l.numNeg = neg
	l.numExplicitSign = explicitSign
	l.numHex = false
	l.numHasDot = false
	l.numDotCount = 0
	l.numPart, l.numPartDigits, l.numTuple = uint16(d), 1, !explicitSign
	l.numHasExp = false
	l.numExpAwaitSign = false
	l.numExpHasDigits = false
	l.numLeadZero = (d == 0)
	l.numOverflow = false
	l.numDigits = 1
	l.numFracDigits = 0
	l.numU64 = d
	l.numExpSign = 1
	l.numExpVal = 0
	if d > 0 {
		l.numSigDigits = 1
		l.numTop14 = d
		l.numTop14Count = 1
	} else {
		l.numSigDigits = 0
		l.numTop14 = 0
		l.numTop14Count = 0
	}
}

func (l *laneLexer) startLeadingDotDecimal(firstDigit rune, rawS, rawE, viewS, viewE uint32, xf TransformMask) {
	d := uint64(firstDigit - '0')
	l.mode = lexNumber
	l.tokRawStart = rawS
	l.tokRawEnd = rawE
	l.tokViewStart = viewS
	l.tokViewEnd = viewE
	l.tokTransform = xf
	l.tokFlags = AtomFlagMappingExact
	l.numNeg = false
	l.numExplicitSign = false
	l.numHex = false
	l.numHasDot = true
	l.numDotCount = 1
	l.numTuple = false
	l.numHasExp = false
	l.numExpAwaitSign = false
	l.numExpHasDigits = false
	l.numLeadZero = false
	l.numOverflow = false
	l.numDigits = 1
	l.numFracDigits = 1
	l.numU64 = d
	l.numExpSign = 1
	l.numExpVal = 0
	if d > 0 {
		l.numSigDigits = 1
		l.numTop14 = d
		l.numTop14Count = 1
	} else {
		l.numSigDigits = 0
		l.numTop14 = 0
		l.numTop14Count = 0
	}
}

func (w *Workspace) tryContinueNumber(l *laneLexer, ev runeEvent, vStart, vEnd uint32) bool {
	if vStart != l.tokViewEnd {
		return false
	}
	r := ev.r

	// Hex prefix 0x / 0X
	if l.numDigits == 1 && l.numU64 == 0 && !l.numHasDot && !l.numHex && !l.numHasExp && (r == 'x' || r == 'X') {
		l.numHex = true
		l.numLeadZero = false
		l.numDigits = 0
		l.tokRawEnd = ev.rawEnd
		l.tokViewEnd = vEnd
		l.tokTransform |= ev.transform
		return true
	}

	if l.numHex {
		hv := hexVal(byte(r))
		if r >= 0x80 || hv < 0 {
			return false
		}
		l.tokRawEnd = ev.rawEnd
		l.tokViewEnd = vEnd
		l.tokTransform |= ev.transform
		if l.numDigits < math.MaxUint16 {
			l.numDigits++
		}
		if hv > 0 || l.numSigDigits > 0 {
			if l.numSigDigits < math.MaxUint16 {
				l.numSigDigits++
			}
		}
		l.appendIntegerDigit(16, uint64(hv))
		return true
	}

	// Scientific exponent part: 1e0, 1.5e-3 (Notice: in "1e0UNION", 'U' stops number cleanly!)
	if l.numHasExp {
		if l.numExpAwaitSign && (r == '+' || r == '-') {
			if r == '-' {
				l.numExpSign = -1
			}
			l.numExpAwaitSign = false
			l.tokRawEnd = ev.rawEnd
			l.tokViewEnd = vEnd
			l.tokTransform |= ev.transform
			return true
		}
		l.numExpAwaitSign = false
		if isASCIIDigit(r) {
			l.numExpHasDigits = true
			if l.numExpVal <= MaxDecimalExponent {
				l.numExpVal = l.numExpVal*10 + int32(r-'0')
			}
			l.tokRawEnd = ev.rawEnd
			l.tokViewEnd = vEnd
			l.tokTransform |= ev.transform
			return true
		}
		return false
	}

	if isASCIIDigit(r) {
		d := uint64(r - '0')
		if l.numTuple {
			l.numTuple = l.numPartDigits < 3 && (l.numPartDigits == 0 || l.numPart != 0)
			l.numPart, l.numPartDigits = 10*l.numPart+uint16(d), l.numPartDigits+1
			l.numTuple = l.numTuple && l.numPart <= 255
		}
		l.tokRawEnd = ev.rawEnd
		l.tokViewEnd = vEnd
		l.tokTransform |= ev.transform
		if l.numDigits < math.MaxUint16 {
			l.numDigits++
		}
		if l.numHasDot {
			if l.numFracDigits < math.MaxUint16 {
				l.numFracDigits++
			}
		} else {
			if d > 0 || l.numSigDigits > 0 {
				if l.numSigDigits < math.MaxUint16 {
					l.numSigDigits++
				}
				if l.numTop14Count < 14 {
					l.numTop14 = l.numTop14*10 + d
					l.numTop14Count++
				}
			}
			l.appendIntegerDigit(10, d)
		}
		if l.numHasDot && l.numFracDigits <= MaxFractionDigits && !l.numOverflow {
			l.appendIntegerDigit(10, d)
		}
		return true
	}

	if r == '.' {
		l.numHasDot = true
		l.numTuple = l.numTuple && l.numPartDigits != 0
		l.numPart, l.numPartDigits = 0, 0
		if l.numDotCount < 4 {
			l.numDotCount++
		}
		l.tokRawEnd = ev.rawEnd
		l.tokViewEnd = vEnd
		l.tokTransform |= ev.transform
		return true
	}

	// Only enter exponent mode on 'e'/'E' when not multi-dotted version sequence
	if (r == 'e' || r == 'E') && l.numDotCount <= 1 && l.numDigits > 0 {
		l.numHasExp = true
		l.numExpAwaitSign = true
		l.numExpHasDigits = false
		l.tokRawEnd = ev.rawEnd
		l.tokViewEnd = vEnd
		l.tokTransform |= ev.transform
		return true
	}

	return false
}

func (w *Workspace) finishNumberAtom(l *laneLexer) {
	l.mode = lexIdle
	flags := l.tokFlags | AtomFlagComplete
	if l.tokTransform != 0 {
		flags |= AtomFlagFromDecoded
	}
	if l.numExplicitSign {
		if l.numNeg {
			flags |= AtomFlagSignedNeg
		} else {
			flags |= AtomFlagSignedPos
		}
	}
	if l.numLeadZero && l.numDigits > 1 && !l.numHasDot && !l.numHex {
		flags |= AtomFlagLeadingZero
	}

	kind := AtomInteger
	switch {
	case l.numHex:
		if l.numDigits == 0 {
			kind = AtomNumericPrefix
			flags &^= AtomFlagComplete
		} else {
			kind = AtomHexNumberCandidate
		}
	case l.numDotCount > 1:
		kind = AtomNumberSequence
		if l.numTuple && l.numPartDigits == 0 && !l.numHasExp {
			flags |= AtomFlagDottedPrefix
		}
		if l.numTuple && l.numDotCount == 3 && l.numPartDigits != 0 && !l.numHasExp {
			flags |= AtomFlagOctetTuple
		}
	case l.numHasExp:
		kind = AtomScientificNumberCandidate
		if !l.numExpHasDigits {
			flags &^= AtomFlagComplete
		}
	case l.numHasDot:
		if l.numFracDigits == 0 || (l.numDigits == l.numFracDigits) {
			kind = AtomNonCanonicalNumber
		} else {
			kind = AtomDecimal
		}
	case l.numOverflow:
		kind = AtomNumericOverflow
	case flags&AtomFlagLeadingZero != 0:
		kind = AtomNonCanonicalNumber
	case l.numExplicitSign:
		kind = AtomSignedNumberCandidate
	}

	var intVal int64
	var floatVal float64
	var magKey uint64

	if l.numHex {
		if !l.numOverflow && l.numU64 <= math.MaxInt64 {
			intVal = int64(l.numU64)
			if l.numNeg {
				intVal = -intVal
			}
			floatVal = float64(intVal)
			flags |= AtomFlagFiniteExact
			// Convert hex uint64 to decimal digits for cross-base order-preserving MagKey (0x10 == 16!)
			magKey = magKeyFromUint64(l.numNeg, l.numU64)
		} else {
			flags |= AtomFlagNumericOverflow
			floatVal = float64(l.numU64)
			// Do not invent a decimal exponent for a hexadecimal prefix.
			if !l.numOverflow {
				magKey = magKeyFromUint64(l.numNeg, l.numU64)
			}
		}
	} else if l.numDotCount <= 1 {
		if !l.numHasDot && !l.numHasExp {
			magKey = BuildOrderPreservingMagKey(l.numNeg, l.numSigDigits, padTop14(l.numTop14, l.numTop14Count))
			if !l.numOverflow && l.numU64 <= math.MaxInt64 {
				if l.numNeg {
					intVal = -int64(l.numU64)
				} else {
					intVal = int64(l.numU64)
				}
				floatVal = float64(intVal)
				flags |= AtomFlagFiniteExact
			} else {
				flags |= AtomFlagNumericOverflow
				floatVal = float64(l.numSigDigits)
			}
		} else {
			// Decimal or scientific float approximation
			f := float64(l.numU64)
			if l.numHasDot && l.numFracDigits > 0 {
				f /= math.Pow10(int(minU16(l.numFracDigits, MaxFractionDigits)))
			}
			if l.numHasExp && l.numExpHasDigits {
				exp := int(l.numExpVal) * int(l.numExpSign)
				f *= math.Pow10(exp)
			}
			if l.numNeg {
				f = -f
			}
			floatVal = f
			if !l.numOverflow && l.numFracDigits <= MaxFractionDigits && l.numU64 < 1<<53 && (f != 0 || l.numU64 == 0) && !math.IsInf(f, 0) && !math.IsNaN(f) {
				flags |= AtomFlagFiniteExact
				if f == math.Trunc(f) && f >= math.MinInt64 && f < math.MaxInt64 {
					intVal = int64(f)
					if intVal < 0 {
						magKey = magKeyFromUint64(true, uint64(-intVal))
					} else {
						magKey = magKeyFromUint64(false, uint64(intVal))
					}
				} else {
					magKey = BuildOrderPreservingMagKey(l.numNeg, l.numSigDigits, padTop14(l.numTop14, l.numTop14Count))
				}
			} else {
				flags |= AtomFlagNumericOverflow
			}
		}
	}

	a := Atom{
		Kind:      kind,
		Roles:     RoleNumericValue,
		View:      l.view,
		Transform: l.tokTransform,
		Flags:     flags,
		RawStart:  l.tokRawStart,
		RawEnd:    l.tokRawEnd,
		ViewStart: l.tokViewStart,
		ViewEnd:   l.tokViewEnd,
		IntVal:    intVal,
		FloatBits: math.Float64bits(floatVal),
		MagKey:    magKey,
		DigitLen:  l.numDigits,
		ByteLen:   uint16(minU32(l.tokRawEnd-l.tokRawStart, 0xffff)),
		Scripts:   ScriptASCII,
		FieldID:   l.fieldID,
		ScopeID:   l.scopeID,
	}
	l.decimalWitness(&a)
	w.emitLaneAtom(l, a)
}

func padTop14(val uint64, count uint8) uint64 {
	for count > 0 && count < 14 {
		val *= 10
		count++
	}
	return val
}

func magKeyFromUint64(neg bool, v uint64) uint64 {
	if v == 0 {
		return BuildOrderPreservingMagKey(false, 0, 0)
	}
	var digits [20]uint8
	n := 0
	tmp := v
	for tmp > 0 {
		digits[n] = uint8(tmp % 10)
		tmp /= 10
		n++
	}
	var top14 uint64
	var cnt uint8
	for i := n - 1; i >= 0 && cnt < 14; i-- {
		top14 = top14*10 + uint64(digits[i])
		cnt++
	}
	return BuildOrderPreservingMagKey(neg, uint16(n), padTop14(top14, cnt))
}

func (l *laneLexer) beginIdent(pos, view uint32, sigil byte, xf TransformMask) {
	l.mode = lexIdent
	l.tokRawStart, l.tokViewStart = pos, view
	l.tokTransform = xf
	l.tokFlags, l.tokScripts = AtomFlagMappingExact, 0
	l.ident = identifierWords.StartFacts()
	l.inlineLen, l.sigil = 0, sigil
	if sigil != 0 {
		l.ident.RawHash = fnvStep(l.ident.RawHash, sigil)
		l.ident.FoldHash = fnvStep(l.ident.FoldHash, sigil)
	}
}

func (l *laneLexer) startIdent(firstRune rune, sigil byte, ev runeEvent, vStart, vEnd uint32) {
	l.beginIdent(ev.rawStart, vStart, sigil, ev.transform)
	l.tokRawEnd, l.tokViewEnd = ev.rawEnd, vEnd
	l.appendIdentRune(firstRune)
}

func (l *laneLexer) appendIdentRune(r rune) {
	if uint32(r) < utf8.RuneSelf {
		l.appendIdentASCII(byte(r))
		return
	}
	if l.tokFlags&AtomFlagNonASCII == 0 {
		l.comparison = l.ident.Match
	}
	sc := classifyScript(r)
	l.tokScripts |= sc
	l.tokFlags |= AtomFlagNonASCII
	if sc&(ScriptHanCJK|ScriptKanaHangul|ScriptArabicHeb) != 0 {
		l.tokFlags |= AtomFlagCJKOrIntlWord
	}
	l.ident.RawHash = fnvRune(l.ident.RawHash, r)
	var enc [4]byte
	n := utf8.EncodeRune(enc[:], r)
	for i := 0; i < n; i++ {
		if int(l.inlineLen) < MaxVerifySpanBytes {
			l.inlineBuf[l.inlineLen] = enc[i]
		}
		if l.inlineLen != ^uint16(0) {
			l.inlineLen++
		}
	}

	// Case + compatibility folding for FoldHash
	fr := r
	if folded, ok := foldCompatibilityRune(r); ok {
		fr = folded
		l.tokFlags |= AtomFlagFullwidthFolded
	}
	if fr >= 'A' && fr <= 'Z' {
		fr += 32
	}
	l.ident.FoldHash = fnvRune(l.ident.FoldHash, fr)
	l.ident.Match.Advance(fr)

	// Compare only the optional alternate spelling. Symbol identity
	// always uses the original bounded octets and hash above.
	hr := fr
	if hb, ok := foldHomoglyphASCII(r); ok {
		hr = rune(lowerASCII(hb))
	}
	l.comparison.Advance(hr)
}

func (l *laneLexer) appendIdentASCII(b byte) {
	fold := l.ident.PushASCII(b)
	if l.inlineLen < MaxVerifySpanBytes {
		l.inlineBuf[l.inlineLen] = b
	}
	if l.inlineLen != ^uint16(0) {
		l.inlineLen++
	}
	if l.tokFlags&AtomFlagNonASCII != 0 {
		l.comparison.Advance(rune(fold))
	}
}

func (l *laneLexer) mixedLetterScripts() bool {
	return l.ident.Shape&(ragel.LexemeUpper|ragel.LexemeLower) != 0 && l.tokScripts&(ScriptCyrillic|ScriptGreek) != 0
}

func (w *Workspace) tryContinueIdent(l *laneLexer, ev runeEvent, vStart, vEnd uint32) bool {
	if vStart != l.tokViewEnd {
		return false
	}
	if !isIdentContRune(ev.r) {
		return false
	}
	// An invisible separator inside an unfinished token is a joiner.
	// After a complete operator or projection it delimits the next
	// operand. Test the key already in the lexer, never the input again.
	if ev.transform&TransformControl != 0 && ev.rawStart > l.tokRawEnd && l.sigil == 0 {
		roles, _, _ := l.structuralWord()
		if roles&(RoleLogicalOp|RoleCmpOp|RoleArithOp|RoleSetConnector|RoleProjection|RoleSourceClause|RoleFilterClause) != 0 {
			return false
		}
	}
	// Do NOT merge CJK prose words with ASCII identifiers in the same Atom!
	// Separating CJK<->ASCII at script boundary gives clean BoundTypeChange + accurate word tokens.
	newSc := classifyScript(ev.r)
	hasCJK := l.tokScripts&(ScriptHanCJK|ScriptKanaHangul) != 0
	newCJK := newSc&(ScriptHanCJK|ScriptKanaHangul) != 0
	if hasCJK != newCJK {
		return false
	}

	l.tokRawEnd = ev.rawEnd
	l.tokViewEnd = vEnd
	l.tokTransform |= ev.transform
	l.appendIdentRune(ev.r)
	return true
}

func (w *Workspace) finishIdentAtom(l *laneLexer) {
	l.mode = lexIdle
	flags := l.tokFlags | AtomFlagComplete
	shape := l.ident.Shape
	if shape&ragel.LexemeUpper != 0 {
		flags |= AtomFlagHasUpper
	}
	if shape&ragel.LexemeLower != 0 {
		flags |= AtomFlagHasLower
	}
	if shape&(ragel.LexemeUpper|ragel.LexemeLower) != 0 {
		l.tokScripts |= ScriptASCII
	}
	joiner, digit := shape&ragel.LexemeUnderscore != 0, shape&ragel.LexemeDigit != 0
	if l.tokTransform != 0 {
		flags |= AtomFlagFromDecoded
	}
	if flags&AtomFlagHasUpper != 0 && flags&AtomFlagHasLower != 0 {
		flags |= AtomFlagMixedCase
	}
	// Detect homoglyph spoofing inside ONE identifier token (e.g. Latin + Cyrillic/Greek mixed!)
	mixedHomoglyph := l.mixedLetterScripts()
	if mixedHomoglyph {
		flags |= AtomFlagMixedScriptToken
	}

	kind := AtomIdentifier
	roles := RoleIdentifier
	var op OperatorCode

	// Check if this is an adjacent numeric unit suffix (e.g. 100px, 50ms, 32GB)
	if l.pendBound.KindMask&BoundNumIdent != 0 && l.sigil == 0 && !digit && l.ident.Match.Classes()&unitClass != 0 {
		kind = AtomNumericSuffix
	}

	if l.sigil == 0 && !joiner && flags&AtomFlagNonASCII == 0 {
		flags |= AtomFlagAlphaNumeric
	}
	if kwRoles, kwOp, ok := l.structuralWord(); ok && l.sigil == 0 {
		kind = AtomKeywordCandidate
		roles |= kwRoles
		op = kwOp
	}

	if kind == AtomIdentifier {
		switch {
		case l.sigil != 0:
			if l.sigil == '$' {
				roles |= RoleDollarSigil
			}
			kind = AtomVariableCandidate
			roles |= RoleVarSigil
		case mixedHomoglyph:
			kind = AtomMixedIdentifier
		case flags&AtomFlagCJKOrIntlWord != 0 && !joiner && !digit:
			kind = AtomWord
			roles |= RoleNaturalWord
		case joiner || digit:
			kind = AtomMixedIdentifier
		case !joiner && !digit && flags&AtomFlagHasUpper != 0 && flags&AtomFlagHasLower != 0:
			// PascalCase / camelCase candidate
			if l.inlineLen > 0 && l.inlineBuf[0] >= 'A' && l.inlineBuf[0] <= 'Z' && l.inlineLen > 2 {
				kind = AtomTypeNameCandidate
				roles |= RoleNaturalWord
			}
		case !joiner && !digit:
			// Pure alphabetic word holds BOTH Identifier and NaturalWord candidate roles until context resolves!
			roles |= RoleNaturalWord
		}
	}

	// Register/lookup in bounded collision-checked local symbol table
	symSlot, repeated, exactVerified := w.lookupOrBindSymbol(
		l.view, l.fieldID, l.scopeID, l.ident.RawHash, l.ident.FoldHash, l.inlineLen, l.inlineBuf[:minInt(int(l.inlineLen), MaxVerifySpanBytes)],
	)
	if repeated {
		flags |= AtomFlagRepeatedLocalSym
		if exactVerified {
			flags |= AtomFlagExactByteVerified
		}
	}

	w.emitLaneAtom(l, Atom{
		Kind:      kind,
		Op:        op,
		Roles:     roles,
		View:      l.view,
		Transform: l.tokTransform,
		Flags:     flags,
		RawStart:  l.tokRawStart,
		RawEnd:    l.tokRawEnd,
		ViewStart: l.tokViewStart,
		ViewEnd:   l.tokViewEnd,
		RawHash:   l.ident.RawHash,
		FoldHash:  l.ident.FoldHash,
		ByteLen:   l.inlineLen,
		Scripts:   l.tokScripts,
		FieldID:   l.fieldID,
		ScopeID:   l.scopeID,
		SymSlot:   symSlot,
	})
}

func (w *Workspace) flushInFlightToken(l *laneLexer, vPos, rawPos uint32) {
	if l.mode == lexFence {
		w.finishFence(l, rawPos, true)
	}
	switch l.mode {
	case lexPercentHex:
		w.flushPercentPrefix(l)
		w.flushInFlightToken(l, vPos, rawPos)
	case lexOperator:
		w.flushPendingOperator(l)
	case lexNumber:
		w.finishNumberAtom(l)
	case lexIdent:
		w.finishIdentAtom(l)
	case lexQuoteBuf:
		w.replayUnclosedQuoteBuf(l)
		w.flushInFlightToken(l, l.viewPos, rawPos)
	case lexQuoteLong:
		w.finishQuoteAtom(l, false)
	case lexBlockComment:
		// Unclosed /* at EOF/invalid boundary stays flagged as incomplete & ambiguous!
		l.pendBound.KindMask |= BoundTruncation
		l.mode = lexIdle
	case lexLineComment:
		l.mode = lexIdle
	}
	_ = vPos
	_ = rawPos
}

func minU32(a, b uint32) uint32 {
	if a < b {
		return a
	}
	return b
}

func minU16(a, b uint16) uint16 {
	if a < b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// feedASCIIFast scans printable non-trigger ASCII runs directly on Lane 0 when
// Lane 1 is inactive, rawUTF8 has no carry, and no per-rune input observers are
// attached. It preserves 100% bit-exact chunk-split determinism with FeedChunk.
func (w *Workspace) feedASCIIFast(chunk []byte, tokens *ragel.LexemeCursor) int {
	n := len(chunk)
	if maxB := w.cfg.Budget.MaxInputBytes; maxB > 0 {
		if w.rawPos >= maxB {
			return 0
		}
		if uint64(n) > uint64(maxB-w.rawPos) {
			n = int(maxB - w.rawPos)
		}
	}
	l := &w.lanes[0].lexer
	checkFork := w.derivedEnabled && !w.derivedForked
	plusTrigger := checkFork && (w.cfg.Mode == ModeQuery || w.cfg.Mode == ModeForm)

	i := 0
	for i < n {
		if (w.overflowOnly || w.cfg.StopOnOverflow) && w.Status.HasOverflow() {
			return i
		}
		b := chunk[i]
		if b < ' ' || b >= 0x7f || (checkFork && (b == '%' || b == '\\' || b == '&' || plusTrigger && b == '+')) {
			return i
		}

		switch l.mode {
		case lexIdent:
			if l.canAppendASCII() {
				if asciiIdentByte(b) {
					j := i + l.extendASCII(chunk[i:n], w.rawPos, nil, tokens)
					k := uint32(j - i)
					w.rawPos += k
					w.Ledger.BytesScanned += k
					w.Ledger.RunesDecoded += k
					w.eventsByte = 0
					l.viewPos += k
					l.tokViewEnd, l.tokRawEnd = l.viewPos, w.rawPos
					i = j
					continue
				}
				if b == ' ' {
					i += w.consumeSpaces(l, nil, chunk[i:n], tokens)
					continue
				}
			}

		case lexIdle:
			if b == ' ' {
				i += w.consumeSpaces(l, nil, chunk[i:n], tokens)
				continue
			}
			if (b|0x20) >= 'a' && (b|0x20) <= 'z' || b == '_' {
				pos0, v0 := w.rawPos, l.viewPos
				nWord := l.openLiteral(chunk[i:n], pos0, v0, tokens)
				k := uint32(nWord)
				w.rawPos = pos0 + k
				w.Ledger.BytesScanned += k
				w.Ledger.RunesDecoded += k
				w.eventsByte = 0
				i += nWord
				continue
			}
			if b >= '1' && b <= '9' {
				pos0, v0 := w.rawPos, l.viewPos
				acc, k := numberPrefix(chunk[i:n], pos0, tokens)
				j := i + k
				uk := uint32(k)
				l.mode = lexNumber
				l.tokRawStart = pos0
				l.tokRawEnd = pos0 + uk
				l.tokViewStart = v0
				l.tokViewEnd = v0 + uk
				l.tokTransform = 0
				l.tokFlags = AtomFlagMappingExact
				l.numNeg = false
				l.numExplicitSign = false
				l.numHex = false
				l.numHasDot = false
				l.numDotCount = 0
				if k <= 3 {
					l.numPart, l.numPartDigits, l.numTuple = uint16(acc), uint8(k), acc <= 255
				} else {
					l.numPart, l.numPartDigits, l.numTuple = 0, uint8(k), false
				}
				l.numHasExp = false
				l.numExpAwaitSign = false
				l.numExpHasDigits = false
				l.numLeadZero = false
				l.numOverflow = false
				l.numDigits = uint16(k)
				l.numFracDigits = 0
				l.numU64 = acc
				l.numExpSign = 1
				l.numExpVal = 0
				l.numSigDigits = uint16(k)
				l.numTop14 = acc
				l.numTop14Count = uint8(k)
				w.rawPos = pos0 + uk
				w.Ledger.BytesScanned += uk
				w.Ledger.RunesDecoded += uk
				w.eventsByte = 0
				l.viewPos = v0 + uk
				i = j
				continue
			}

		case lexQuoteBuf:
			if !l.quoteEsc {
				q := byte(l.quoteChar)
				remCap := maxQuoteLookahead - int(l.quoteBufLen)
				lim := minInt(n, i+remCap+1)
				j := i
				found := false
				for j < lim {
					c := chunk[j]
					if c == q {
						found = true
						break
					}
					if c < ' ' || c >= 0x7f || c == '\\' || (checkFork && (c == '%' || c == '&' || plusTrigger && c == '+')) {
						break
					}
					j++
				}
				if found {
					feedLit := l.quoteAfterValOp || l.quoteOpenVStart == 0
					for p := i; p < j; p++ {
						c := chunk[p]
						if l.inlineLen != ^uint16(0) {
							l.inlineLen++
						}
						l.rawHash = (l.rawHash ^ uint64(c)) * fnvPrime64
						l.foldHash = (l.foldHash ^ uint64(lowerASCII(c))) * fnvPrime64
						l.observeHexRune(rune(c))
						if feedLit {
							l.literal.feed(rune(c))
						}
						l.spelling.observe(rune(c), false, l.quoteChar)
						qn := l.quotedNameLen
						if qn == l.quoteBufLen && qn < MaxVerifySpanBytes && ((c|0x20 >= 'a' && c|0x20 <= 'z') || c == '_' || qn > 0 && c >= '0' && c <= '9') {
							l.inlineBuf[qn] = c
							l.quotedNameLen++
						} else {
							l.quotedNameLen = 0
						}
						l.quoteBufLen++
					}
					if l.inlineLen != ^uint16(0) {
						l.inlineLen++
					}
					l.rawHash = (l.rawHash ^ uint64(q)) * fnvPrime64
					l.foldHash = (l.foldHash ^ uint64(q)) * fnvPrime64
					l.spelling.observe(l.quoteChar, false, l.quoteChar)
					k := uint32(j - i + 1)
					w.rawPos += k
					w.Ledger.BytesScanned += k
					w.Ledger.RunesDecoded += k
					l.viewPos += k
					l.tokRawEnd = w.rawPos
					l.tokViewEnd = l.viewPos
					w.eventsByte = 0
					l.quoteBufLen = 0
					w.finishQuoteAtom(l, true)
					if w.eventsByte > w.Ledger.MaxEventsOnSingleByte {
						w.Ledger.MaxEventsOnSingleByte = w.eventsByte
					}
					i = j + 1
					continue
				}
			}

		case lexQuoteLong:
			if !l.quoteEsc {
				q := byte(l.quoteChar)
				if b != q && b != '\\' {
					feedLit := l.quoteAfterValOp
					j := i
					for j < n {
						c := chunk[j]
						if c < ' ' || c >= 0x7f || c == q || c == '\\' || (checkFork && (c == '%' || c == '&' || plusTrigger && c == '+')) {
							break
						}
						l.observeHexRune(rune(c))
						if feedLit {
							l.literal.feed(rune(c))
						}
						if l.inlineLen != ^uint16(0) {
							l.inlineLen++
						}
						l.rawHash = (l.rawHash ^ uint64(c)) * fnvPrime64
						l.foldHash = (l.foldHash ^ uint64(lowerASCII(c))) * fnvPrime64
						l.spelling.observe(rune(c), false, l.quoteChar)
						j++
					}
					k := uint32(j - i)
					w.rawPos += k
					w.Ledger.BytesScanned += k
					w.Ledger.RunesDecoded += k
					w.eventsByte = 0
					l.viewPos += k
					l.tokRawEnd = w.rawPos
					l.tokViewEnd = l.viewPos
					i = j
					continue
				}
			}

		case lexBlockComment:
			j := i
			for j < n {
				c := chunk[j]
				if c < ' ' || c >= 0x7f || (checkFork && (c == '%' || c == '\\' || c == '&' || plusTrigger && c == '+')) {
					break
				}
				if l.commentStar && c == '/' {
					j++
					l.pendBound.Flags |= BoundFlagComplete
					l.pendBound.Flags &^= BoundFlagAmbiguous
					l.mode = lexIdle
					break
				}
				l.commentStar = (c == '*')
				j++
			}
			if j > i {
				k := uint32(j - i)
				w.rawPos += k
				w.Ledger.BytesScanned += k
				w.Ledger.RunesDecoded += k
				w.eventsByte = 0
				l.viewPos += k
				l.pendBound.RawEnd = w.rawPos
				l.pendBound.ViewEnd = l.viewPos
				i = j
				continue
			}

		case lexLineComment:
			j := i + 1
			for j < n {
				c := chunk[j]
				if c < ' ' || c >= 0x7f || (checkFork && (c == '%' || c == '\\' || c == '&' || plusTrigger && c == '+')) {
					break
				}
				j++
			}
			k := uint32(j - i)
			w.rawPos += k
			w.Ledger.BytesScanned += k
			w.Ledger.RunesDecoded += k
			w.eventsByte = 0
			l.viewPos += k
			l.pendBound.RawEnd = w.rawPos
			l.pendBound.ViewEnd = l.viewPos
			i = j
			continue
		}

		i += w.feedLiteral(l, chunk[i:n], tokens, false)
	}
	return i
}

// feedDualASCIIFast scans printable non-special ASCII runs across both active
// lanes simultaneously when Derived is in passthrough-idle state and no input
// observers require per-rune feedInput callbacks.
func (w *Workspace) feedDualASCIIFast(chunk []byte, tokens *ragel.LexemeCursor, pctSpecial, bsSpecial, ampSpecial, plusSpecial bool) int {
	n := len(chunk)
	if maxB := w.cfg.Budget.MaxInputBytes; maxB > 0 {
		if w.rawPos >= maxB {
			return 0
		}
		if uint64(n) > uint64(maxB-w.rawPos) {
			n = int(maxB - w.rawPos)
		}
	}
	d := &w.derived.drv
	if d.maxBytes > 0 {
		if d.outBytes >= d.maxBytes {
			return 0
		}
		if uint64(n) > uint64(d.maxBytes-d.outBytes) {
			n = int(d.maxBytes - d.outBytes)
		}
	}
	raw, drv := &w.lanes[0].lexer, &w.lanes[1].lexer

	i := 0
	for i < n {
		if (w.overflowOnly || w.cfg.StopOnOverflow) && w.Status.HasOverflow() {
			return i
		}
		b := chunk[i]
		if pctSpecial && b == '%' || plusSpecial && b == '+' {
			k := w.feedFormUnit(raw, drv, chunk[i:n], tokens)
			if k == 0 {
				return i
			}
			i += k
			if w.effectiveOnly {
				return i
			}
			continue
		}
		if b < ' ' || b >= 0x7f || (bsSpecial && b == '\\') || (ampSpecial && b == '&') {
			return i
		}

		if raw.mode == lexIdent && drv.mode == lexIdent && raw.canAppendASCII() && drv.canAppendASCII() {
			if asciiIdentByte(b) {
				j := i + raw.extendASCII(chunk[i:n], w.rawPos, drv, tokens)
				k := uint32(j - i)
				w.rawPos += k
				d.outBytes += k
				w.Ledger.BytesScanned += k
				w.Ledger.RunesDecoded += k
				w.Ledger.DerivedBytesDecoded += k
				w.eventsByte = 0
				raw.viewPos += k
				raw.tokViewEnd, raw.tokRawEnd = raw.viewPos, w.rawPos
				drv.viewPos += k
				drv.tokViewEnd, drv.tokRawEnd = drv.viewPos, w.rawPos
				i = j
				continue
			}
			if b == ' ' {
				i += w.consumeSpaces(raw, drv, chunk[i:n], tokens)
				continue
			}
		} else if raw.mode == lexIdle && drv.mode == lexIdle {
			if b == ' ' {
				i += w.consumeSpaces(raw, drv, chunk[i:n], tokens)
				continue
			}
			if (b|0x20) >= 'a' && (b|0x20) <= 'z' || b == '_' {
				pos0, vRaw, vDrv := w.rawPos, raw.viewPos, drv.viewPos
				raw.beginIdent(pos0, vRaw, 0, 0)
				j := i + raw.extendASCII(chunk[i:n], w.rawPos, nil, tokens)
				k := uint32(j - i)
				raw.viewPos = vRaw + k
				raw.tokRawEnd = pos0 + k
				raw.tokViewEnd = vRaw + k

				drv.mode = lexIdent
				drv.tokRawStart, drv.tokRawEnd = pos0, pos0+k
				drv.tokViewStart, drv.tokViewEnd, drv.viewPos = vDrv, vDrv+k, vDrv+k
				drv.tokTransform, drv.tokFlags, drv.tokScripts = 0, raw.tokFlags, 0
				drv.ident, drv.inlineLen, drv.sigil = raw.ident, raw.inlineLen, 0
				m := minInt(int(k), MaxVerifySpanBytes)
				copy(drv.inlineBuf[:m], raw.inlineBuf[:m])

				w.rawPos = pos0 + k
				d.outBytes += k
				w.Ledger.BytesScanned += k
				w.Ledger.RunesDecoded += k
				w.Ledger.DerivedBytesDecoded += k
				w.eventsByte = 0
				i = j
				continue
			}
		}

		pos := w.rawPos
		w.rawPos = pos + 1
		d.outBytes++
		w.Ledger.BytesScanned++
		w.Ledger.RunesDecoded++
		w.Ledger.DerivedBytesDecoded++
		w.eventsByte = 0
		ev := runeEvent{r: rune(b), rawStart: pos, rawEnd: pos + 1, validUTF8: true}
		w.feedLaneRune(raw, ev)
		w.feedLaneRune(drv, ev)
		if w.eventsByte > w.Ledger.MaxEventsOnSingleByte {
			w.Ledger.MaxEventsOnSingleByte = w.eventsByte
		}
		i++
	}
	return i
}

// feedDerivedOnlyASCIIFast scans printable ASCII, '%HH' printable escapes, and '+' form spaces
// directly into lanes[1] when lanes[0] is inactive (e.g. DeclaredFieldOverflows or StopAfterRetained).
func (w *Workspace) feedDerivedOnlyASCIIFast(chunk []byte, tokens *ragel.LexemeCursor, pctSpecial, bsSpecial, ampSpecial, plusSpecial bool) int {
	n := len(chunk)
	if maxB := w.cfg.Budget.MaxInputBytes; maxB > 0 {
		if w.rawPos >= maxB {
			return 0
		}
		if uint64(n) > uint64(maxB-w.rawPos) {
			n = int(maxB - w.rawPos)
		}
	}
	d := &w.derived.drv
	if d.maxBytes > 0 {
		if d.outBytes >= d.maxBytes {
			return 0
		}
		if uint64(n) > uint64(d.maxBytes-d.outBytes) {
			n = int(d.maxBytes - d.outBytes)
		}
	}
	drv := &w.lanes[1].lexer

	i := 0
	for i < n {
		if (w.overflowOnly || w.cfg.StopOnOverflow) && w.Status.HasOverflow() {
			return i
		}
		b := chunk[i]
		if pctSpecial && b == '%' || plusSpecial && b == '+' {
			k := w.feedFormUnit(nil, drv, chunk[i:n], tokens)
			if k == 0 {
				return i
			}
			i += k
			continue
		}
		if b < ' ' || b >= 0x7f || (bsSpecial && b == '\\') || (ampSpecial && b == '&') {
			return i
		}
		if drv.mode == lexIdent && drv.canAppendASCII() && asciiIdentByte(b) {
			j := i + drv.extendASCII(chunk[i:n], w.rawPos, nil, tokens)
			k := uint32(j - i)
			w.rawPos += k
			d.outBytes += k
			w.Ledger.BytesScanned += k
			w.Ledger.DerivedBytesDecoded += k
			w.eventsByte = 0
			drv.viewPos += k
			drv.tokViewEnd, drv.tokRawEnd = drv.viewPos, w.rawPos
			i = j
			continue
		}
		i += w.feedLiteral(drv, chunk[i:n], tokens, true)
	}
	return i
}

// Precedence bucket bits for declaredFieldCannotOverflowASCII when no open
// brackets, tags, dots, or unary prefix operators (+, -, !, NOT) exist.
const (
	ovPrec5 uint16 = 1 << iota
	ovPrec10
	ovPrec15
	ovPrec16
	ovPrec20
	ovPrec22
	ovPrec25
	ovPrec40
	ovPrec45
	ovPrec50
	ovPrec60
	ovPrec70
)

func classifySafeDeclaredRune(r rune) (byte, bool) {
	if r == utf8.RuneError || isControlOrZeroWidth(r) {
		return 0, false
	}
	if folded, ok := foldCompatibilityRune(r); ok {
		if folded == '\n' || folded == '\r' || folded == '\t' || (folded >= ' ' && folded < 0x7f) {
			return byte(folded), true
		}
		return 0, false
	}
	if hg, ok := foldHomoglyphASCII(r); ok {
		return hg, true
	}
	if isCJKProsePunct(r) {
		return ' ', true
	}
	// All other valid non-control, non-compatibility Unicode codepoints (Latin-Ext,
	// Cyrillic, Greek, Arabic, CJK, Kana, Hangul, symbols/emoji) never map to
	// morpheme shift-reduce operators or delimiters.
	if (r >= 0x00A1 && r <= 0x00BF) || (r >= 0x2000 && r <= 0x2BFF) || (r >= 0x3000 && r <= 0x303F) {
		return ' ', true
	}
	return 'a', true
}

func nextDeclaredASCIIByte(field []byte, i int, mode InputMode) (b byte, next int, ok bool) {
	c := field[i]
	if c >= 0x80 {
		r, sz := utf8.DecodeRune(field[i:])
		if sz > 1 {
			if out, safe := classifySafeDeclaredRune(r); safe {
				return out, i + sz, true
			}
		}
		return 0, 0, false
	}
	if c == 0x7f || (c < ' ' && c != '\t' && c != '\n' && c != '\r') {
		return 0, 0, false
	}
	if mode == ModeQuery || mode == ModeForm {
		if c == '+' {
			return ' ', i + 1, true
		}
		if c == '%' {
			if i+2 >= len(field) {
				return 0, 0, false
			}
			h0, h1 := hexVal(field[i+1]), hexVal(field[i+2])
			if h0 < 0 || h1 < 0 {
				return 0, 0, false
			}
			d := byte(h0<<4 | h1)
			if d >= 0xC2 && d <= 0xF4 {
				need := 2
				if d >= 0xF0 {
					need = 4
				} else if d >= 0xE0 {
					need = 3
				}
				if i+3*need <= len(field) {
					var ubuf [4]byte
					ubuf[0] = d
					uok := true
					for k := 1; k < need; k++ {
						off := i + 3*k
						if field[off] != '%' {
							uok = false
							break
						}
						hk0, hk1 := hexVal(field[off+1]), hexVal(field[off+2])
						if hk0 < 0 || hk1 < 0 {
							uok = false
							break
						}
						ubuf[k] = byte(hk0<<4 | hk1)
					}
					if uok {
						r, sz := utf8.DecodeRune(ubuf[:need])
						if sz == need {
							if out, safe := classifySafeDeclaredRune(r); safe && out != '%' {
								return out, i + 3*need, true
							}
						}
					}
				}
			}
			if d == '%' || d >= 0x7f || (d < ' ' && d != '\t' && d != '\n' && d != '\r') {
				return 0, 0, false
			}
			return d, i + 3, true
		}
		return c, i + 1, true
	}
	if mode == ModeJSON && c == '\\' {
		if i+1 >= len(field) {
			return 0, 0, false
		}
		switch field[i+1] {
		case 'n':
			return '\n', i + 2, true
		case 'r':
			return '\r', i + 2, true
		case 't':
			return '\t', i + 2, true
		case '"', '\'', '\\', '/':
			return field[i+1], i + 2, true
		case 'u':
			if i+5 < len(field) {
				u0, u1 := hexVal(field[i+2]), hexVal(field[i+3])
				u2, u3 := hexVal(field[i+4]), hexVal(field[i+5])
				if u0 >= 0 && u1 >= 0 && u2 >= 0 && u3 >= 0 {
					r := rune(u0)<<12 | rune(u1)<<8 | rune(u2)<<4 | rune(u3)
					if r >= ' ' && r < 0x7f && r != '\\' {
						return byte(r), i + 6, true
					}
					if r >= 0x80 && (r < 0xD800 || r > 0xDFFF) {
						if out, safe := classifySafeDeclaredRune(r); safe && out != '\\' {
							return out, i + 6, true
						}
					}
				}
			}
			return 0, 0, false
		default:
			return 0, 0, false
		}
	}
	return c, i + 1, true
}

// DeclaredFieldCannotOverflowASCII proves that a declared field fits the
// default limits. A failed proof still requires the existing budget reducer.
func DeclaredFieldCannotOverflowASCII(field []byte, mode InputMode) bool {
	return declaredFieldCannotOverflowASCII(field, mode)
}

func declaredFieldCannotOverflowASCII(field []byte, mode InputMode) bool {
	return (*IdentifierField)(nil).ProveLimits(field, mode, nil)
}

// ProveLimits accepts the complete original field statistics from the
// current scan. Standalone callers without a track may pass nil.
func (f *IdentifierField) ProveLimits(field []byte, mode InputMode, st *ragel.StreamStats) bool {
	n := len(field)
	if n < 16 {
		return true
	}
	if n > 32760 {
		return false
	}
	singleStream := literalTrack(field, mode, st)
	var cursor ragel.LexemeCursor
	if singleStream && f != nil && f.field.HasSpans() {
		cursor = f.field.Cursor(field, 0)
	}
	if !singleStream && n > 16384 {
		return false
	}

	stackers := 0
	openOrUnary := false
	prevWasOperand := false
	afterValOp := false
	var precMask uint16

	scopeClean := true
	delimDepth := 0
	var scopeStack [7]uint32
	packScope := func(st int, ou bool, pm uint16) uint32 {
		v := uint32(st&0xff) | (uint32(pm) << 16)
		if ou {
			v |= 1 << 8
		}
		return v
	}
	unpackScope := func(v uint32) (int, bool, uint16) {
		return int(v & 0xff), (v & (1 << 8)) != 0, uint16(v >> 16)
	}

	for i := 0; i < n; {
		b, nextI, ok := nextDeclaredASCIIByte(field, i, mode)
		if !ok {
			return false
		}
		if b == '"' || b == '\'' {
			q := b
			closedNext := -1
			steps := 0
			for k := nextI; k < n && (afterValOp || steps < 47); {
				ck, nextK, okK := nextDeclaredASCIIByte(field, k, mode)
				if !okK {
					return false
				}
				if ck == q {
					closedNext = nextK
					break
				}
				if (ck < ' ' && ck != '\t' && ck != '\n' && ck != '\r') || ck >= 0x7f || ck == '\\' {
					break
				}
				k = nextK
				steps++
			}
			afterValOp = false
			if closedNext >= 0 {
				prevWasOperand = true
				i = closedNext
				continue
			}
			scopeClean = false
			prevWasOperand = false
			i = nextI
			continue
		}
		if (b|0x20) >= 'a' && (b|0x20) <= 'z' || b == '_' {
			var word ragel.LexemeFacts
			j := i + cursor.Word(&word, i, i, n-i)
			match := word.Match
			if j == i {
				match = identifierWords.StartFacts().Match
				match.Advance(rune(b))
				j = nextI
			}
			for j < n {
				c, nextJ, okC := nextDeclaredASCIIByte(field, j, mode)
				if !okC {
					return false
				}
				if !asciiIdentByte(c) {
					if c == '-' && nextJ < n {
						nc, _, okN := nextDeclaredASCIIByte(field, nextJ, mode)
						if okN && ((nc|0x20) >= 'a' && (nc|0x20) <= 'z' || nc == '_') {
							// A hyphenated name is a single operand, never a keyword.
							match = ragel.LexemeMatch{}
							j = nextJ
							continue
						}
					}
					break
				}
				match.Advance(rune(c))
				j = nextJ
			}
			spec := structuralClass(match.Classes())
			if spec != nil && (spec.precedence != 0 || spec.op == OpNot) {
				stackers++
				precMask |= spec.precedence
				openOrUnary = openOrUnary || spec.op == OpNot || !prevWasOperand
				prevWasOperand = false
				maxSt := 7 - delimDepth
				if stackers > maxSt && (openOrUnary || bits.OnesCount16(precMask) > maxSt-1) {
					return false
				}
			} else {
				prevWasOperand = true
			}
			afterValOp = false
			i = j
			continue
		}
		if b >= '0' && b <= '9' {
			j := nextI
			if b == '0' && j < n {
				c, nextJ, okC := nextDeclaredASCIIByte(field, j, mode)
				if !okC {
					return false
				}
				if c == 'x' || c == 'X' {
					j = nextJ
					for j < n {
						hc, nextH, okH := nextDeclaredASCIIByte(field, j, mode)
						if !okH {
							return false
						}
						if hexVal(hc) < 0 {
							break
						}
						j = nextH
					}
					prevWasOperand = true
					afterValOp = false
					i = j
					continue
				}
			}
			for j < n {
				c, nextJ, okC := nextDeclaredASCIIByte(field, j, mode)
				if !okC {
					return false
				}
				if c < '0' || c > '9' {
					break
				}
				j = nextJ
			}
			if j < n {
				c, nextJ, okC := nextDeclaredASCIIByte(field, j, mode)
				if !okC {
					return false
				}
				if c == 'e' || c == 'E' {
					j = nextJ
					for j < n {
						dc, nextD, okD := nextDeclaredASCIIByte(field, j, mode)
						if !okD {
							return false
						}
						if dc < '0' || dc > '9' {
							break
						}
						j = nextD
					}
				}
			}
			prevWasOperand = true
			afterValOp = false
			i = j
			continue
		}

		if scopeClean {
			switch b {
			case '#':
				scopeClean = false
			case '-':
				if nextI < n && field[nextI] == '-' {
					scopeClean = false
				}
			case '/':
				if nextI < n && (field[nextI] == '*' || field[nextI] == '/') {
					scopeClean = false
				}
			case '<':
				if !(prevWasOperand && nextI < n && (field[nextI] == ' ' || field[nextI] == '=' || (field[nextI] >= '0' && field[nextI] <= '9'))) {
					scopeClean = false
				}
			case '(', '[', '{':
				if delimDepth >= len(scopeStack) {
					return false
				}
				scopeStack[delimDepth] = packScope(stackers, openOrUnary, precMask)
				delimDepth++
				stackers, openOrUnary, precMask, prevWasOperand = 0, false, 0, false
				afterValOp = true
				i = nextI
				continue
			case ')', ']', '}':
				if delimDepth > 0 {
					delimDepth--
					stackers, openOrUnary, precMask = unpackScope(scopeStack[delimDepth])
					prevWasOperand = true
				} else {
					scopeClean = false
					prevWasOperand = false
				}
				afterValOp = false
				i = nextI
				continue
			case ',':
				stackers, openOrUnary, precMask, prevWasOperand = 0, false, 0, false
				afterValOp = true
				i = nextI
				continue
			case ';':
				if delimDepth == 0 {
					stackers, openOrUnary, precMask, prevWasOperand = 0, false, 0, false
				} else {
					prevWasOperand = false
				}
				afterValOp = false
				i = nextI
				continue
			}
		}

		switch b {
		case ' ', '\t', '\n', '\r':
			i = nextI
			continue
		case '(', '[', '{':
			stackers++
			openOrUnary = true
			prevWasOperand = false
			afterValOp = true
		case '!':
			stackers++
			if prevWasOperand && singleStream && nextI < n && field[nextI] == '=' {
				nextI++
				precMask |= ovPrec40
				afterValOp = true
			} else {
				openOrUnary = true
				afterValOp = false
			}
			prevWasOperand = false
		case '.':
			stackers++
			if prevWasOperand {
				precMask |= ovPrec70
			} else {
				openOrUnary = true
			}
			prevWasOperand = false
			afterValOp = false
		case '+', '-':
			stackers++
			afterValOp = false
			if prevWasOperand && !(singleStream && b == '-' && nextI < n && field[nextI] == '-') {
				if singleStream && b == '-' && nextI < n && field[nextI] == '>' {
					nextI++
					precMask |= ovPrec70
				} else {
					precMask |= ovPrec50
					afterValOp = b == '+'
				}
			} else {
				openOrUnary = true
			}
			prevWasOperand = false
		case '<':
			stackers++
			afterValOp = false
			if prevWasOperand && singleStream && nextI < n && (field[nextI] == ' ' || field[nextI] == '=' || field[nextI] == '>' || field[nextI] == '<' || (field[nextI] >= '0' && field[nextI] <= '9')) {
				if field[nextI] == '=' || field[nextI] == '>' {
					nextI++
					precMask |= ovPrec40
				} else if field[nextI] == '<' {
					nextI++
					precMask |= ovPrec45
				} else {
					precMask |= ovPrec40
				}
			} else {
				openOrUnary = true
			}
			prevWasOperand = false
		case '*', '/', '%':
			stackers++
			if !prevWasOperand {
				openOrUnary = true
			}
			precMask |= ovPrec60
			prevWasOperand = false
			afterValOp = false
		case '=':
			stackers++
			isFatArrow := false
			if singleStream && nextI < n && (field[nextI] == '=' || field[nextI] == '>') {
				isFatArrow = field[nextI] == '>'
				nextI++
			}
			if !prevWasOperand {
				openOrUnary = true
			}
			precMask |= ovPrec40
			prevWasOperand = false
			afterValOp = !isFatArrow
		case '>':
			stackers++
			if singleStream && nextI < n && (field[nextI] == '=' || field[nextI] == '>') {
				nextI++
			}
			if !prevWasOperand {
				openOrUnary = true
			}
			precMask |= ovPrec40 | ovPrec45
			prevWasOperand = false
			afterValOp = false
		case '^':
			stackers++
			if !prevWasOperand {
				openOrUnary = true
			}
			precMask |= ovPrec22
			prevWasOperand = false
			afterValOp = false
		case '&':
			stackers++
			if singleStream && nextI < n && field[nextI] == '&' {
				nextI++
			}
			if !prevWasOperand {
				openOrUnary = true
			}
			precMask |= ovPrec5 | ovPrec25
			prevWasOperand = false
			afterValOp = false
		case '|':
			stackers++
			isConcat := false
			if singleStream && nextI < n && field[nextI] == '|' {
				isConcat = true
				nextI++
			}
			if !prevWasOperand {
				openOrUnary = true
			}
			precMask |= ovPrec10 | ovPrec20 | ovPrec50
			prevWasOperand = false
			afterValOp = isConcat
		case ':':
			stackers++
			isDoubleColon := false
			if singleStream && nextI < n && (field[nextI] == ':' || field[nextI] == '=') {
				isDoubleColon = field[nextI] == ':'
				nextI++
			}
			if !prevWasOperand {
				openOrUnary = true
			}
			precMask |= ovPrec15 | ovPrec70
			prevWasOperand = false
			afterValOp = !isDoubleColon
		default:
			prevWasOperand = false
			afterValOp = b == ','
			i = nextI
			continue
		}
		maxSt := 7 - delimDepth
		if !scopeClean && delimDepth > 0 {
			// Conservatively fold all unpopped outer scopes back into stackers.
			for d := 0; d < delimDepth; d++ {
				ost, oou, opm := unpackScope(scopeStack[d])
				stackers += ost + 1
				openOrUnary = openOrUnary || oou || true
				precMask |= opm
			}
			delimDepth = 0
			maxSt = 7
		}
		if stackers > maxSt && (openOrUnary || bits.OnesCount16(precMask) > maxSt-1) {
			return false
		}
		i = nextI
	}
	return true
}
