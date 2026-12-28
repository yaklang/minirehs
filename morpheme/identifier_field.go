package morpheme

import "github.com/yaklang/minirehs/ragel"

// The number lexer retains this many leading significant digits.
const topDigits = 14

// IdentifierField binds both consumers to a plan with the structural
// dictionary in its reserved low bits. A bare classifier cannot supply
// token roles. The first consumer may omit any interval.
type IdentifierField struct{ field ragel.LexemeField }

// BeginField borrows a single immutable raw input. runs must describe that
// exact view, or be zero. Reusing buf ends the lifetime of earlier cursors.
func (p *IdentifierPlan) BeginField(raw []byte, base int, runs ragel.RunIndex, buf *ragel.LexemeBuffer, work *ragel.LexemeWork) IdentifierField {
	return IdentifierField{field: p.projection.Begin(raw, base, runs, buf, work)}
}

// BeginNormalized binds an existing normalized track without treating its
// logical spelling as the original. Consumers still see original offsets.
func (p *IdentifierPlan) BeginNormalized(raw []byte, sc *ragel.Scratch, buf *ragel.LexemeBuffer, work *ragel.LexemeWork) (IdentifierField, bool) {
	field, ok := p.projection.BeginNormalized(raw, 0, sc, buf, work)
	if ok {
		field.BindFormUnits()
	}
	return IdentifierField{field: field}, ok
}

// BeginOutput binds an IdentifierField to an active RegionOutput's raw or
// normalized spelling without exposing byte slices outside minirehs.
func (p *IdentifierPlan) BeginOutput(out ragel.RegionOutput, useNormalized bool, buf *ragel.LexemeBuffer, work *ragel.LexemeWork) (IdentifierField, bool) {
	if p == nil {
		return IdentifierField{}, false
	}
	field, ok := p.projection.BeginOutput(out, useNormalized, buf, work)
	if !ok {
		return IdentifierField{}, false
	}
	if useNormalized {
		field.BindFormUnits()
	}
	return IdentifierField{field: field}, true
}

// ActivateOutput runs IdentifierPlan activation over an active RegionOutput.
func (p *IdentifierPlan) ActivateOutput(out ragel.RegionOutput, useNormalized bool, jsonKeys *ragel.JSONKeyPlan, quotedJSONKeys bool, actPlan *ragel.ActivationPlan, symbolPlan *ragel.SymbolPlan, hits *[]ragel.ActivationHit) (uint32, bool) {
	if p == nil || actPlan == nil {
		return 0, false
	}
	field, ok := p.BeginOutput(out, useNormalized, nil, nil)
	if !ok {
		return 0, false
	}
	if jsonKeys != nil {
		field.RequestJSONKeys(jsonKeys, quotedJSONKeys)
	}
	return field.Activate(actPlan, symbolPlan, hits)
}

func (f *IdentifierField) Symbols(p *ragel.SymbolPlan) ragel.LexemeSymbols { return f.field.Symbols(p) }

func (f *IdentifierField) StartSymbolWord(at int) ragel.SymbolWord {
	return f.field.StartSymbolWord(at)
}

func (f *IdentifierField) Word(at int) (int, uint64, uint32) { return f.field.Word(at) }
func (f *IdentifierField) Horizontal(at int) int             { return f.field.Horizontal(at) }
func (f *IdentifierField) Decimal(at int) int                { return f.field.Decimal(at) }

// FeedProjected has the same physical chunk contract as FeedChunk. Only
// complete, matching raw spans inside this chunk can advance a lane. No
// source, projection or cursor is retained in the workspace.
func (w *Workspace) FeedProjected(chunk []byte, f *IdentifierField) {
	w.feedField(chunk, f, ragel.FormSpelling{})
}

// An attached single layer is only meaningful in the whole-field
// declared form/query path. The ordinary byte decoder is authoritative
// for independent hypotheses, incomplete inputs and nonprintable data.
func (w *Workspace) feedField(chunk []byte, f *IdentifierField, form ragel.FormSpelling) {
	var c ragel.LexemeCursor
	words := f != nil && f.field.HasSpans() && len(chunk) > 0
	if words {
		c = f.field.Cursor(chunk, int(w.rawPos))
	}
	var attached bool
	if form.Valid() && w.rawPos == 0 && w.cfg.DeclaredOnly &&
		(w.cfg.Mode == ModeForm || w.cfg.Mode == ModeQuery) {
		c, attached = c.WithForm(chunk, form)
	}
	if attached || words {
		w.feedChunk(chunk, &c)
		return
	}
	w.feedChunk(chunk, nil)
}

func (l *laneLexer) comparisonKey() *ragel.LexemeMatch {
	if l.tokFlags&AtomFlagNonASCII != 0 {
		return &l.comparison
	}
	return nil
}

// plainPrefix proves a one-to-one literal identifier prefix, including
// bytes consumed by the previous operator/lookahead transition. Equality
// of hash hints is deliberately insufficient here.
func (l *laneLexer) plainPrefix(at uint32) bool {
	return l.sigil == 0 && l.tokTransform == 0 && l.tokFlags == AtomFlagMappingExact &&
		l.tokRawStart <= at && uint32(l.inlineLen) == at-l.tokRawStart &&
		l.viewPos-l.tokViewStart == at-l.tokRawStart
}

func (l *laneLexer) retainASCII(b []byte) {
	if l.inlineLen < MaxVerifySpanBytes {
		copy(l.inlineBuf[l.inlineLen:], b)
	}
	l.inlineLen = uint16(min(int(l.inlineLen)+len(b), int(^uint16(0))))
}

// extendASCII joins the first-field projection with the active lane(s).
// An unchanged prefix can share the entire continuation. Distinct prefixes
// see the same literal bytes once and keep independent classifier state.
func (l *laneLexer) extendASCII(b []byte, at uint32, other *laneLexer, c *ragel.LexemeCursor) int {
	same := other != nil && l.tokRawStart == other.tokRawStart && l.plainPrefix(at) && other.plainPrefix(at)
	var n int
	if c != nil && (other == nil || same) && l.plainPrefix(at) {
		n = c.Word(&l.ident, int(l.tokRawStart), int(at), len(b))
	}
	if n == 0 {
		if other != nil && !same {
			n = l.ident.ExtendParallel(b, &other.ident, l.comparisonKey(), other.comparisonKey())
		} else if alt := l.comparisonKey(); alt != nil {
			n = l.ident.ExtendParallel(b, nil, alt, nil)
		} else {
			n = l.ident.Extend(b)
		}
	}
	l.retainASCII(b[:n])
	if other != nil {
		if same {
			other.ident = l.ident
		}
		other.retainASCII(b[:n])
	}
	return n
}

func spaceRun(b []byte, at uint32, c *ragel.LexemeCursor) int {
	if c != nil {
		if n := c.Spaces(int(at), len(b)); n != 0 {
			return n
		}
	}
	return ragel.SpacePrefix(b)
}

func numberPrefix(b []byte, at uint32, c *ragel.LexemeCursor) (uint64, int) {
	if c != nil {
		if v, n := c.Decimal(int(at), len(b)); n != 0 {
			return v, n
		}
	}
	return ragel.DecimalPrefix(b, topDigits)
}

// A literalRun is local to a single aligned lane; no replay token carries it.
type literalRun struct {
	b      []byte
	tokens *ragel.LexemeCursor
	extra  int
}

func (l *laneLexer) openLiteral(b []byte, at, view uint32, words *ragel.LexemeCursor) int {
	l.beginIdent(at, view, 0, 0)
	l.viewPos = view
	n := l.extendASCII(b, at, nil, words)
	l.viewPos += uint32(n)
	l.tokRawEnd, l.tokViewEnd = at+uint32(n), l.viewPos
	return n
}

// A space run commits any aligned identifiers before advancing the gap.
// The raw and derived lanes keep their own independent view positions.
func (w *Workspace) consumeSpaces(raw, derived *laneLexer, b []byte, c *ragel.LexemeCursor) int {
	if raw.mode == lexIdent {
		w.eventsByte = 0
		w.finishIdentAtom(raw)
		if derived != nil {
			w.finishIdentAtom(derived)
		}
		if w.eventsByte > w.Ledger.MaxEventsOnSingleByte {
			w.Ledger.MaxEventsOnSingleByte = w.eventsByte
		}
	}
	k := uint32(spaceRun(b, w.rawPos, c))
	raw.advanceSpaces(w.rawPos, k)
	if derived != nil {
		derived.advanceSpaces(w.rawPos, k)
		w.derived.drv.outBytes += k
		w.Ledger.DerivedBytesDecoded += k
	}
	w.rawPos += k
	w.Ledger.BytesScanned += k
	w.Ledger.RunesDecoded += k
	w.eventsByte = 0
	return int(k)
}

func (l *laneLexer) advanceSpaces(pos, k uint32) {
	bound := &l.pendBound
	if bound.KindMask == 0 && bound.RawStart == bound.RawEnd {
		bound.RawStart = pos
		bound.ViewStart = l.viewPos
	}
	if k > 1 || bound.KindMask&BoundWhitespace != 0 {
		bound.KindMask |= BoundWhitespaceRun
	}
	bound.KindMask |= BoundWhitespace
	bound.Flags |= BoundFlagExplicit
	bound.RawEnd = max(bound.RawEnd, pos+k)
	l.viewPos += k
	bound.ViewEnd = l.viewPos
}

// literalTrack uses the raw mask, never the normalized alphabet. The
// standalone API has no upstream byte facts, so it checks the source.
func literalTrack(field []byte, mode InputMode, st *ragel.StreamStats) bool {
	var first, second byte
	switch mode {
	case ModeQuery, ModeForm:
		first, second = '%', '+'
	case ModeJSON:
		first, second = '\\', '\\'
	default:
		return true
	}
	if st != nil && st.BytesTotal == len(field) && st.RawByteMask != [4]uint64{} {
		m := &st.RawByteMask
		return m[first>>6]&(uint64(1)<<(first&63)) == 0 && m[second>>6]&(uint64(1)<<(second&63)) == 0
	}
	for _, c := range field {
		if c == first || c == second {
			return false
		}
	}
	return true
}

// feedLiteral admits a raw interval on one lane only after its decoder
// has established passthrough and capped b to both budgets. Any events
// caused by the lookahead still belong to the first byte.
func (w *Workspace) feedLiteral(l *laneLexer, b []byte, tokens *ragel.LexemeCursor, derived bool) int {
	pos := w.rawPos
	w.rawPos++
	w.Ledger.BytesScanned++
	if derived {
		w.derived.drv.outBytes++
		w.Ledger.DerivedBytesDecoded++
	} else {
		w.Ledger.RunesDecoded++
	}
	w.eventsByte = 0
	run := literalRun{b: b, tokens: tokens}
	w.feedLaneInput(l, runeEvent{r: rune(b[0]), rawStart: pos, rawEnd: pos + 1, validUTF8: true}, &run)
	if w.eventsByte > w.Ledger.MaxEventsOnSingleByte {
		w.Ledger.MaxEventsOnSingleByte = w.eventsByte
	}
	if run.extra > 0 {
		k := uint32(run.extra)
		w.rawPos += k
		w.Ledger.BytesScanned += k
		if derived {
			w.derived.drv.outBytes += k
			w.Ledger.DerivedBytesDecoded += k
		} else {
			w.Ledger.RunesDecoded += k
		}
		w.eventsByte = 0
	}
	return 1 + run.extra
}
