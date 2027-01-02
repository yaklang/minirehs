package morpheme

// MaxLayoutBytes bounds the optional single-byte layout index.
const MaxLayoutBytes = (1 << 8) - 1

// FieldLayout binds exact short spellings, adjacency and line breaks to
// the existing atoms of a whole record. It borrows the workspace until
// Reset. A match on a term cannot stand in for the surrounding grammar.
type FieldLayout struct {
	atoms []Atom
	view  *fieldLayout
}

// Per-position summaries use one-based offsets. A query about a gap
// or the interior of a literal never walks the input a second time.
type fieldLayout struct {
	text, ink, mark, line, blank [MaxLayoutBytes + 1]byte
	pos                          uint32
	n, escapedAngles             uint8
	cr, invalid                  bool
}

// ObserveLayout requests a short ASCII record on the declared view.
// Longer records still run through the normal reducers without this proof.
func (w *Workspace) ObserveLayout() {
	if w.finished || w.rawPos != 0 || w.curFieldID != 0 || w.cfg.HypothesisDecode ||
		!w.cfg.DeclaredOnly && w.cfg.Mode != ModePayload {
		return
	}
	w.observeLayout = true
	w.layout = fieldLayout{}
}

func (r *fieldLayout) observe(l *laneLexer, ev runeEvent) {
	if r.invalid {
		return
	}
	const allowed = TransformURLPercent | TransformFormPlus | TransformJSONEscape
	c := ev.r
	if !ev.validUTF8 || l.fieldID != 0 || ev.rawStart != r.pos || ev.rawEnd <= ev.rawStart || ev.transform & ^allowed != 0 ||
		r.cr && c != '\n' || (c < ' ' && c != '\r' && c != '\n' && c != '\t') || c > '~' || int(r.n)+1 >= len(r.ink) {
		r.invalid = true
		return
	}
	i := r.n
	r.n++
	r.text[i] = byte(c)
	if ev.transform == TransformJSONEscape && (c == '<' || c == '>') && ev.rawEnd-ev.rawStart == 6 {
		r.escapedAngles++
	}
	r.pos, r.cr = ev.rawEnd, c == '\r'
	r.ink[i+1], r.mark[i+1], r.line[i+1] = r.ink[i], r.mark[i], r.line[i]
	r.blank[i+1] = r.blank[i]
	if c > ' ' {
		r.ink[i+1] = i + 1
	} else {
		r.blank[i+1] = i + 1
	}
	if !isASCIIAlpha(c) && !isASCIIDigit(c) && c != '_' {
		r.mark[i+1] = i + 1
	}
	if c == '\n' {
		r.line[i+1] = i + 1
	}
}

func (r *fieldLayout) observeIdentASCII(span []byte, fieldID uint16, rawStart uint32) {
	if r.invalid || len(span) == 0 {
		return
	}
	if fieldID != 0 || rawStart != r.pos || r.cr || int(r.n)+len(span) >= len(r.ink) {
		r.invalid = true
		return
	}
	// The compiled identifier alphabet excludes punctuation, whitespace
	// and line breaks. Only position summaries vary inside this span.
	first, end := int(r.n), int(r.n)+len(span)
	copy(r.text[first:end], span)
	for i := first + 1; i <= end; i++ {
		r.ink[i] = byte(i)
		r.blank[i], r.line[i], r.mark[i] = r.blank[first], r.line[first], r.mark[first]
	}
	r.n = uint8(end)
	r.pos = rawStart + uint32(len(span))
	r.cr = false
}

// CompleteLayout rejects a prefix, a second field, hidden separators,
// lost atoms, malformed CRLF and transformations outside the enclosure.
func (w *Workspace) CompleteLayout() FieldLayout {
	return w.checkedLayout(false)
}

// Only a production which proves its own enclosing delimiters may use
// an explicit quote terminal at the edge of the bounded quote window.
func (w *Workspace) checkedLayout(explicitQuotes bool) FieldLayout {
	r := &w.layout
	if !w.observeLayout || !w.finished || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 ||
		r.invalid || r.cr || r.pos != w.rawPos || w.curFieldID > 1 || w.curFieldID == 1 && w.lanes[0].sealedEnd != w.rawPos {
		return FieldLayout{}
	}
	ln := &w.lanes[0]
	if w.cfg.DeclaredOnly && w.DerivedChanged() {
		if !w.DeclaredTransportOnly() {
			return FieldLayout{}
		}
		ln = &w.lanes[1]
	}
	if ln.fences.seen || ln.totalAtoms == 0 || ln.totalAtoms != uint32(ln.retainedAtomN) {
		return FieldLayout{}
	}
	terms := ln.retainedAtoms[:ln.retainedAtomN]
	var end uint32
	for i := range terms {
		t := &terms[i]
		if t.FieldID != 0 || t.ViewStart < end || t.ViewStart >= t.ViewEnd || t.ViewEnd > uint32(r.n) ||
			uint32(r.ink[t.ViewStart]) > end || t.Flags&(AtomFlagComplete|AtomFlagContainsEscape) != AtomFlagComplete ||
			t.Flags&AtomFlagUnclosedQuote != 0 && !(explicitQuotes && t.Kind == AtomQuote && t.ViewEnd == t.ViewStart+1) {
			return FieldLayout{}
		}
		end = t.ViewEnd
	}
	if uint32(r.ink[r.n]) > end {
		return FieldLayout{}
	}
	return FieldLayout{terms, r}
}

func (r FieldLayout) Len() int { return len(r.atoms) }

// EscapedAngles counts angle delimiters supplied as JSON Unicode units.
func (r FieldLayout) EscapedAngles() int {
	if r.view == nil {
		return 0
	}
	return int(r.view.escapedAngles)
}

// Tight excludes leading and trailing whitespace around a record.
func (r FieldLayout) Tight() bool {
	return len(r.atoms) > 0 && r.atoms[0].ViewStart == 0 && r.atoms[len(r.atoms)-1].ViewEnd == uint32(r.view.n)
}
func (r FieldLayout) Joined(i int) bool {
	return i > 0 && i < len(r.atoms) && r.atoms[i-1].ViewEnd == r.atoms[i].ViewStart
}
func (r FieldLayout) NewLine(i int) bool {
	return i > 0 && i < len(r.atoms) && uint32(r.view.line[r.atoms[i].ViewStart]) > r.atoms[i-1].ViewEnd
}
func (r FieldLayout) Is(i int, spelling string) bool {
	if uint(i) >= uint(len(r.atoms)) {
		return false
	}
	a := &r.atoms[i]
	return string(r.view.text[a.ViewStart:a.ViewEnd]) == spelling
}
func (r FieldLayout) Word(i int) bool {
	if uint(i) >= uint(len(r.atoms)) {
		return false
	}
	a := &r.atoms[i]
	return a.IsIdentifierLike() && uint32(r.view.mark[a.ViewEnd]) <= a.ViewStart
}
func (r FieldLayout) PositiveInteger(i int) bool {
	if uint(i) >= uint(len(r.atoms)) {
		return false
	}
	a := &r.atoms[i]
	return a.Kind == AtomInteger && a.Flags&AtomFlagFiniteExact != 0 && a.IntVal > 0 && uint32(r.view.mark[a.ViewEnd]) <= a.ViewStart
}

// QuotedWord accepts a nonempty ASCII word, optionally followed by an
// exact suffix inside its original double quotes.
func (r FieldLayout) QuotedWord(i int, suffix string) bool {
	if uint(i) >= uint(len(r.atoms)) {
		return false
	}
	a := &r.atoms[i]
	s, e := int(a.ViewStart)+1, int(a.ViewEnd)-1
	return a.Kind == AtomStringLiteralCandidate && len(suffix) < e-s &&
		r.view.text[s-1] == '"' && r.view.text[e] == '"' && int(r.view.mark[e-len(suffix)]) <= s &&
		string(r.view.text[e-len(suffix):e]) == suffix
}
