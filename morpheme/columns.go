package morpheme

// Column holds one contiguous graphic term in a whitespace-delimited
// record. A row break always closes a term. Coordinates refer to the
// original field even when the enclosing format supplied the separator.
type Column struct {
	RawStart, RawEnd          uint32
	data                      [MaxVerifySpanBytes]byte
	punctuation               uint32 // one bit per non-word glyph, retained on input
	size, firstMark, lastMark uint8
	word, run, broken         bool
	digits                    uint8
}

// IsFold compares the folded spelling to a lowercase ASCII literal.
func (c *Column) IsFold(s string) bool { return c.size != 0 && eqFoldSlice(c.data[:c.size], s) }
func (c *Column) Initial() byte        { return c.data[0] }
func (c *Column) IsName() bool         { return c.size > 0 && c.firstMark == 0 && c.word }
func (c *Column) MarkedName(mark byte) bool {
	return c.size > 1 && c.firstMark == 1 && c.lastMark == 1 && c.data[0] == mark && c.word
}

// NamePair recognizes two nonempty alphanumeric terms with a single separator.
func (c *Column) NamePair(sep byte) bool {
	return c.firstMark > 1 && c.firstMark < c.size && c.firstMark == c.lastMark &&
		c.data[c.firstMark-1] == sep && c.word
}

// MarkedSequence matches a nonempty list of names, each introduced
// by the same marker. Dashes are allowed inside a name. No empty,
// trailing or doubled separators can be part of this production.
func (c *Column) MarkedSequence(mark byte) bool {
	return c.firstMark == 1 && c.data[0] == mark && c.run && !c.broken && c.word
}

// SameFold compares two complete terms including punctuation.
func (c *Column) SameFold(b *Column) bool {
	return c.size != 0 && c.size == b.size && c.data == b.data
}

// VersionOf permits a single decimal suffix, attached to the given
// symbol. No prefix match on a longer identifier is accepted.
func (c *Column) VersionOf(s string) bool {
	return len(s) > 0 && c.digits > 0 && len(s) == int(c.size-c.digits) && eqFoldSlice(c.data[:len(s)], s)
}

// ColumnRecord borrows a bounded, complete layout until Reset.
// Column boundaries are recorded on the input events, before lexing
// can merge words into language-specific literals or annotations.
type ColumnRecord struct {
	columns                            [MaxGrammarIslands]Column
	starts                             [MaxExprStackDepth]uint8
	n, lines                           uint8
	pos                                uint32
	pending, space, breakLine, invalid bool
	View                               ViewKind
}

func (r *ColumnRecord) Len() int { return int(r.lines) }
func (r *ColumnRecord) Row(i int) []Column {
	start := r.starts[:r.lines][i]
	end := r.n
	if i+1 < int(r.lines) {
		end = r.starts[i+1]
	}
	return r.columns[start:end:end]
}

// ObserveColumns enables an optional short-record projection. It owns
// exactly one spelling: the declared transport, or the literal payload.
func (w *Workspace) ObserveColumns() {
	if w.finished || w.curFieldID != 0 || w.rawPos != 0 || w.cfg.HypothesisDecode ||
		!w.cfg.DeclaredOnly && w.cfg.Mode != ModePayload {
		return
	}
	w.observeColumns = true
	w.columns = ColumnRecord{space: true, breakLine: true, View: ViewRaw}
}

// CompleteColumns returns no layout for a prefix, a field crossing,
// invalid encoding, an unpaired CR or an unsupported term.
func (w *Workspace) CompleteColumns() *ColumnRecord {
	r := &w.columns
	if !w.observeColumns || !w.finished || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 ||
		r.invalid || r.pending || r.n == 0 || r.pos != w.rawPos || w.curFieldID > 1 ||
		w.curFieldID == 1 && w.lanes[0].sealedEnd != w.rawPos {
		return nil
	}
	ln := &w.lanes[0]
	if w.cfg.DeclaredOnly && w.DerivedChanged() {
		if !w.DeclaredTransportOnly() {
			return nil
		}
		ln = &w.lanes[1]
	}
	if ln.fences.seen || ln.totalAtoms == 0 || ln.totalAtoms != uint32(ln.retainedAtomN) {
		return nil
	}
	return r
}

func (w *Workspace) observeRecordInput(l *laneLexer, ev runeEvent) {
	if (w.cfg.DeclaredOnly && w.derivedForked) != (l.view != ViewRaw) {
		return
	}
	if w.observeLayout {
		w.layout.observe(l, ev)
		if !w.observeColumns {
			return
		}
	}
	c := &w.columns
	const allowed = TransformURLPercent | TransformFormPlus | TransformJSONEscape
	if c.invalid {
		return
	}
	if !ev.validUTF8 || ev.rawStart != c.pos || ev.rawStart >= ev.rawEnd || l.fieldID != 0 ||
		ev.transform & ^allowed != 0 || c.pending && ev.r != '\n' {
		c.invalid = true
		return
	}
	c.pos = ev.rawEnd
	if ev.transform != 0 {
		c.View = l.view
	}
	switch ev.r {
	case '\r':
		c.pending = true
		return
	case '\n':
		c.pending, c.breakLine, c.space = false, true, true
		return
	case ' ', '\t':
		c.space = true
		return
	}
	if ev.r < '!' || ev.r > '~' {
		c.invalid = true
		return
	}
	if c.space {
		if int(c.n) == len(c.columns) || c.breakLine && int(c.lines) == len(c.starts) {
			c.invalid = true
			return
		}
		if c.breakLine {
			c.starts[c.lines] = c.n
			c.lines++
		}
		c.columns[c.n] = Column{RawStart: ev.rawStart}
		c.n++
		c.space, c.breakLine = false, false
	}
	t := &c.columns[c.n-1]
	if int(t.size) == len(t.data) {
		c.invalid = true
		return
	}
	t.data[t.size] = lowerASCII(byte(ev.r))
	t.size++
	t.RawEnd = ev.rawEnd
	switch {
	case isASCIIAlpha(ev.r) || ev.r == '_':
		t.word, t.run = true, true
		t.digits = 0
	case isASCIIDigit(ev.r):
		t.run = true
		t.digits++
	default:
		t.digits = 0
		t.punctuation |= uint32(1) << (t.size - 1)
		if t.firstMark == 0 {
			t.firstMark = t.size
		}
		if t.size > 1 && (!t.run || byte(ev.r) != t.data[0] && ev.r != '-') {
			t.broken = true
		}
		t.run = false
		t.lastMark = t.size
	}
}
