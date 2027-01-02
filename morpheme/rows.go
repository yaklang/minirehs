package morpheme

// ScalarRows is a description of a complete, rectangular sequence of
// simple names and unsigned decimals. It conveys no interpretation of
// the enclosing document or the significance of a column name.
type ScalarRows struct {
	Rows, Columns               int
	Separator                   OperatorCode
	Quoted, Numbered, Bracketed bool
}

// CompleteScalarRows consumes only the raw lane's retained atoms and
// literal summaries. Field must be the original field. Only the BOM,
// delimiters and fixed-width gaps are checked in the source coordinates.
// Whitespace in a name, missing cells, extra statements, a retained prefix
// or any transform inside a cell invalidates the proof.
func (w *Workspace) CompleteScalarRows(field []byte) (ScalarRows, bool) {
	return w.scalarRows(len(field), len(field) >= 3 && string(field[:3]) == "\xef\xbb\xbf", func(pos uint32, b byte) bool { return field[pos] == b })
}

// scalarRows only needs a finite alphabet at token boundaries. The
// document subscription supplies these observations without a source.
func (w *Workspace) scalarRows(size int, bom bool, at func(uint32, byte) bool) (ScalarRows, bool) {
	no := ScalarRows{}
	l := &w.lanes[0]
	if !w.finished || w.curFieldID != 0 || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 ||
		size != int(w.rawPos) || l.totalAtoms != uint32(l.retainedAtomN) || int(l.strings.count) > len(l.strings.words) {
		return no, false
	}
	a := w.PrimaryAtoms()
	if len(a) < 3 || a[len(a)-1].RawEnd != w.rawPos {
		return no, false
	}
	first := a[0].RawStart
	if first != 0 && (first != 3 || !bom) {
		return no, false
	}
	if a[0].Kind == AtomBracketOpen {
		if !unsignedVector(a, size, at) {
			return no, false
		}
		return ScalarRows{Rows: 1, Columns: (len(a) - 1) / 2, Separator: OpComma, Numbered: true, Bracketed: true}, true
	}
	r := ScalarRows{Rows: 1, Quoted: true}
	pos, cells, literal := first, 0, 0
	needValue := true
	var numericCols uint64
	for _, t := range a {
		if t.FieldID != 0 || t.Transform != 0 || t.Flags&(AtomFlagContainsEscape|AtomFlagNonASCII|AtomFlagComplete) != AtomFlagComplete {
			return no, false
		}
		if t.RawStart != pos {
			if needValue || (t.RawStart != pos+1 || !at(pos, '\n')) && (t.RawStart != pos+2 || !at(pos, '\r') || !at(pos+1, '\n')) {
				return no, false
			}
			if r.Rows == 1 {
				r.Columns = cells
			}
			if cells != r.Columns {
				return no, false
			}
			r.Rows++
			cells, needValue = 0, true
		}
		pos = t.RawEnd
		if !needValue {
			if t.Op != OpComma && t.Op != OpSemi || t.RawEnd != t.RawStart+1 || r.Separator != OpNone && t.Op != r.Separator {
				return no, false
			}
			r.Separator = t.Op
			needValue = true
			continue
		}
		numeric := false
		switch {
		case t.IsIdentifierLike() && t.Flags&AtomFlagAlphaNumeric != 0:
			r.Quoted = false
		case unsignedInteger(t):
			numeric, r.Quoted = true, false
		case t.Kind == AtomStringLiteralCandidate && at(t.RawStart, '"') && literal < int(l.strings.count):
			s := &l.strings.words[literal]
			literal++
			if s.RawStart != t.RawStart || s.RawEnd != t.RawEnd || !s.IsName() && !s.digits {
				return no, false
			}
			numeric = s.digits
		default:
			return no, false
		}
		if cells >= 64 || r.Rows == 1 && numeric {
			return no, false
		}
		bit := uint64(1) << cells
		if r.Rows == 2 && numeric {
			numericCols |= bit
		}
		if r.Rows > 2 && (numericCols&bit != 0) != numeric {
			return no, false
		}
		cells++
		needValue = false
	}
	if r.Rows < 2 || cells != r.Columns || cells < 2 || needValue || literal != int(l.strings.count) {
		return no, false
	}
	r.Numbered = numericCols != 0
	return r, true
}

func unsignedInteger(t Atom) bool {
	return t.Kind == AtomInteger && t.Transform == 0 && t.Flags&AtomFlagNonASCII == 0 && t.Flags&(AtomFlagSignedNeg|AtomFlagSignedPos|AtomFlagNumericOverflow|AtomFlagLeadingZero) == 0
}

func unsignedVector(a []Atom, size int, at func(uint32, byte) bool) bool {
	if len(a) < 5 || len(a)%2 == 0 || !at(a[0].RawStart, '[') || a[len(a)-1].Kind != AtomBracketClose || !at(uint32(size-1), ']') {
		return false
	}
	for i := 1; i < len(a); i++ {
		t := a[i]
		pos := a[i-1].RawEnd
		if t.RawStart != pos && (t.RawStart != pos+1 || !at(pos, ' ')) {
			return false
		}
		if i%2 == 1 && !unsignedInteger(t) || i%2 == 0 && i != len(a)-1 && (t.Op != OpComma || t.RawEnd != t.RawStart+1 || !at(t.RawStart, ',')) {
			return false
		}
	}
	return true
}
