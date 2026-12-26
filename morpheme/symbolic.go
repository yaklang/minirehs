package morpheme

// SymbolicString records a name, a simple phrase, a dotted tuple or
// the suffix of a rooted sequence. Phrases carry no text. Even an
// unrecognized literal occupies its own slot, so it cannot silently
// disappear from a proof requiring all strings in a field.
type SymbolicString struct {
	RawStart, RawEnd    uint32
	Phrase              bool
	OpaqueEscape, mixed bool
	name                [MaxVerifySpanBytes]byte
	n, scalar, suffix   uint8
	tuple, digits       bool
	sigil, terminal     byte
	split, end          uint8
}

func (s *SymbolicString) IsName() bool        { return s.n > 0 }
func (s *SymbolicString) Is(word string) bool { return s.n != 0 && string(s.name[:s.n]) == word }
func (s *SymbolicString) SameName(t *SymbolicString) bool {
	return s.n != 0 && s.n == t.n && s.name == t.name
}

// ScalarBytes returns a copy of a whole bounded quoted spelling made
// of ASCII letters, digits, underscores and hyphens. A zero length
// means no identity. This does not imply IsName or a numeric type.
func (s *SymbolicString) ScalarBytes() ([MaxVerifySpanBytes]byte, uint8) {
	if s.scalar == 0 || s.mixed {
		return [MaxVerifySpanBytes]byte{}, 0
	}
	return s.name, s.scalar
}

// MixedSpelling returns a visual comparison form, separate from
// ScalarBytes and IsName. It cannot certify equal symbol identities.
func (s *SymbolicString) MixedSpelling() ([MaxVerifySpanBytes]byte, uint8) {
	if s.mixed {
		return s.name, s.scalar
	}
	return [MaxVerifySpanBytes]byte{}, 0
}

// QuotedNameSigil returns the single prefix symbol of an exact
// contiguous quoted name at start. No prefix or unknown spelling is zero.
func (w *Workspace) QuotedNameSigil(start uint32) byte {
	_, _, values, ok := w.CompleteSymbolicField()
	if ok {
		for i := range values {
			if values[i].RawStart == start {
				return values[i].sigil
			}
		}
	}
	return 0
}

// DottedOctets yields exactly four canonical unsigned decimal octets.
// A leading zero, omitted component, space or sign invalidates the form.
func (s *SymbolicString) DottedOctets() ([4]byte, bool) {
	if !s.tuple {
		return [4]byte{}, false
	}
	return [4]byte(s.name[:4]), true
}

// RootedSuffixIs requires a simple rooted slash sequence of whole
// identifiers terminated by one dotted suffix. Empty components,
// operators, further dots and leading/trailing whitespace are excluded.
func (s *SymbolicString) RootedSuffixIs(suffix string) bool {
	return s.suffix > 0 && string(s.name[:s.suffix]) == suffix
}

func (s *SymbolicString) shape(f *LiteralForm) {
	n := f.Len()
	if n < 4 || f.terms[0].gap || f.gap {
		return
	}
	for i := 1; i < n; i++ {
		if !f.Joined(i) {
			return
		}
	}
	switch {
	case n == 7 && f.Punct(1) == '.' && f.Punct(3) == '.' && f.Punct(5) == '.':
		var octets [4]byte
		for i := range octets {
			t := f.terms[2*i]
			if !t.numeric || t.mixed || t.size > 3 || t.size > 1 && f.data[t.start] == '0' {
				return
			}
			d := f.data[t.start : t.start+t.size]
			x := int(d[0] - '0')
			if t.size > 1 {
				x = x*10 + int(d[1]-'0')
			}
			if t.size > 2 {
				x = x*10 + int(d[2]-'0')
			}
			if x > 255 {
				return
			}
			octets[i] = byte(x)
		}
		s.tuple = true
		copy(s.name[:], octets[:])
	case n%2 == 0 && f.Punct(n-2) == '.' && f.Word(n-1):
		for i := 0; i < n-2; i += 2 {
			if f.Punct(i) != '/' || !f.Word(i+1) {
				return
			}
		}
		t := f.terms[n-1]
		s.suffix = t.size
		copy(s.name[:], f.data[t.start:t.start+t.size])
	}
}

// IdentifierIs compares a symbol against the exact bytes in the atom's
// own lane. A missing or partial symbol is never proof of spelling.
func (w *Workspace) IdentifierIs(a Atom, name string) bool {
	id, n := w.identifierName(a)
	return n != 0 && string(id[:n]) == name
}

func (w *Workspace) identifierName(a Atom) ([MaxVerifySpanBytes]byte, uint8) {
	ln := &w.lanes[w.laneIndex(a.View)]
	if w.finished && w.curFieldID == 1 && a.FieldID == 0 && w.rawPos == ln.sealedEnd && !w.Status.IsIncomplete() {
		if a.SymSlot <= ln.sealedEvicted {
			return [MaxVerifySpanBytes]byte{}, 0
		}
		return ln.verifiedName(a, ln.sealedCount)
	}
	return ln.targetName(a)
}

// IdentifierIsFold compares a verified symbol against a lowercase ASCII
// grammar name. It leaves the original spelling and identity intact.
func (w *Workspace) IdentifierIsFold(a Atom, name string) bool {
	id, n := w.identifierName(a)
	return n != 0 && eqFoldSlice(id[:n], name)
}

type stringTable struct {
	words [MaxRetainedAtoms / 2]SymbolicString
	count uint8
}

func (ln *laneState) observeString(a Atom) {
	t := &ln.strings
	if int(t.count) >= len(t.words) {
		t.count = uint8(len(t.words) + 1)
		return
	}
	v := &t.words[t.count]
	t.count++
	*v = SymbolicString{RawStart: a.RawStart, RawEnd: a.RawEnd}
	l := &ln.lexer
	s := &l.spelling
	v.OpaqueEscape = s.unknown || s.left != 0
	if v.OpaqueEscape || a.Flags&AtomFlagComplete == 0 || a.Transform&TransformControl != 0 {
		return
	}
	if n := s.n; n > 0 && n <= MaxVerifySpanBytes && (!s.other || s.latin) {
		copy(v.name[:], s.data[:n])
		v.scalar, v.mixed = n, s.other
	}
	if a.Flags&AtomFlagContainsEscape != 0 {
		return
	}
	if l.quotedNameLen > 0 {
		v.n = l.quotedNameLen
		return
	}
	if f := &l.literal; f.Len() == 2 && f.Punct(0) != 0 && !f.terms[0].gap && f.Word(1) && !f.terms[1].numeric && f.Joined(1) && !f.gap {
		v.sigil = f.Punct(0)
	}
	// A single punctuation mark after a whole word is literal data.
	// Preserve its position separately from a leading name sigil.
	if f := &l.literal; f.Len() == 2 && !f.terms[0].gap && f.Word(0) && f.Joined(1) && !f.gap {
		v.terminal = f.Punct(1)
	}
	if l.literal.Len() == 1 {
		t := l.literal.terms[0]
		v.digits = t.numeric && !t.mixed && !t.gap && !l.literal.gap && uint32(t.size)+2 == a.RawEnd-a.RawStart
	}
	if l.literal.Len() < 2 {
		return
	}
	// A leading statement separator and a two-word prefix can also
	// end at the opener of a scalar. Retain the alternative as typed
	// terms, without replaying any of the bytes inside the literal.
	if f := &l.literal; f.Len() == 3 && f.Punct(0) == ';' && !f.terms[0].gap &&
		f.Word(1) && !f.terms[1].numeric && f.Word(2) && f.terms[2].gap && !f.terms[2].numeric && f.gap && int(f.used) <= len(v.name) {
		v.split, v.end = f.terms[1].size, f.used
		copy(v.name[:], f.data[:f.used])
	}
	v.shape(&l.literal)
	for i := 0; i < l.literal.Len(); i++ {
		if !l.literal.Word(i) {
			return
		}
	}
	v.Phrase = true
}

// CompleteSymbolicField requires the original, contiguous sequence of
// every atom, boundary and literal. It cannot certify a retained prefix,
// speculative transform, second field, damaged input or trailing comment.
func (w *Workspace) CompleteSymbolicField() ([]Atom, []BoundaryEvidence, []SymbolicString, bool) {
	return w.completeField(false)
}

// CompleteLiteralField uses the original payload even if a speculative
// decoding also exists. A declared field still requires its actual
// transport view. Never use this to suppress a finding in another view.
func (w *Workspace) CompleteLiteralField() ([]Atom, []BoundaryEvidence, []SymbolicString, bool) {
	return w.completeField(w.cfg.Mode == ModePayload && !w.cfg.DeclaredOnly)
}

func (w *Workspace) completeField(literal bool) ([]Atom, []BoundaryEvidence, []SymbolicString, bool) {
	if !w.finished || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 || w.curFieldID > 1 {
		return nil, nil, nil, false
	}
	ln := &w.lanes[0]
	if !literal && w.DerivedChanged() {
		if !w.cfg.DeclaredOnly {
			return nil, nil, nil, false
		}
		ln = &w.lanes[1]
	}
	return w.retainedField(ln)
}

func (w *Workspace) retainedField(ln *laneState) ([]Atom, []BoundaryEvidence, []SymbolicString, bool) {
	n := ln.totalAtoms
	if n == 0 || n != uint32(ln.retainedAtomN) || n > uint32(ln.retainedBoundN) || int(ln.strings.count) > len(ln.strings.words) || ln.retainedAtoms[0].RawStart != 0 || ln.retainedAtoms[n-1].RawEnd != w.rawPos || ln.retainedAtoms[n-1].FieldID != 0 {
		return nil, nil, nil, false
	}
	return ln.retainedAtoms[:n], ln.retainedBounds[:n], ln.strings.words[:ln.strings.count], true
}

// IdentifierSpelling copies a bounded, verified symbol from its own
// lane. A zero length means that an exact spelling is unavailable.
func (w *Workspace) IdentifierSpelling(a Atom) ([MaxVerifySpanBytes]byte, uint8) {
	return w.identifierName(a)
}
