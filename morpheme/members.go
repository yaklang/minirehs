package morpheme

// MemberTable compares canonical scalar bindings within one record.
// Scope is the identity of the containing object, not a nesting depth.
// Callers supply the decoded name, scalar kind and canonical spelling.
// The table owns its verified bytes and retains neither a wire slice nor
// an unresolved prefix. Reset it for each independent document.
type MemberTable struct {
	entries [MaxSymbolSlots]struct {
		scope             int
		key, value, form  [MaxVerifySpanBytes]byte
		kind              AtomKind
		n, m, f           uint8
		decoded, typeOnly bool
	}
	count int
}

// Bind compares against the first value in the same scope. The second
// return value records whether either identity involved decoding.
// Missing evidence and a full table cannot establish inequality.
func (s *MemberTable) Bind(scope int, key []byte, kind AtomKind, value []byte, decoded bool) (ValueRelation, bool) {
	r := s.Compare(scope, key, nil, kind, value, decoded)
	return r.Relation, r.Decoded
}

// MemberComparison distinguishes exact key identity from an optional
// cross-script visual conflict. The latter cannot establish inequality
// at one address, so Relation stays unknown.
type MemberComparison struct {
	Relation                ValueRelation
	Decoded, VisualConflict bool
}

// Compare accepts the exact spelling, a separate mixed-script
// comparison form, or both. A form can only match an actual ASCII key.
// Two projections never certify a match, even if they look identical.
func (s *MemberTable) Compare(scope int, key, mixed []byte, kind AtomKind, value []byte, decoded bool) MemberComparison {
	return s.compare(scope, key, mixed, kind, value, decoded, false, nil)
}

// CompareType records a known scalar kind without claiming an exact
// spelling. Only distinct types on an exact key can prove inequality.
// A later exact value of the same kind may supply the first spelling.
func (s *MemberTable) CompareType(scope int, key []byte, kind AtomKind, decoded bool) MemberComparison {
	return s.compare(scope, key, nil, kind, nil, decoded, true, nil)
}

// CompareIndexed also gives consumers an index for comparisons of complete,
// exact bindings of the same kind. The index belongs to this table for its
// lifetime. Partial keys, mixed-script matches and type changes return -1.
func (s *MemberTable) CompareIndexed(scope int, key, mixed []byte, kind AtomKind, value []byte, decoded bool) (MemberComparison, int) {
	index := -1
	result := s.compare(scope, key, mixed, kind, value, decoded, false, &index)
	return result, index
}

func (s *MemberTable) compare(scope int, key, mixed []byte, kind AtomKind, value []byte, decoded, typeOnly bool, indexOf *int) MemberComparison {
	result := MemberComparison{Relation: ValRelUnknown}
	if scope < 0 || len(key)+len(mixed) == 0 || len(key) > MaxVerifySpanBytes || len(mixed) > MaxVerifySpanBytes || kind == AtomNone || len(value) > MaxVerifySpanBytes {
		return result
	}
	// A partial observation must never consume the last space for a
	// complete spelling. Prefer replacing one before losing such a key.
	partial := -1
	for i := 0; i < s.count; i++ {
		a := &s.entries[i]
		if a.typeOnly {
			partial = i
		}
		if a.scope != scope {
			continue
		}
		exact := len(key) != 0 && string(a.key[:a.n]) == string(key)
		visual := a.f != 0 && len(mixed) == 0 && string(a.form[:a.f]) == string(key) ||
			a.f == 0 && len(mixed) != 0 && string(a.key[:a.n]) == string(mixed)
		if !exact && !visual {
			continue
		}
		if a.typeOnly || typeOnly {
			if !exact {
				continue
			}
			if a.kind != kind {
				return MemberComparison{Relation: ValRelNotEqual, Decoded: a.decoded || decoded}
			}
			if !typeOnly {
				a.m = uint8(copy(a.value[:], value))
				a.typeOnly, a.decoded = false, decoded
			}
			return MemberComparison{Relation: ValRelUnknown}
		}
		equal := a.kind == kind && string(a.value[:a.m]) == string(value)
		if exact {
			if indexOf != nil && a.kind == kind {
				*indexOf = i
			}
			rel := ValRelNotEqual
			if equal {
				rel = ValRelEqual
			}
			return MemberComparison{Relation: rel, Decoded: a.decoded || decoded}
		}
		if !equal {
			result.VisualConflict, result.Decoded = true, a.decoded || decoded
		}
	}
	index := s.count
	if index < len(s.entries) {
		s.count++
	} else if partial >= 0 && !typeOnly {
		index = partial
	} else {
		return result
	}
	a := &s.entries[index]
	a.scope, a.kind, a.decoded, a.typeOnly = scope, kind, decoded, typeOnly
	a.n = uint8(copy(a.key[:], key))
	a.f = uint8(copy(a.form[:], mixed))
	a.m = uint8(copy(a.value[:], value))
	return result
}
