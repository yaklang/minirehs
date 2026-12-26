package morpheme

import "strconv"

// IndexRewrite is a pair of writes under zero-based append semantics.
// The first writes an address, possibly by append. The second
// names that address with a distinct scalar value. The byte range includes
// both writes, and belongs to one complete assignment list.
type IndexRewrite struct {
	RawStart, ReplacementStart, RawEnd uint32
	Slot                               uint32 // numeric position or verified member symbol ID
	Member, MixedOwner                 bool
	View                               ViewKind
}

// IndexedRewrite consumes only the retained typed values. In particular
// a repeated key, a pair of appends or a hash match alone cannot supply
// a rewrite. Do not export a proof before checking the entire record.
func (w *Workspace) IndexedRewrite() (IndexRewrite, bool) {
	list := w.AssignmentRewrites()
	return list.Indexed, list.Indexed.RawEnd != 0
}

// AssignmentList borrows the atoms of a complete field until the next
// workspace reset. Scalar rebindings are observations, not conflicts in
// a collection. The consumer must know whether the name is single-valued.
type AssignmentList struct {
	Indexed IndexRewrite
	atoms   []Atom
	pairs   [MaxRetainedAtoms / 4][2]uint8
	count   int
}

func (s *AssignmentList) ScalarCount() int { return s.count }

// Scalar returns the original key and the two values at the same address.
// Only verified, distinct scalar terms from the same field are returned.
func (s *AssignmentList) Scalar(i int) (key, before, after Atom) {
	pair := s.pairs[:s.count][i]
	a, b := pair[0], pair[1]
	return s.atoms[a], s.atoms[a+2], s.atoms[b+2]
}

// AssignmentValue copies the exact spelling of a verified name or a
// canonical unsigned integer. Missing or rotated symbols fail closed.
func (w *Workspace) AssignmentValue(t Atom) (v [MaxVerifySpanBytes]byte, n uint8) {
	if indexInteger(t) {
		n = uint8(len(strconv.AppendInt(v[:0], t.IntVal, 10)))
		return
	}
	return w.identifierName(t)
}

// AssignmentRewrites validates the entire record before publishing
// any pair. No prefix of a malformed record can supply a binding.
func (w *Workspace) AssignmentRewrites() AssignmentList {
	a, b, _, ok := w.CompleteSymbolicField()
	if !ok || len(a) < 7 || w.DerivedChanged() && !w.DeclaredTransportOnly() {
		return AssignmentList{}
	}
	var list AssignmentList
	if !w.readAssignments(a, b, &list) {
		return AssignmentList{}
	}
	list.atoms = a
	return list
}

func indexInteger(t Atom) bool {
	const mask = AtomFlagSignedPos | AtomFlagSignedNeg | AtomFlagLeadingZero | AtomFlagNumericOverflow | AtomFlagFiniteExact
	return t.Kind == AtomInteger && t.Flags&mask == AtomFlagFiniteExact && t.IntVal >= 0
}

func (w *Workspace) readAssignments(a []Atom, b []BoundaryEvidence, list *AssignmentList) bool {
	const damaged = BoundHTTPField | BoundDocRegion | BoundControlChar | BoundUnparseable | BoundTruncation | BoundCommentCandidate
	var at uint32
	for i := range a {
		t := &a[i]
		if t.FieldID != 0 || t.ViewStart != at || t.Flags&(AtomFlagComplete|AtomFlagNonASCII|AtomFlagContainsEscape) != AtomFlagComplete ||
			b[i].BlocksReduction() || b[i].KindMask&damaged != 0 {
			return false
		}
		at = t.ViewEnd
	}
	var order IndexOrder
	var valueAt [MaxRetainedAtoms]uint8
	// One leading parameter delimiter can introduce a whole list.
	// It belongs to the container, never to the first name or its span.
	i := 0
	if a[0].Kind == AtomSeparator && a[0].Roles&RoleWildcard != 0 && b[0].KindMask&BoundParameter != 0 && a[0].ViewEnd == 1 {
		i++
	}
	for start := i; i < len(a); {
		if i != start {
			if a[i].Op != OpBitAnd || a[i].ViewEnd-a[i].ViewStart != 1 || i+1 == len(a) {
				return false
			}
			i++
		}
		key := i
		if _, n := w.identifierName(a[key]); n == 0 {
			return false
		}
		// A compound name cannot be the simple root of another
		// binding. A rooted path is allowed only at an isolated name.
		// Neither value enters the rewrite proof.
		if i+2 < len(a) && (a[i+1].Roles&RoleIdentJoiner != 0 || a[i+1].Op == OpEq && a[i+2].Roles&RolePathSlash != 0) {
			if a[i+1].Op == OpEq && !order.Isolate(a[key].SymSlot) {
				return false
			}
			n, ok := w.siblingAssignment(a[i:])
			if !ok {
				return false
			}
			i += n
			continue
		}
		var path [MaxExprStackDepth]IndexStep
		depth := 0
		i++
		for i < len(a) && a[i].Roles&RoleSquareOpen != 0 {
			if depth == len(path) || i+1 >= len(a) {
				return false
			}
			step := &path[depth]
			depth++
			i++
			switch {
			case a[i].Roles&RoleSquareClose != 0:
				step.Kind = IndexAppend
			case indexInteger(a[i]) && a[i].IntVal < 1<<31:
				step.Kind, step.Slot = IndexExplicit, uint32(a[i].IntVal)
				i++
			default:
				if _, n := w.identifierName(a[i]); n == 0 {
					return false
				}
				step.Kind, step.Slot = IndexMember, uint32(a[i].SymSlot)
				i++
			}
			if i >= len(a) || a[i].Roles&RoleSquareClose == 0 {
				return false
			}
			i++
		}
		if i+1 >= len(a) || a[i].Op != OpEq || a[i].ViewEnd-a[i].ViewStart != 1 {
			return false
		}
		i++
		value := a[i]
		if !indexInteger(value) {
			if _, n := w.identifierName(value); n == 0 {
				return false
			}
		}
		valueAt[key] = uint8(i)
		prev, valid := order.RecordPath(a[key].SymSlot, path[:depth], key)
		if !valid {
			return false
		}
		if depth == 0 {
			first, _ := order.FirstScalar(a[key].SymSlot)
			if first != key && w.SameIdentifier(a[first], a[key]) && !w.sameAssignmentValue(a[first+2], value) {
				list.pairs[list.count] = [2]uint8{uint8(first), uint8(key)}
				list.count++
			}
		} else if prev >= 0 && list.Indexed.RawEnd == 0 {
			old, leaf := a[valueAt[prev]], path[depth-1]
			if !w.sameAssignmentValue(old, value) && w.SameIdentifier(a[prev], a[key]) {
				list.Indexed = IndexRewrite{RawStart: a[prev].RawStart, ReplacementStart: a[key].RawStart, RawEnd: value.RawEnd,
					Slot: leaf.Slot, Member: leaf.Kind == IndexMember, MixedOwner: order.scalar[a[key].SymSlot], View: value.View}
			}
		}
		i++
	}
	// Once a scalar becomes a collection its receiver can discard
	// earlier values. Do not expose those as stable scalar bindings.
	n := 0
	for _, pair := range list.pairs[:list.count] {
		if !order.collection[a[pair[0]].SymSlot] {
			list.pairs[n] = pair
			n++
		}
	}
	list.count = n
	return true
}

// siblingAssignment consumes only contiguous typed components from the
// already validated field. A dangling joiner or an empty segment fails.
func (w *Workspace) siblingAssignment(a []Atom) (int, bool) {
	i := 1
	for i < len(a) && a[i].Op == OpSub && a[i].Roles&RoleIdentJoiner != 0 {
		if a[i].ViewEnd-a[i].ViewStart != 1 || i+1 >= len(a) {
			return 0, false
		}
		if _, n := w.identifierName(a[i+1]); n == 0 {
			return 0, false
		}
		i += 2
	}
	if i+1 >= len(a) || a[i-1].ViewEnd-a[0].ViewStart > MaxVerifySpanBytes || a[i].Op != OpEq || a[i].ViewEnd-a[i].ViewStart != 1 {
		return 0, false
	}
	i++
	start := i
	for {
		rooted := a[i].Op == OpDiv && a[i].Roles&RolePathSlash != 0
		if rooted {
			if a[i].ViewEnd-a[i].ViewStart != 1 {
				return 0, false
			}
			i++
			if i == len(a) || a[i].Op == OpBitAnd {
				break // root or complete directory path
			}
		}
		if !indexInteger(a[i]) {
			if _, n := w.identifierName(a[i]); n == 0 {
				return 0, false
			}
		}
		i++
		if !rooted || i == len(a) || a[i].Op != OpDiv {
			break
		}
	}
	return i, a[i-1].ViewEnd-a[start].ViewStart <= MaxVerifySpanBytes
}

func (w *Workspace) sameAssignmentValue(a, b Atom) bool {
	return a.Kind == AtomInteger && b.Kind == AtomInteger && a.IntVal == b.IntVal || w.SameIdentifier(a, b)
}

// IndexKind distinguishes a scalar binding, an implicit append, and
// an explicit numeric or symbolic address.
type IndexKind uint8

const (
	IndexScalar IndexKind = iota
	IndexAppend
	IndexExplicit
	IndexMember
)

// IndexStep is one typed subscript. A named key and a numeric
// address with the same internal number occupy separate namespaces.
type IndexStep struct {
	Kind IndexKind
	Slot uint32
}

const maxIndexNodes = MaxRetainedAtoms / 5

// IndexOrder resolves addresses only. The caller supplies exact local
// symbol IDs and compares values independently. Never reuse an order
// across records. No values or field slices are retained.
type IndexOrder struct {
	// Root names and subsequent path nodes have disjoint addresses.
	next                         [MaxSymbolSlots + maxIndexNodes + 1]uint32
	first                        [MaxSymbolSlots + 1]int
	scalar, collection, isolated [MaxSymbolSlots + 1]bool
	nodes                        [maxIndexNodes]struct {
		slot                     uint32
		parent                   uint8
		member, repeated, branch bool
		item                     int // -1 until a scalar has been written
	}
	count int
}

// Isolate reserves a name used by a complete sibling outside the scalar
// grammar. A previous or subsequent write under that name revokes the
// proof, even if it used an indexed address.
func (s *IndexOrder) Isolate(owner uint8) bool {
	if owner == 0 || owner > MaxSymbolSlots || s.scalar[owner] || s.collection[owner] || s.isolated[owner] {
		return false
	}
	s.isolated[owner] = true
	return true
}

// FirstScalar identifies the first scalar write. A collection at the
// same name invalidates the scalar interpretation for this record.
func (s *IndexOrder) FirstScalar(owner uint8) (int, bool) {
	if owner == 0 || owner > MaxSymbolSlots || !s.scalar[owner] || s.collection[owner] {
		return 0, false
	}
	return s.first[owner], true
}

// Record returns the first indexed write to the same address, or -1
// when none exists. Scalar values never occupy an indexed address.
// A scalar after indexed writes can reset the collection, invalidating
// all earlier addresses. A false second result revokes the entire proof.
func (s *IndexOrder) Record(owner uint8, kind IndexKind, slot uint32, item int) (int, bool) {
	if kind == IndexScalar {
		if slot >= 1<<31 {
			return -1, false
		}
		return s.RecordPath(owner, nil, item)
	}
	return s.RecordPath(owner, []IndexStep{{Kind: kind, Slot: slot}}, item)
}

// RecordPath follows the full address from a root symbol. The empty path
// denotes a scalar. Append cursors are local to the parent at each depth.
// A new child may supersede a single scalar, never a previously reported
// pair. A scalar that resets a container invalidates the old addresses.
func (s *IndexOrder) RecordPath(owner uint8, path []IndexStep, item int) (int, bool) {
	if owner == 0 || owner > MaxSymbolSlots || s.isolated[owner] || item < 0 || len(path) > MaxExprStackDepth {
		return -1, false
	}
	if len(path) == 0 {
		if !s.scalar[owner] {
			s.first[owner] = item
			s.scalar[owner] = true
		}
		return -1, !s.collection[owner]
	}
	s.collection[owner] = true
	parent := owner
	for depth, step := range path {
		id := s.child(parent, step)
		if id < 0 {
			return -1, false
		}
		node := &s.nodes[id]
		if depth+1 < len(path) {
			if node.repeated {
				return -1, false
			}
			node.branch = true
			parent = uint8(MaxSymbolSlots + 1 + id)
			continue
		}
		if node.branch {
			return -1, false
		}
		if node.item < 0 {
			node.item = item
			return -1, true
		}
		node.repeated = true
		return node.item, true
	}
	return -1, false
}

func (s *IndexOrder) child(parent uint8, step IndexStep) int {
	slot := step.Slot
	if slot >= 1<<31 {
		return -1
	}
	member := step.Kind == IndexMember
	switch step.Kind {
	case IndexMember:
		if slot == 0 || slot > MaxSymbolSlots {
			return -1
		}
	case IndexAppend, IndexExplicit:
		if step.Kind == IndexAppend {
			slot = s.next[parent]
			if slot >= 1<<31 {
				return -1
			}
		}
		s.next[parent] = max(s.next[parent], slot+1)
	default:
		return -1
	}
	for i := 0; i < s.count; i++ {
		n := &s.nodes[i]
		if n.parent == parent && n.member == member && n.slot == slot {
			return i
		}
	}
	if s.count == len(s.nodes) {
		return -1
	}
	id := s.count
	s.count++
	n := &s.nodes[id]
	n.parent, n.member, n.slot, n.item = parent, member, slot, -1
	return id
}
