package morpheme

import "math"

// EvalTruth represents the 6-valued bounded abstract truth/evaluation lattice (Section 8.1).
// Crucial: TruthConstantTrue describes a mathematical/logical tautology in the observed
// expression ONLY; it carries no downstream classification verdict.
type EvalTruth uint8

const (
	TruthUnknown EvalTruth = iota
	TruthConstantTrue
	TruthConstantFalse
	TruthNull
	TruthInvalid  // e.g. division by zero, non-comparable operands without coercion
	TruthOverflow // Numeric overflow beyond bounded precision where exact ordering tied
)

// ValueRelation classifies the proven local order/equality relation between two operands.
type ValueRelation uint8

const (
	ValRelUnknown ValueRelation = iota
	ValRelEqual
	ValRelNotEqual
	ValRelLess
	ValRelGreater
	ValRelComparable
	ValRelNonComparable
	ValRelNullOperand
	ValRelDialectCoercion // e.g. '1' = 1 (valid in MySQL/JS ==, invalid/false in strict types)
)

// StructuralRelationKind enumerates the 12 Layer-5 structural/scope relations (Section 8.2).
type StructuralRelationKind uint8

const (
	StructRelNone StructuralRelationKind = iota
	StructParentChild
	StructOwnerAttribute
	StructOperatorOperand
	StructCalleeArgument
	StructDeclarationReference
	StructContainerMember
	StructOpenClose
	StructProducerConsumer  // e.g. cmdA | cmdB pipeline
	StructSourceDestination // e.g. assignment target <- rhs, redirect > target
	StructSameIdentity      // Collision-verified reflexive/repeat symbol identity (x == x)
	StructScopeLink         // SameScope vs DifferentScope reference
	StructFieldViewLink     // SameField/DifferentField or SameView/DifferentView provenance
)

// RelationFlags records scope, field, view, and verification guarantees on a SemanticRelation.
type RelationFlags uint16

const (
	RelFlagSameScope         RelationFlags = 1 << 0
	RelFlagDifferentScope    RelationFlags = 1 << 1
	RelFlagSameField         RelationFlags = 1 << 2
	RelFlagDifferentField    RelationFlags = 1 << 3
	RelFlagSameView          RelationFlags = 1 << 4
	RelFlagDifferentView     RelationFlags = 1 << 5
	RelFlagExactByteVerified RelationFlags = 1 << 6 // Backed by exact inline byte comparison, not short hash
	RelFlagConstantFolded    RelationFlags = 1 << 7 // Derived from bounded constant propagation
	RelFlagCrossedLowConfBnd RelationFlags = 1 << 8 // Separated by comment/control/ZWSP boundary
)

// SemanticRelation is a proven or bounded-inferred Layer-5 local relation anchored to raw byte spans.
type SemanticRelation struct {
	StructKind StructuralRelationKind
	ValRel     ValueRelation
	Truth      EvalTruth
	Op         OperatorCode
	View       ViewKind
	Flags      RelationFlags
	RawStart   uint32
	RawEnd     uint32
	LeftSlot   uint8
	RightSlot  uint8
}

// AbstractValue holds a bounded abstract value propagated across Layer-3/4 expression nodes.
type AbstractValue struct {
	Kind      absValKind
	Truth     EvalTruth
	IntVal    int64
	FloatVal  float64
	MagKey    uint64
	RawHash   uint64
	FoldHash  uint64
	ByteLen   uint16
	SymSlot   uint8
	ScopeID   uint8
	FieldID   uint16
	View      ViewKind
	ExactByte bool
	IsFloat   bool
	Overflow  bool
	wide      wideInteger
}

type absValKind uint8

const (
	absUnknown absValKind = iota
	absNumber
	absString
	absBoolean
	absNull
	absSymbol
	absInvalid
)

func abstractValueFromAtom(a Atom) AbstractValue {
	av := AbstractValue{
		ScopeID: a.ScopeID,
		FieldID: a.FieldID,
		View:    a.View,
		SymSlot: a.SymSlot,
		ByteLen: a.ByteLen,
	}
	switch {
	case a.Roles&RoleNullLiteral != 0:
		av.Kind = absNull
		av.Truth = TruthNull
	case a.Roles&RoleBoolLiteral != 0:
		av.Kind = absBoolean
		// 'true' has length 4, 'false' has length 5
		if a.ByteLen == 4 {
			av.Truth = TruthConstantTrue
			av.IntVal = 1
		} else {
			av.Truth = TruthConstantFalse
			av.IntVal = 0
		}
	case a.IsNumeric() && a.Kind != AtomNumericPrefix && a.Kind != AtomNumberSequence && a.Flags&AtomFlagComplete != 0:
		av.Kind = absNumber
		av.IntVal = a.IntVal
		av.FloatVal = a.FloatVal()
		av.MagKey = a.MagKey
		av.IsFloat = (a.Kind == AtomDecimal || a.Kind == AtomScientificNumberCandidate || a.Kind == AtomNonCanonicalNumber && a.FloatVal() != float64(a.IntVal))
		av.Overflow = (a.Flags&AtomFlagNumericOverflow != 0)
		if av.IsFloat {
			av.RawHash, av.FoldHash = a.RawHash, a.FoldHash
			av.wide.negative = a.Flags&AtomFlagSignedNeg != 0
		}
	case a.Kind == AtomStringLiteralCandidate && a.Flags&AtomFlagComplete != 0:
		av.Kind = absString
		av.RawHash = a.RawHash
		av.FoldHash = a.FoldHash
		av.ExactByte = (a.ByteLen <= MaxVerifySpanBytes)
	case a.IsIdentifierLike():
		av.Kind = absSymbol
		av.RawHash = a.RawHash
		av.FoldHash = a.FoldHash
		av.ExactByte = (a.Flags&AtomFlagExactByteVerified != 0 || a.ByteLen <= MaxVerifySpanBytes)
	}
	return av
}

// foldArithmetic performs strictly bounded constant folding on two AbstractValues.
func foldArithmetic(left AbstractValue, op OperatorCode, right AbstractValue) AbstractValue {
	out := AbstractValue{
		Kind:    absUnknown,
		ScopeID: left.ScopeID,
		FieldID: left.FieldID,
		View:    left.View,
	}
	if left.FieldID != right.FieldID || left.View != right.View {
		return out
	}
	if left.Kind == absNull || right.Kind == absNull {
		out.Kind = absNull
		out.Truth = TruthNull
		return out
	}
	if left.Kind != absNumber || right.Kind != absNumber {
		// String concatenation ('a' + 'b' or 'a' || 'b') stays symbolic without executing/allocating strings
		return out
	}
	if left.IsFloat || right.IsFloat {
		switch op {
		case OpAdd, OpSub, OpMul, OpDiv:
			return foldDecimal(out, left, op, right)
		}
		return out
	}
	if left.Overflow || right.Overflow {
		out.Kind = absNumber
		out.Overflow = true
		out.Truth = TruthOverflow
		return out
	}

	// Exact 64-bit integer constant folding with explicit overflow detection
	li, ri := left.IntVal, right.IntVal
	var res int64
	var ovf bool
	switch op {
	case OpAdd:
		if (ri > 0 && li > math.MaxInt64-ri) || (ri < 0 && li < math.MinInt64-ri) {
			ovf = true
		} else {
			res = li + ri
		}
	case OpSub:
		if (ri < 0 && li > math.MaxInt64+ri) || (ri > 0 && li < math.MinInt64+ri) {
			ovf = true
		} else {
			res = li - ri
		}
	case OpMul:
		if li != 0 && ri != 0 {
			if (li == -1 && ri == math.MinInt64) || (ri == -1 && li == math.MinInt64) {
				ovf = true
			} else {
				prod := li * ri
				if prod/li != ri {
					ovf = true
				} else {
					res = prod
				}
			}
		}
	case OpDiv:
		if ri == 0 {
			out.Kind = absInvalid
			out.Truth = TruthInvalid
			return out
		}
		if li == math.MinInt64 && ri == -1 {
			ovf = true
		} else {
			res = li / ri
		}
	case OpMod:
		if ri == 0 {
			out.Kind = absInvalid
			out.Truth = TruthInvalid
			return out
		}
		if li == math.MinInt64 && ri == -1 {
			res = 0
		} else {
			res = li % ri
		}
	default:
		return out
	}

	out.Kind = absNumber
	if ovf {
		out.Overflow = true
		out.Truth = TruthOverflow
		return out
	}
	out.IntVal = res
	out.FloatVal = float64(res)
	if res < 0 {
		out.MagKey = magKeyFromUint64(true, uint64(-res))
	} else {
		out.MagKey = magKeyFromUint64(false, uint64(res))
	}
	return out
}

// evaluateComparison computes (ValueRelation, EvalTruth) between two operands WITHOUT
// conflating cross-language type coercion rules (Section 8.1).
func (w *Workspace) evaluateComparison(left AbstractValue, op OperatorCode, right AbstractValue) (ValueRelation, EvalTruth, bool) {
	if left.FieldID != right.FieldID || left.View != right.View {
		return ValRelUnknown, TruthUnknown, false
	}

	// IS NULL / IS NOT NULL
	if op == OpIs || op == OpIsNot {
		if right.Kind == absNull {
			if left.Kind == absNull {
				if op == OpIs {
					return ValRelNullOperand, TruthConstantTrue, true
				}
				return ValRelNullOperand, TruthConstantFalse, true
			}
			if left.Kind == absNumber || left.Kind == absString || left.Kind == absBoolean {
				if op == OpIsNot {
					return ValRelNullOperand, TruthConstantTrue, true
				}
				return ValRelNullOperand, TruthConstantFalse, true
			}
		}
		return ValRelUnknown, TruthUnknown, false
	}

	// Any direct relational operator (=, !=, <, >) with NULL yields TruthNull (3-valued logic awareness)
	if left.Kind == absNull || right.Kind == absNull {
		return ValRelNullOperand, TruthNull, false
	}

	// 1. Numeric vs Numeric (including overflow comparison via order-preserving MagKey!)
	if left.Kind == absNumber && right.Kind == absNumber {
		var cmp int
		if left.IsFloat || right.IsFloat {
			x, xok := left.decimalValue()
			y, yok := right.decimalValue()
			if !xok || !yok {
				return ValRelComparable, TruthOverflow, false
			}
			cmp = compareDecimal(x, y)
		} else if !left.Overflow && !right.Overflow {
			switch {
			case left.IntVal < right.IntVal:
				cmp = -1
			case left.IntVal > right.IntVal:
				cmp = 1
			}
		} else {
			var proven bool
			cmp, proven = compareLargeInteger(left, right)
			if !proven {
				return ValRelComparable, TruthOverflow, false
			}
		}

		var vrel ValueRelation
		switch {
		case cmp == 0:
			vrel = ValRelEqual
		case cmp < 0:
			vrel = ValRelLess
		default:
			vrel = ValRelGreater
		}
		return vrel, applyRelOpTruth(cmp, op), true
	}

	// 2. String Literal vs String Literal
	if left.Kind == absString && right.Kind == absString {
		if op != OpEq && op != OpNeq {
			return ValRelComparable, TruthUnknown, false
		}
		if left.ByteLen != right.ByteLen || left.RawHash != right.RawHash {
			// Proven unequal! (Hash inequality or length inequality has 0 false-negative collision!)
			if op == OpNeq {
				return ValRelNotEqual, TruthConstantTrue, true
			}
			return ValRelNotEqual, TruthConstantFalse, true
		}
		// Lengths and 64-bit FNV-1a match on complete string literals
		if left.ExactByte && right.ExactByte {
			if op == OpEq {
				return ValRelEqual, TruthConstantTrue, true
			}
			return ValRelEqual, TruthConstantFalse, true
		}
		return ValRelComparable, TruthUnknown, false
	}

	// 3. Boolean vs Boolean
	if left.Kind == absBoolean && right.Kind == absBoolean && (op == OpEq || op == OpNeq) {
		same := (left.Truth == right.Truth)
		if same {
			if op == OpEq {
				return ValRelEqual, TruthConstantTrue, true
			}
			return ValRelEqual, TruthConstantFalse, true
		}
		if op == OpNeq {
			return ValRelNotEqual, TruthConstantTrue, true
		}
		return ValRelNotEqual, TruthConstantFalse, true
	}

	// 4. Symbol vs Symbol (e.g. x = x, users.id = users.id):
	// Require SAME SymSlot in the SAME field & scope backed by collision-free inline byte verification!
	if left.Kind == absSymbol && right.Kind == absSymbol && left.SymSlot > 0 && left.SymSlot == right.SymSlot {
		if left.ScopeID == right.ScopeID && w.symbolSlotExact(left.View, left.SymSlot) {
			if op == OpEq {
				return ValRelEqual, TruthConstantTrue, true
			}
			if op == OpNeq {
				return ValRelEqual, TruthConstantFalse, true
			}
		}
	}

	// 5. Cross-type comparison (e.g. '1' = 1, 'a' = 0):
	// Explicitly refuse to conflate SQL vs JS vs PHP implicit coercion!
	if (left.Kind == absString && right.Kind == absNumber) || (left.Kind == absNumber && right.Kind == absString) {
		return ValRelDialectCoercion, TruthUnknown, false
	}

	return ValRelUnknown, TruthUnknown, false
}

func applyRelOpTruth(cmp int, op OperatorCode) EvalTruth {
	var ok bool
	switch op {
	case OpEq:
		ok = (cmp == 0)
	case OpNeq:
		ok = (cmp != 0)
	case OpLt:
		ok = (cmp < 0)
	case OpLte:
		ok = (cmp <= 0)
	case OpGt:
		ok = (cmp > 0)
	case OpGte:
		ok = (cmp >= 0)
	default:
		return TruthUnknown
	}
	if ok {
		return TruthConstantTrue
	}
	return TruthConstantFalse
}

// foldLogical evaluates 4-valued Kleene/SQL-aware boolean combinations (AND, OR, NOT).
func foldLogical(left EvalTruth, op OperatorCode, right EvalTruth) EvalTruth {
	switch op {
	case OpFilter:
		return right
	case OpNot:
		switch right {
		case TruthConstantTrue:
			return TruthConstantFalse
		case TruthConstantFalse:
			return TruthConstantTrue
		case TruthNull:
			return TruthNull
		default:
			return TruthUnknown
		}
	case OpAnd:
		// False AND anything -> False (even False AND Unknown/Null!)
		if left == TruthConstantFalse || right == TruthConstantFalse {
			return TruthConstantFalse
		}
		if left == TruthConstantTrue && right == TruthConstantTrue {
			return TruthConstantTrue
		}
		if left == TruthNull || right == TruthNull {
			return TruthNull
		}
		return TruthUnknown
	case OpOr:
		// True OR anything -> True (e.g. UnknownCol = 5 OR 1 = 1 -> ConstantTrue!)
		if left == TruthConstantTrue || right == TruthConstantTrue {
			return TruthConstantTrue
		}
		if left == TruthConstantFalse && right == TruthConstantFalse {
			return TruthConstantFalse
		}
		if left == TruthNull || right == TruthNull {
			return TruthNull
		}
		return TruthUnknown
	case OpXor:
		if (left == TruthConstantTrue || left == TruthConstantFalse) &&
			(right == TruthConstantTrue || right == TruthConstantFalse) {
			if left != right {
				return TruthConstantTrue
			}
			return TruthConstantFalse
		}
		return TruthUnknown
	}
	return TruthUnknown
}

// lookupOrBindSymbol registers an identifier in the fixed 16-slot per-lane local symbol table
// and verifies exact inline bytes to prevent short-hash collision false positives (Section 8.3).
func (w *Workspace) lookupOrBindSymbol(
	view ViewKind, fieldID uint16, scopeID uint8,
	rawHash, foldHash uint64, byteLen uint16, prefix []byte,
) (slot uint8, repeated bool, exactVerified bool) {
	laneIdx := w.laneIndex(view)
	tab := &w.lanes[laneIdx].symbols
	count := int(w.lanes[laneIdx].symbolCount)

	for i := 0; i < count; i++ {
		ent := &tab[i]
		if ent.FieldID == fieldID && ent.ByteLen == byteLen && ent.RawHash == rawHash {
			// Verify inline byte prefix byte-for-byte!
			n := minInt(int(byteLen), MaxVerifySpanBytes)
			exact := true
			for k := 0; k < n; k++ {
				if ent.InlineBytes[k] != prefix[k] {
					exact = false
					break
				}
			}
			if !exact {
				// Hash collision caught! Do NOT merge symbols.
				continue
			}
			ent.RepeatCount++
			return uint8(i + 1), true, int(byteLen) <= MaxVerifySpanBytes
		}
	}

	// Insert into next slot (or round-robin evict oldest non-repeated slot in O(1))
	var idx int
	if count < MaxSymbolSlots {
		idx = count
		w.lanes[laneIdx].symbolCount++
	} else {
		idx = int(w.lanes[laneIdx].symbolCursor % MaxSymbolSlots)
		w.lanes[laneIdx].symbolCursor++
	}
	ent := &tab[idx]
	*ent = SymbolEntry{
		RawHash:     rawHash,
		FoldHash:    foldHash,
		ByteLen:     byteLen,
		FieldID:     fieldID,
		ScopeID:     scopeID,
		RepeatCount: 1,
		FirstAtomID: w.Ledger.AtomsEmitted,
	}
	copy(ent.InlineBytes[:], prefix)
	return uint8(idx + 1), false, int(byteLen) <= MaxVerifySpanBytes
}

func (w *Workspace) symbolSlotExact(view ViewKind, slot uint8) bool {
	if slot == 0 || int(slot) > MaxSymbolSlots {
		return false
	}
	laneIdx := w.laneIndex(view)
	if slot > w.lanes[laneIdx].symbolCount {
		return false
	}
	return w.lanes[laneIdx].symbols[slot-1].ByteLen <= MaxVerifySpanBytes
}
