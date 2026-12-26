package morpheme

// Distinguish a guarded branch from a callee with the same spelling.
// Neither a member access nor a standalone call has the choice opener.
func (ln *laneState) startsGuard(open Atom) bool {
	if ln.ringCount < 3 {
		return false
	}
	idx := (int(ln.ringHead) + AtomRingSize - 2) % AtomRingSize
	left := ln.atomRing[(idx+AtomRingSize-1)%AtomRingSize]
	return left.Roles&RoleChoice != 0 && left.FieldID == open.FieldID && ln.atomRing[idx].Roles&RoleGuard != 0 && !ln.boundRing[idx].BlocksReduction()
}

// ProjectedChoice describes a closed, two-arm choice with a comparison
// guard. The group can be a scalar input of the comparison or the choice
// can itself be a grouped operand of an enclosing projection. Truth
// belongs to the guard only. No branch is executed or interpolated.
type ProjectedChoice struct {
	RawStart, RawEnd              uint32
	GuardStart, GuardEnd          uint32
	View                          ViewKind
	Truth                         EvalTruth
	Nested, ScalarInput, Detached bool
}

// EffectiveProjectedChoice joins retained roles, groups and comparisons
// from the same field. Incomplete prefix retention is insufficient. This
// reduction uses no lookahead on the input stream and reads no text.
func (w *Workspace) EffectiveProjectedChoice() (ProjectedChoice, bool) {
	a, b, _, ok := w.CompleteSymbolicField()
	if !ok || len(a) < 11 || a[0].Roles&(RoleProjection|RoleParenOpen) == 0 {
		return ProjectedChoice{}, false
	}
	out := ProjectedChoice{Detached: a[0].Roles&RoleParenOpen != 0}
	for i, t := range a {
		if t.Flags&AtomFlagComplete == 0 || t.FieldID != 0 || b[i].BlocksReduction() ||
			t.Kind == AtomCommentBoundary || t.Kind == AtomInvalidEncoding || t.Kind == AtomStatementBoundary ||
			t.Flags&AtomFlagContainsEscape != 0 {
			return ProjectedChoice{}, false
		}
	}
	end := len(a)
	if a[end-1].Roles&RoleParenClose != 0 {
		out.Nested = !out.Detached
		end--
	} else if out.Detached {
		return ProjectedChoice{}, false
	}
	// Both arms are single leaves. A second branch, unmatched
	// terminator or adjacent trailing expression cannot supply evidence.
	then := end - 5
	if a[then].Roles&RoleConsequent == 0 || a[then+2].Roles&RoleAlternative == 0 || a[then+4].Roles&RoleEnd == 0 ||
		!choiceLeaf(a[then+1], out.Detached) || !choiceLeaf(a[then+3], out.Detached) {
		return ProjectedChoice{}, false
	}
	start := 0
	if out.Nested {
		// Require an already completed source and exactly one parent
		// group. Intervening qualifiers can only be names and numbers.
		source := uint32(0)
		for _, p := range w.EffectiveProjections() {
			if p.RawStart == a[0].RawStart && p.Source {
				source = p.RawEnd
				break
			}
		}
		if source == 0 {
			return ProjectedChoice{}, false
		}
		for start < then && a[start].RawEnd <= source {
			start++
		}
		for start < then && (a[start].IsIdentifierLike() || a[start].Kind == AtomInteger) {
			start++
		}
		if start >= then || a[start].Roles&RoleParenOpen == 0 {
			return ProjectedChoice{}, false
		}
		start++
	}
	if then-start < 6 || !out.Detached && a[start].Roles&RoleProjection == 0 || a[start+1].Roles&RoleChoice == 0 || a[start+2].Roles&RoleGuard == 0 {
		return ProjectedChoice{}, false
	}
	test := a[start+3 : then]
	out.RawStart, out.RawEnd, out.View = a[start].RawStart, a[end-1].RawEnd, a[start].View
	out.GuardStart, out.GuardEnd = test[0].RawStart, test[len(test)-1].RawEnd
	for _, c := range w.EffectiveComposites() {
		if c.FieldID != 0 || c.Flags&(CompFlagComplete|CompFlagInsideDocFence) != CompFlagComplete {
			continue
		}
		if c.RawStart != out.GuardStart || c.RawEnd != out.GuardEnd {
			if c.Kind != CompNumericComparison || len(test) < 5 || test[0].Roles&RoleParenOpen == 0 || test[len(test)-1].Roles&RoleParenClose == 0 ||
				c.RawStart != test[1].RawStart || c.RawEnd != test[len(test)-2].RawEnd {
				continue
			}
		}
		switch c.Kind {
		case CompNumericComparison:
			out.Truth = c.Truth
		case CompBinaryComparison:
			// A single projected constant has no source or free symbol.
			// Reuse the same numeric lattice as ordinary comparisons.
			if len(test) != 6 {
				continue
			}
			var l, r Atom
			switch {
			case groupedConstant(test[:4]) && test[4].Roles&RoleCmpOp != 0:
				l, r = test[2], test[5]
			case groupedConstant(test[2:]) && test[1].Roles&RoleCmpOp != 0:
				l, r = test[0], test[4]
			default:
				continue
			}
			if !l.IsNumeric() || !r.IsNumeric() {
				continue
			}
			_, out.Truth, _ = w.evaluateComparison(abstractValueFromAtom(l), c.Op, abstractValueFromAtom(r))
			out.ScalarInput = true
		default:
			continue
		}
		return out, true
	}
	return ProjectedChoice{}, false
}

func groupedConstant(a []Atom) bool {
	return a[0].Roles&RoleParenOpen != 0 && a[1].Roles&RoleProjection != 0 && a[2].IsNumeric() && a[3].Roles&RoleParenClose != 0
}

func choiceLeaf(a Atom, symbols bool) bool {
	return symbols && a.Kind == AtomIdentifier || a.Kind == AtomStringLiteralCandidate || a.IsNumeric() && a.Kind != AtomNumberSequence && a.Flags&AtomFlagFiniteExact != 0 || a.Roles&(RoleBoolLiteral|RoleNullLiteral) != 0
}
