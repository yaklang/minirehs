package morpheme

import (
	"github.com/yaklang/minirehs/internal/regionbridge"
	"github.com/yaklang/minirehs/ragel"
)

// ProveRegionLimits runs Limit proof on a complete active RegionOutput without
// exposing raw or decoded slices to external callers.
func ProveRegionLimits(out ragel.RegionOutput, mode InputMode, fullStats bool, words *IdentifierField, exactNext bool) bool {
	v := out.BorrowView(regionbridge.Access{})
	if !v.OK {
		return false
	}
	var st *ragel.StreamStats
	if fullStats {
		st = (*ragel.StreamStats)(v.RawStats)
	}
	return ProveFieldLimits(v.Raw, mode, st, (*ragel.Scratch)(v.Lane), words, exactNext)
}

// RegionOverflows reports whether StatsProveLimits fails to certify bounded
// morpheme execution on a complete active RegionOutput.
func RegionOverflows(out ragel.RegionOutput, mode InputMode) bool {
	v := out.BorrowView(regionbridge.Access{})
	if !v.OK {
		return false
	}
	return !StatsProveLimits(len(v.Raw), mode, (*ragel.StreamStats)(v.RawStats))
}

// DeclaredRegionOverflows runs DeclaredFieldOverflowsWithForm over an active
// RegionOutput without exposing byte slices outside minirehs.
func DeclaredRegionOverflows(ws *Workspace, out ragel.RegionOutput, mode InputMode, fullStats bool, words *IdentifierField, form ragel.FormSpelling) bool {
	if ws == nil {
		return false
	}
	v := out.BorrowView(regionbridge.Access{})
	if !v.OK {
		return false
	}
	var st *ragel.StreamStats
	if fullStats {
		st = (*ragel.StreamStats)(v.RawStats)
	}
	single, _ := SelectFieldViews(mode, len(v.Raw), st, false, false)
	return ws.DeclaredFieldOverflowsWithForm(v.Raw, mode, single, words, form)
}

// ReduceRegion executes Workspace.ReduceField over a complete active RegionOutput.
func ReduceRegion(ws *Workspace, out ragel.RegionOutput, mode InputMode, req FieldRequest) bool {
	if ws == nil {
		return false
	}
	v := out.BorrowView(regionbridge.Access{})
	if !v.OK {
		return false
	}
	ws.ReduceField(v.Raw, mode, req)
	return true
}

// ReduceRegionSpan executes Workspace.ReduceField over raw[from:to] (or the
// normalized track when useNormalized is true) inside an active RegionOutput.
func ReduceRegionSpan(ws *Workspace, out ragel.RegionOutput, useNormalized bool, from, to int, mode InputMode, req FieldRequest) bool {
	if ws == nil || from < 0 {
		return false
	}
	v := out.BorrowView(regionbridge.Access{})
	if !v.OK {
		return false
	}
	view := v.Raw
	if useNormalized {
		view = v.Norm
	}
	if to < 0 {
		to = len(view)
	}
	if from > to || to > len(view) {
		return false
	}
	ws.ReduceField(view[from:to], mode, req)
	return true
}

// BeginRegionActivation binds an IdentifierField to an active delivered region's
// raw or normalized spelling without exposing byte slices outside minirehs.
func BeginRegionActivation(plan *IdentifierPlan, out ragel.RegionOutput, useNormalized bool, buf *ragel.LexemeBuffer, work *ragel.LexemeWork) (IdentifierField, bool) {
	if plan == nil {
		return IdentifierField{}, false
	}
	v := out.BorrowView(regionbridge.Access{})
	if !v.OK {
		return IdentifierField{}, false
	}
	sc := (*ragel.Scratch)(v.Lane)
	if useNormalized {
		return plan.BeginNormalized(v.Raw, sc, buf, work)
	}
	var runs ragel.RunIndex
	if sc != nil {
		runs = sc.TrackRuns(ragel.TrackRaw)
	}
	return plan.BeginField(v.Raw, 0, runs, buf, work), true
}

// RegionJSONKeys projects structural JSON key/string facts from an active
// delivered region's raw or normalized view. Pass from=0, to=-1 for the whole view.
func RegionJSONKeys(words *IdentifierField, plan *ragel.JSONKeyPlan, out ragel.RegionOutput, from, to int, useNormalized, layout bool) (ragel.JSONKeyFacts, bool) {
	if words == nil || plan == nil {
		return ragel.JSONKeyFacts{}, false
	}
	v := out.BorrowView(regionbridge.Access{})
	if !v.OK {
		return ragel.JSONKeyFacts{}, false
	}
	view := v.Raw
	if useNormalized {
		view = v.Norm
	}
	if to < 0 {
		to = len(view)
	}
	if from < 0 || from > to || to > len(view) {
		return ragel.JSONKeyFacts{}, false
	}
	return words.JSONKeys(plan, view[from:to], layout)
}

// ProjectRegionJSONKeys projects JSON key facts from an active RegionOutput,
// falling back to direct standalone projection when no shared IdentifierField matches.
func ProjectRegionJSONKeys(words *IdentifierField, plan *ragel.JSONKeyPlan, out ragel.RegionOutput, from, to int, useNormalized, layout bool) (ragel.JSONKeyFacts, bool) {
	if plan == nil {
		return ragel.JSONKeyFacts{}, false
	}
	v := out.BorrowView(regionbridge.Access{})
	if !v.OK {
		return ragel.JSONKeyFacts{}, false
	}
	view := v.Raw
	if useNormalized {
		view = v.Norm
	}
	if to < 0 {
		to = len(view)
	}
	if from < 0 || from > to || to > len(view) {
		return ragel.JSONKeyFacts{}, false
	}
	if words != nil {
		if facts, ok := words.JSONKeys(plan, view[from:to], layout); ok {
			return facts, true
		}
	}
	return plan.Project(view[from:to], layout), true
}

// ActivateRegion runs IdentifierPlan activation over an active RegionOutput
// without exposing its byte slice to the caller.
func ActivateRegion(plan *IdentifierPlan, out ragel.RegionOutput, useNormalized bool, jsonKeys *ragel.JSONKeyPlan, quotedJSONKeys bool, actPlan *ragel.ActivationPlan, symbolPlan *ragel.SymbolPlan, hits *[]ragel.ActivationHit) (uint32, bool) {
	if plan == nil || actPlan == nil {
		return 0, false
	}
	field, ok := BeginRegionActivation(plan, out, useNormalized, nil, nil)
	if !ok {
		return 0, false
	}
	if jsonKeys != nil {
		field.RequestJSONKeys(jsonKeys, quotedJSONKeys)
	}
	return field.Activate(actPlan, symbolPlan, hits)
}

// MayHaveRegionTextTransfer runs MayHaveTextTransferASCII on an active region's
// raw or decoded spelling without leaking the slice to the caller.
func MayHaveRegionTextTransfer(out ragel.RegionOutput, useDecoded bool) bool {
	v := out.BorrowView(regionbridge.Access{})
	if !v.OK {
		return false
	}
	view := v.Raw
	if useDecoded {
		view = v.Norm
	}
	return len(view) > 0 && MayHaveTextTransferASCII(view)
}
