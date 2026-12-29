package morpheme

import "github.com/yaklang/minirehs/ragel"

// FieldRequest declares the local facts a consumer needs for one isolated
// value. Words may be the partial projection of an earlier activation.
// SingleView and PreForkDerived require complete transport information.
// The zero value keeps both views available and activates all grammars.
type FieldRequest struct {
	// EffectiveTrack requests only the application grammar and original
	// offsets. Supply complete upstream statistics for exactly this wire
	// field. Only a confirmed declared transform can end the wire lexer.
	// Leave nil for primary tokens, cross-view statistics, vectors, or any
	// diagnostic requiring both the raw and effective interpretations.
	EffectiveTrack                                                *ragel.StreamStats
	Form                                                          ragel.FormSpelling
	Words                                                         *IdentifierField
	Transfer, Hypothesis, Operand, Compact, Columns, Layout, Pair bool
	SingleView, PreForkDerived, StopAfterRetained                 bool
	ActiveGrammars                                                uint32
}

// ReduceField owns the lane selection, observers, physical input, hard
// transport boundary and finish sequence. It never retains the field,
// request or word cursor. For incremental input use Reset and FeedProjected.
func (w *Workspace) ReduceField(raw []byte, mode InputMode, view FieldRequest) {
	w.reduceField(raw, mode, view, nil)
}

func (w *Workspace) reduceField(raw []byte, mode InputMode, view FieldRequest, bound *ragel.RegionFacts) {
	cfg := DefaultConfig()
	cfg.Mode = mode
	cfg.ActiveGrammars = view.ActiveGrammars
	cfg.HypothesisDecode = view.Hypothesis
	cfg.DeclaredOnly = mode != ModePayload
	cfg.StopOnOverflow = true
	cfg.StopAfterRetained = view.StopAfterRetained
	// A literal JSON string may still have an independently escaped
	// operand or line pair. Those observers need the decoder even when
	// the outer JSON layer leaves every byte unchanged.
	privateView := view.Operand || view.Pair || view.Compact || view.Transfer || view.Hypothesis
	if view.SingleView && mode != ModePayload && !privateView && len(raw) <= int(cfg.Budget.MaxDecodeBytes) {
		cfg.EnableDerivedView = false
	} else if view.PreForkDerived && mode != ModePayload && !privateView && len(raw) < int(cfg.Budget.MaxAtoms) {
		cfg.PreForkDerived = true
	}
	w.Reset(cfg)
	// An ASCII spelling cannot leave an unfinished UTF-8 code point.
	// Even one lexical event per input byte is below both budgets here.
	// No shortcut applies to a private decoder or an ambiguous view.
	if st := view.EffectiveTrack; st != nil && !privateView && !view.Columns && !view.Layout &&
		(mode == ModeQuery || mode == ModeForm || mode == ModeJSON) && cfg.EnableDerivedView &&
		st.BytesTotal == len(raw) && st.ValidUTF8 && st.HighBytes == 0 && st.HasDecoded &&
		len(raw) < int(cfg.Budget.MaxAtoms) && len(raw) < int(cfg.Budget.MaxDecodeBytes) {
		w.effectiveOnly = true
	}
	if view.Layout && !view.Hypothesis {
		w.ObserveLayout()
	}
	if view.Columns && !view.Hypothesis {
		w.ObserveColumns()
	}
	if view.Transfer && !view.Hypothesis {
		w.ObserveTextTransfer()
		w.committedText = bound != nil && w.transfer
	}
	if view.Compact && !view.Hypothesis {
		w.ObserveEscapedFormValue()
	} else if view.Operand && !view.Hypothesis {
		w.ObserveEscapedOperand()
	} else if view.Pair && !view.Hypothesis {
		w.ObserveEscapedLinePair()
	}
	w.feedField(raw, view.Words, view.Form)
	if w.committedText {
		k, spelling := 0, ragel.RawView
		if w.DerivedChanged() {
			k = 1
			switch mode {
			case ModeQuery, ModeForm:
				spelling = ragel.FormView
			case ModeJSON:
				spelling = ragel.JSONView
			default:
				w.transfer = false
			}
		}
		if w.transfer {
			t := &w.lanes[k].text
			if !t.Capture(*bound, spelling) {
				w.transfer = false
			}
			if maxBytes := w.cfg.Budget.MaxDecodeBytes; maxBytes != 0 && t.DecodedBytes() > maxBytes {
				w.transfer = false
				w.Status |= StatusOverflowViews | StatusPartial
			}
		}
	}
	if cfg.DeclaredOnly {
		w.InsertTransportBoundary()
	}
	w.Finish()
}

// SelectFieldViews selects literal and early derived lanes using a complete
// physical track. Callers with a clipped or independently mapped input must
// pass nil. Hypotheses, ambiguity and non-ASCII input retain the normal fork.
func SelectFieldViews(mode InputMode, size int, st *ragel.StreamStats, hypothesis, language bool) (single, early bool) {
	if st == nil || st.BytesTotal != size || st.HighBytes != 0 || st.RawByteMask[0]&(1<<8|1<<27) != 0 {
		return
	}
	switch mode {
	case ModeJSON:
		single = st.Backslashes == 0 && !hypothesis
		early = st.Backslashes > 0 && !language && !hypothesis
	case ModeForm, ModeQuery:
		single = st.RawByteMask[0]&(1<<'%'|1<<'+') == 0
		early = !single && !language && !hypothesis && st.HasDecoded && (st.URLEncBytes > 0 || st.QueryPlusDecoded)
	case ModeHTTPField:
		single = true
	}
	return
}
