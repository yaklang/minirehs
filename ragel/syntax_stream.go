package ragel

import (
	"math/bits"
	"unsafe"
)

// SetSyntax enables optional structural summaries on streaming scans. It
// does not change the compiled program, lane ordering or lexical results.
// A zero configuration disables observation. Storage is local to this
// scratch and is reused across fields. Configure only between scans.
func (sc *Scratch) SetSyntax(opts SyntaxOptions) error {
	return sc.SetSyntaxReducer(opts, nil)
}

// SetRawSyntax collects grammar on the original input and its requested
// FieldAlternatives. The separate heuristic decoded and Base64 tracks
// still produce lexical matches, but do not run another grammar. Read
// the results through FieldView or TrackSyntax(TrackRaw). A non-identity
// declared field and IncludeBase64 require SetSyntax. As with SetSyntax,
// configure only between scans. A zero configuration disables observation.
func (sc *Scratch) SetRawSyntax(opts SyntaxOptions) error {
	o, err := opts.limits()
	if err != nil || o.Field != FieldIdentity || o.IncludeBase64 {
		return errSyntaxLimits
	}
	if sc == nil {
		return errRegionState
	}
	sc.configurePlan(o, nil, nil, true)
	return nil
}

// SetSyntaxReducer also installs a reducer on every enabled track.
// A call to SetSyntax clears the previous reducer.
func (sc *Scratch) SetSyntaxReducer(opts SyntaxOptions, reduce TokenReducer) error {
	o, err := opts.limits()
	if err != nil {
		return err
	}
	if sc == nil {
		return errRegionState
	}
	sc.configureSyntax(o, reduce)
	return nil
}

func (sc *Scratch) configureSyntax(o SyntaxOptions, reduce TokenReducer) {
	sc.configurePlan(o, reduce, nil, false)
}

func (sc *Scratch) configurePlan(o SyntaxOptions, reduce TokenReducer, lexReduce LexicalReducer, fieldOnly bool) {
	if o.Languages == 0 {
		o.Field = FieldIdentity
		o.FieldAlternatives = 0
		fieldOnly = false
	}
	sc.rawTrack.configureSyntax(o, reduce, lexReduce, fieldOnly)
	o.FieldAlternatives = 0
	o.SuffixStart = 0
	o.FieldProfile = false
	o.FieldGrams = false
	o.Field = FieldIdentity
	if fieldOnly {
		o.Languages = 0
	}
	if sc.decTrack.trackRuntime != nil {
		sc.decTrackPristine = false
	}
	sc.decTrackClean = false
	sc.decTrack.configure(sc.rawTrack.prog, o, reduce, lexReduce)
	if !o.IncludeBase64 {
		o.Languages = 0
	}
	sc.b64Track.configure(sc.rawTrack.prog, o, reduce, lexReduce)
}

func (tr *derivedTrack) configure(p *Program, o SyntaxOptions, reduce TokenReducer, lexReduce LexicalReducer) {
	if tr.trackRuntime == nil {
		if o.Languages == 0 || p == nil {
			return
		}
		tr.ensure(p)
	}
	tr.configureSyntax(o, reduce, lexReduce, false)
}

func (tr *trackRuntime) configureSyntax(o SyntaxOptions, reduce TokenReducer, lexReduce LexicalReducer, fieldOnly bool) {
	tr.localTokens = false
	tr.lexer = syntaxLexer{}
	tr.fieldLex = fieldLexer{}
	if tr.grammar == nil {
		if o.Languages == 0 {
			return
		}
		tr.grammar = new(SyntaxState)
	}
	tr.grammar.opts = o
	tr.grammar.prepareObservers(o)
	tr.grammar.fieldOnly = fieldOnly
	if o.Languages == 0 {
		reduce = nil
		lexReduce = nil
	}
	tr.grammar.reduce = reduce
	tr.grammar.lexReduce = lexReduce
	tr.grammar.clearAlternativeReducers()
	if tr.grammar.field != nil && tr.grammar.field.dst != nil {
		tr.grammar.field.dst.reduce = nil
	}
	tr.grammar.prepareField()
	tr.grammar.done = false
}

const singleProfile = 1

func (tr *trackRuntime) beginSyntax() {
	s := tr.grammar
	if s.opts.Languages != 0 {
		s.Reset()
		tr.lexer = s.lex
		tr.fieldLex = fieldLexer{mode: s.opts.Field}
		if s.opts.FieldProfile {
			tr.fieldLex.profile = singleProfile
		}
		if s.opts.FieldAlternatives != 0 {
			tr.fieldLex.profile = alternativeProfile
		}
		if s.fieldOnly && s.opts.Field != FieldIdentity {
			tr.fieldLex.only = 1
		}
	}
}

// TrackSyntax returns a borrowed summary in the coordinates of that
// track. Nil means it was not collected or the track was not present.
// Use NormRawRange before comparing a decoded event with a raw event.
// A Base64 track has its own coordinates and no such projection.
func (sc *Scratch) TrackSyntax(track TrackKind) *SyntaxSummary {
	if sc == nil || track > TrackBase64 || sc.rawTrack.lexer.limit == 0 {
		return nil
	}
	tr := sc.trackPtr(track)
	if tr == nil || tr.lexer.limit == 0 || tr.grammar == nil || !tr.grammar.done || tr.fieldLex.only != 0 {
		return nil
	}
	return &tr.grammar.out
}

// One bounded commit can hold 128 three-byte percent escapes.
const maxLocalFieldBytes = 3 * 128

type regionSyntax struct {
	opts         SyntaxOptions
	selectRegion func(index int) bool
	plan         func(index int) SyntaxOptions
	tokenPlan    func(index int) (SyntaxOptions, TokenReducer)
	lexPlan      func(index int) (SyntaxOptions, LexicalReducer)
	fieldOnly    bool
	localTokens  bool
	perSlot      bool
}

// SetPerSlotSyntax restricts the active syntax/token plan to regions explicitly
// flagged with SetNextNeedSyntax before Push*. Unflagged regions skip plan
// callbacks and grammar binding completely.
func (s *RegionScanner) SetPerSlotSyntax(on bool) {
	s.syntax.perSlot = on
}

func (r *regionSyntax) active() bool {
	return r.opts.Languages != 0 || r.plan != nil || r.tokenPlan != nil || r.lexPlan != nil
}

// SetSyntax enables the same observer on selected regions. A nil selector
// observes all fields. The selector runs once per admitted input in its
// original order, before the batch is submitted. It receives the caller's
// index, not the scratch lane index. It must not reenter the scanner.
func (s *RegionScanner) SetSyntax(opts SyntaxOptions, selector func(int) bool) error {
	if s == nil || s.program == nil || s.active() {
		return errRegionState
	}
	o, err := opts.limits()
	if err != nil {
		return err
	}
	if o.Languages == 0 {
		// A plan can be replaced between batches, including a switch
		// between unconditional and per-slot selection. Release each
		// physical lane that still holds an observer or a reducer.
		for dirty := s.syntaxDirtyMask; dirty != 0; dirty &= dirty - 1 {
			i := bits.TrailingZeros64(dirty)
			if i < len(s.lanes) {
				s.lanes[i].configureSyntax(o, nil)
			} else {
				s.arena.lanes[i].configureSyntax(o, nil)
			}
		}
		s.syntaxDirtyMask = 0
		s.syntax = regionSyntax{}
		return nil
	}
	s.syntax = regionSyntax{opts: o, selectRegion: selector}
	return nil
}

// SetSyntaxPlan selects a grammar set, encoding and budgets for each
// admitted field. It replaces SetSyntax. A nil plan disables collection.
// The callback has the same lifetime and ordering rules as the selector
// in SetSyntax. Invalid options abort the batch before its first visit.
func (s *RegionScanner) SetSyntaxPlan(plan func(index int) SyntaxOptions) error {
	if plan == nil {
		return s.SetSyntax(SyntaxOptions{}, nil)
	}
	if s == nil || s.program == nil || s.active() {
		return errRegionState
	}
	s.syntax = regionSyntax{plan: plan}
	return nil
}

// SetTokenPlan selects a syntax budget and an optional token reducer per
// region. It replaces SetSyntaxPlan and follows its ordering and lifetime
// rules. Use SyntaxTokens to collect only lexical relations.
func (s *RegionScanner) SetTokenPlan(plan func(index int) (SyntaxOptions, TokenReducer)) error {
	if plan == nil {
		return s.SetSyntaxPlan(nil)
	}
	if s == nil || s.program == nil || s.active() {
		return errRegionState
	}
	s.syntax = regionSyntax{tokenPlan: plan}
	return nil
}

// SetFieldTokenPlan runs one grammar and reducer per selected field.
// For FieldIdentity, use TrackSyntax(TrackRaw) and TrackReduction(TrackRaw).
// For any field encoding, use FieldSyntax and FieldReduction instead, even
// if no byte changed. A malformed field yields the same partial projection
// as SetTokenPlan. The raw, normalized and Base64 lexical scans are unchanged.
// IncludeBase64 and additional FieldAlternatives are invalid for this
// plan. A nil plan disables collection.
func (s *RegionScanner) SetFieldTokenPlan(plan func(index int) (SyntaxOptions, TokenReducer)) error {
	if err := s.SetTokenPlan(plan); err != nil {
		return err
	}
	s.syntax.fieldOnly = plan != nil
	return nil
}

// SetLocalFieldTokenPlan is like SetFieldTokenPlan for reducers that
// read only the token and their own registers, and modify only those
// registers. They must not depend on interleaving with other callbacks.
// Each field still receives its tokens in order, before its region visit.
// A nil plan disables collection.
func (s *RegionScanner) SetLocalFieldTokenPlan(plan func(index int) (SyntaxOptions, TokenReducer)) error {
	if err := s.SetFieldTokenPlan(plan); err != nil {
		return err
	}
	s.syntax.localTokens = plan != nil
	return nil
}

// SetLexicalPlan selects a syntax budget and a single-pass LexicalReducer per region.
func (s *RegionScanner) SetLexicalPlan(plan func(index int) (SyntaxOptions, LexicalReducer)) error {
	if plan == nil {
		return s.SetSyntaxPlan(nil)
	}
	if s == nil || s.program == nil || s.active() {
		return errRegionState
	}
	s.syntax = regionSyntax{lexPlan: plan}
	return nil
}

// SetFieldLexicalPlan selects one field-scoped grammar and LexicalReducer per region.
func (s *RegionScanner) SetFieldLexicalPlan(plan func(index int) (SyntaxOptions, LexicalReducer)) error {
	if err := s.SetLexicalPlan(plan); err != nil {
		return err
	}
	s.syntax.fieldOnly = plan != nil
	return nil
}

// SetLocalFieldLexicalPlan restricts LexicalReducer execution to declared field spans.
func (s *RegionScanner) SetLocalFieldLexicalPlan(plan func(index int) (SyntaxOptions, LexicalReducer)) error {
	if err := s.SetFieldLexicalPlan(plan); err != nil {
		return err
	}
	s.syntax.localTokens = plan != nil
	return nil
}

func (s *RegionScanner) selectSyntax(lanes []*Scratch) error {
	return s.selectSyntaxItems(lanes, s.ids[:len(lanes)], s.data[:len(lanes)], s.decoding, nil)
}

func (s *RegionScanner) selectSyntaxItemsArena(lanes []*Scratch, ids []int, data [][]byte, modes []regionMode) error {
	return s.selectSyntaxItems(lanes, ids, data, 0, modes)
}

func (s *RegionScanner) selectSyntaxItems(lanes []*Scratch, ids []int, data [][]byte, packedModes regionModes, sliceModes []regionMode) error {
	perSlot := s.syntax.perSlot
	if perSlot && s.syntaxDirtyMask == 0 {
		anyNeed := false
		if sliceModes != nil {
			for i := range lanes {
				if sliceModes[i]&regionNeedSyntax != 0 {
					anyNeed = true
					break
				}
			}
		} else {
			const allNeedBits = (regionModes(regionNeedSyntax) << 0) |
				(regionModes(regionNeedSyntax) << 8) |
				(regionModes(regionNeedSyntax) << 16) |
				(regionModes(regionNeedSyntax) << 24) |
				(regionModes(regionNeedSyntax) << 32) |
				(regionModes(regionNeedSyntax) << 40) |
				(regionModes(regionNeedSyntax) << 48) |
				(regionModes(regionNeedSyntax) << 56)
			anyNeed = (packedModes & allNeedBits) != 0
		}
		if !anyNeed {
			return nil
		}
	}
	for i, sc := range lanes {
		var o SyntaxOptions
		var reduce TokenReducer
		var lexReduce LexicalReducer
		slotNeeds := true
		if perSlot {
			if sliceModes != nil {
				slotNeeds = (sliceModes[i] & regionNeedSyntax) != 0
			} else {
				slotNeeds = (packedModes.at(i) & regionNeedSyntax) != 0
			}
		}
		if slotNeeds {
			o = s.syntax.opts
			if s.syntax.plan != nil || s.syntax.tokenPlan != nil || s.syntax.lexPlan != nil {
				switch {
				case s.syntax.lexPlan != nil:
					o, lexReduce = s.syntax.lexPlan(ids[i])
				case s.syntax.tokenPlan != nil:
					o, reduce = s.syntax.tokenPlan(ids[i])
				default:
					o = s.syntax.plan(ids[i])
				}
				var err error
				o, err = o.limits()
				if err != nil {
					return err
				}
				if (s.syntax.fieldOnly || o.LocalField) && (o.IncludeBase64 || o.FieldAlternatives != 0) {
					return errSyntaxLimits
				}
			} else if selectRegion := s.syntax.selectRegion; selectRegion != nil && !selectRegion(ids[i]) {
				o.Languages = 0
			}
		}
		fieldOnly := s.syntax.fieldOnly || o.LocalField
		localTok := (s.syntax.localTokens || o.LocalField) && (reduce != nil || lexReduce != nil) && o.Languages != 0 &&
			!o.FieldProfile && len(data[i]) <= maxLocalFieldBytes
		// Input order may differ from scratch order after long-lane placement.
		bit := uint64(1) << sc.regionLaneIndex
		if o.Languages == 0 {
			if s.syntaxDirtyMask&bit == 0 {
				continue
			}
			s.syntaxDirtyMask &^= bit
		} else {
			s.syntaxDirtyMask |= bit
			if st := sc.rawTrack.grammar; st != nil && st.opts == o && st.fieldOnly == fieldOnly &&
				*(*uintptr)(unsafe.Pointer(&reduce)) == *(*uintptr)(unsafe.Pointer(&st.reduce)) &&
				*(*uintptr)(unsafe.Pointer(&lexReduce)) == *(*uintptr)(unsafe.Pointer(&st.lexReduce)) {
				sc.rawTrack.localTokens = localTok
				continue
			}
		}
		sc.configurePlan(o, reduce, lexReduce, fieldOnly)
		// Keep the synchronous lexer for large fields and observers that
		// need the profile queue. This choice belongs to this input only.
		sc.rawTrack.localTokens = localTok
	}
	return nil
}
