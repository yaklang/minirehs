package ragel

import (
	"math/bits"
	"sync"
)

// FieldSet selects independent decoders with one bit per FieldEncoding.
// Use 1<<FieldPercent | 1<<FieldForm to request two views. The original
// field is retained automatically, so bit zero is reserved.
type FieldSet uint8

const AllFieldEncodings FieldSet = (1 << (FieldHTMLReferences + 1)) - 2

// alternativeProfile matches RAGEL_FIELD_ALTERNATIVES. In this mode the
// C kernel reports the committed range instead of batching syntax tokens.
// The same lexer in Go handles the raw and all requested interpretations.
const alternativeProfile = 2

// FieldView borrows one interpretation until the next reset or scan.
// Syntax, byte observations and ranges all describe the same bytes.
// Mapping is nil on the raw view. Its absence on a raw view does not
// indicate incomplete coverage. Check decoder errors, limits and syntax
// status independently. A successfully decoded value need not be the
// interpretation used by the application.
type FieldView struct {
	Summary              *SyntaxSummary
	Mapping              *FieldSyntax
	Profile              *FieldProfile
	Grams                *FieldGrams
	Sequence             *SyntaxSequence
	Footprint            *SyntaxFootprint
	SQLRelations         *SQLRelations
	MarkupRelations      *MarkupRelationSet
	JavaScriptRelations  *JavaScriptRelationSet
	StandaloneJavaScript StandaloneJavaScript
	HTMLAttributes       *HTMLAttributeSet
	ResourceRelations    *ResourceRelationSet
	XMLContent           *XMLContentSet
	Inner                *InnerSummary
	Reduction            *TokenRegisters
}

// FieldView returns the raw, declared or explicitly requested alternative
// view. Unavailable observers inside a view have their zero values.
func (s *SyntaxState) FieldView(mode FieldEncoding) (FieldView, bool) {
	if s == nil || !s.done || mode > FieldHTMLReferences {
		return FieldView{}, false
	}
	target := s
	var mapping *FieldSyntax
	var state *fieldProfileState
	switch {
	case mode == FieldIdentity:
		if s.fieldOnly && s.opts.Field != FieldIdentity {
			return FieldView{}, false
		}
		if s.opts.Field == FieldIdentity && s.opts.FieldProfile {
			state = s.profile
		} else if s.opts.FieldAlternatives != 0 {
			state = &s.alternatives.raw
		}
	case mode == s.opts.Field:
		mapping = s.FieldSyntax()
		if s.opts.FieldProfile {
			state = s.profile
		}
		if mapping.Summary != &s.out {
			target = s.fieldTarget()
		}
	case s.opts.FieldAlternatives&(1<<mode) != 0:
		f := s.alternatives.lanes[mode]
		mapping = &f.field.view
		state = &f.profile
		if mapping.Summary != &s.out {
			if s.alternatives.sharedPercent&(1<<mode) != 0 {
				target, _, _ = s.percentSource()
			} else {
				target = f.parser
			}
		}
	default:
		return FieldView{}, false
	}
	var profile *FieldProfile
	var grams *FieldGrams
	if state != nil {
		profile = &state.out
		if state.collectGrams {
			grams = s.gramView(state, mode)
		}
	}
	return FieldView{
		Summary: &target.out, Mapping: mapping, Profile: profile, Grams: grams,
		Sequence: target.Sequence(), Footprint: target.Footprint(),
		SQLRelations: target.SQLRelations(), MarkupRelations: target.MarkupRelations(),
		JavaScriptRelations:  target.JavaScriptRelations(),
		StandaloneJavaScript: target.StandaloneJavaScript(),
		HTMLAttributes:       target.HTMLAttributes(), XMLContent: target.XMLContent(),
		ResourceRelations: target.ResourceRelations(),
		Inner:             target.InnerSyntax(), Reduction: target.Reduction(),
	}, true
}

// FieldView has the same lifetime as TrackSyntax. Only the raw input
// track originates context-specific views.
func (sc *Scratch) FieldView(mode FieldEncoding) (FieldView, bool) {
	if sc == nil || sc.rawTrack.lexer.limit == 0 {
		return FieldView{}, false
	}
	return sc.rawTrack.grammar.FieldView(mode)
}

type fieldAlternative struct {
	field   syntaxFieldState
	profile fieldProfileState
	parser  *SyntaxState
}

type fieldAlternatives struct {
	suffix *SyntaxState
	skip   uint32
	// The three live sets partition enabledMask. Failed decoders keep
	// their prefix for Finish, but can never accept another input byte.
	enabledMask, pendingMask, activeMask, failedMask FieldSet
	// Active or failed Form and DoublePercent lanes that have so far
	// emitted exactly the same stream and edits as Percent.
	sharedPercent FieldSet
	// Original-prefix statistics are needed only until every possible
	// fork has occurred. Zero also disables reuse for partial scans.
	reusePending           FieldSet
	rawGrams, percentGrams gramGroup
	raw                    fieldProfileState
	lanes                  [FieldHTMLReferences + 1]*fieldAlternative
}

// There are two possible shared streams, the original and a decoded
// percent prefix. A group owns exactly one unexposed copy until its last
// reader. No backing array handed to a caller can be a source afterwards.
type gramGroup struct {
	mu      sync.Mutex
	owner   *fieldProfileState
	pending FieldSet // unpublished siblings other than the owner
}

func (s *SyntaxState) gramView(p *fieldProfileState, mode FieldEncoding) *FieldGrams {
	g := p.group
	if g == nil {
		return &p.grams.out
	}
	// Multiple readers may inspect a finished observer concurrently.
	g.mu.Lock()
	if g.pending&(1<<mode) != 0 {
		p.copyGrams(g.owner)
		g.pending &^= 1 << mode
	} else if g.owner == p && g.pending != 0 {
		// The owner is requested first. Move the unmodified copy to
		// one pending sibling before publishing a writable pointer.
		next := FieldEncoding(bits.TrailingZeros8(uint8(g.pending)))
		q := s.profile
		if next != s.opts.Field {
			q = &s.alternatives.lanes[next].profile
		}
		q.copyGrams(p)
		g.owner = q
		g.pending &= g.pending - 1
	}
	g.mu.Unlock()
	return &p.grams.out
}

func (p *fieldProfileState) copyGrams(src *fieldProfileState) {
	if p.grams == nil {
		p.grams = new(fieldGramState)
	}
	p.grams.out = src.grams.out
}

// Keep one definition of a decoder's first distinguishing byte. In
// particular the Base64 decoder participates from the very first byte.
var fieldTriggers = func() (table [256]FieldSet) {
	for b := range table {
		for mode := FieldPercent; mode <= FieldHTMLReferences; mode++ {
			if startsField(mode, byte(b)) {
				table[b] |= 1 << mode
			}
		}
	}
	return
}()

func (s *SyntaxState) clearAlternativeReducers() {
	if s.alternatives == nil {
		return
	}
	for _, f := range s.alternatives.lanes {
		if f != nil && f.parser != nil {
			f.parser.reduce = nil
		}
	}
}

func (s *SyntaxState) prepareAlternatives() {
	if s.opts.FieldAlternatives == 0 {
		return
	}
	if s.alternatives == nil {
		s.alternatives = new(fieldAlternatives)
	}
	s.clearAlternativeReducers()
	a := s.alternatives
	a.enabledMask = s.opts.FieldAlternatives &^ (1 << s.opts.Field)
	a.pendingMask, a.activeMask, a.failedMask = a.enabledMask, 0, 0
	a.sharedPercent, a.reusePending = 0, 0
	a.rawGrams.pending, a.percentGrams.pending = 0, 0
	if s.opts.SuffixStart != 0 {
		a.resetSuffix(s.opts)
	}
	if s.opts.Field != FieldIdentity {
		a.raw.reset(s.opts.FieldGrams)
	}
	for modes := a.enabledMask; modes != 0; modes &= modes - 1 {
		mode := FieldEncoding(bits.TrailingZeros8(uint8(modes)))
		f := a.lanes[mode]
		if f == nil {
			f = new(fieldAlternative)
			a.lanes[mode] = f
		}
		f.field.resetDecoder(mode, s.opts.MaxFieldEdits)
	}
}

func (s *SyntaxState) declaredLexer() *fieldLexer {
	if s.opts.Field == FieldIdentity {
		return nil
	}
	return &s.field.decoder
}

// Fork before any observer consumes the distinguishing byte, so the
// unfinished token, parser stacks, profile and grams have one boundary.
// Only the primary stream calls the normal syntax callback.
func (s *SyntaxState) activateAlternatives(start FieldSet, prefix *fieldProfileState, b byte) {
	a := s.alternatives
	a.pendingMask &^= start
	a.activeMask |= start
	// A user reducer can have side effects. Keep its independent event
	// streams even if their byte sequences coincide.
	if b == '%' && (start&(1<<FieldPercent) != 0 || s.opts.Field == FieldPercent) && s.reduce == nil {
		a.sharedPercent = start & (1<<FieldForm | 1<<FieldDoublePercent)
		start &^= a.sharedPercent
	}
	for modes := start; modes != 0; modes &= modes - 1 {
		mode := FieldEncoding(bits.TrailingZeros8(uint8(modes)))
		a.lanes[mode].fork(mode, s, prefix)
	}
}

func (f *fieldAlternative) fork(mode FieldEncoding, src *SyntaxState, prefix *fieldProfileState) {
	if f.parser == nil {
		f.parser = new(SyntaxState)
	}
	d := f.parser
	d.prepareObservers(src.opts)
	src.forkInto(d)
	f.profile.fork(prefix)
	d.opts.Field, d.opts.FieldProfile = mode, true
	// The declared parser does not own the profile of its decoder.
	d.opts.FieldGrams = prefix.collectGrams
	d.profile, d.field, d.fieldOnly = &f.profile, &f.field, true
}

// Percent may be the declared decoder or an alternative. In the former
// case the parent owns the profile and mapping, and the child parses
// the decoded bytes.
func (s *SyntaxState) percentSource() (*SyntaxState, *fieldProfileState, *FieldSyntax) {
	if s.opts.Field == FieldPercent {
		return s.fieldTarget(), s.profile, &s.field.view
	}
	p := s.alternatives.lanes[FieldPercent]
	return p.parser, &p.profile, &p.field.view
}

// Form changes a literal + only outside an escape. DoublePercent starts
// the inner decoder only when the outer decoder is about to emit '%'.
// Fork before that byte, including the pending token, decoder and edits.
func (s *SyntaxState) splitPercent(b byte, declared *fieldLexer) {
	a := s.alternatives
	l := declared
	if s.opts.Field != FieldPercent {
		l = &a.lanes[FieldPercent].field.decoder
	}
	var mode FieldEncoding
	switch {
	case b == '+' && l.state == fieldText:
		mode = FieldForm
	case b == '5' && l.state == fieldHex4 && l.value == 2:
		mode = FieldDoublePercent
	default:
		return
	}
	if a.sharedPercent&(1<<mode) == 0 {
		return
	}
	a.sharedPercent &^= 1 << mode
	f := a.lanes[mode]
	parser, profile, view := s.percentSource()
	f.field.decoder = *l
	f.field.view.copyFrom(view)
	f.field.decoder.mode, f.field.view.Encoding = mode, mode
	f.fork(mode, parser, profile)
}

func (s *SyntaxState) rawProfile() *fieldProfileState {
	if s.opts.Field != FieldIdentity && s.opts.FieldAlternatives != 0 {
		return &s.alternatives.raw
	}
	return s.profile
}

// At the last native commit the byte set covers the complete field.
// Exclude only decoders that cannot possibly fork in that final span.
// The table is derived from startsField, including unconditional Base64.
var fieldTriggerBits = func() (m [FieldHTMLReferences + 1][4]uint64) {
	for b, modes := range fieldTriggers {
		for ; modes != 0; modes &= modes - 1 {
			m[bits.TrailingZeros8(uint8(modes))][b>>6] |= uint64(1) << (b & 63)
		}
	}
	return
}()

func (s *SyntaxState) finalFieldSpan(seen [4]uint64) {
	a := s.alternatives
	for mask := a.reusePending; mask != 0; mask &= mask - 1 {
		i := bits.TrailingZeros8(uint8(mask))
		m := &fieldTriggerBits[i]
		if m[0]&seen[0]|m[1]&seen[1]|m[2]&seen[2]|m[3]&seen[3] == 0 {
			a.reusePending &^= 1 << i
		}
	}
	if a.reusePending == 0 {
		s.rawProfile().reuseRaw = true
	}
}

func (s *SyntaxState) pushAlternatives(b byte, raw *syntaxLexer, declared *fieldLexer) {
	a := s.alternatives
	prefix := s.rawProfile()
	i := prefix.out.Bytes
	if start := a.pendingMask & fieldTriggers[b]; start != 0 {
		s.activateAlternatives(start, prefix, b)
	}
	if a.sharedPercent != 0 && (b == '+' || b == '5') {
		s.splitPercent(b, declared)
	}
	for modes := a.activeMask &^ a.sharedPercent; modes != 0; modes &= modes - 1 {
		mode := FieldEncoding(bits.TrailingZeros8(uint8(modes)))
		f := a.lanes[mode]
		l := &f.field.decoder
		l.push(b, i, raw, f.parser)
		if l.state == fieldFailed {
			failed := FieldSet(1 << mode)
			if mode == FieldPercent {
				failed |= a.sharedPercent
			}
			a.activeMask &^= failed
			a.failedMask |= failed
		}
	}
	if s.opts.Field != FieldIdentity && declared.state != fieldFailed {
		if declared.state != fieldPrefix {
			declared.push(b, i, raw, s)
		} else if fieldTriggers[b]&(1<<declared.mode) != 0 {
			s.profile.fork(prefix)
			declared.push(b, i, raw, s)
		}
		if declared.state == fieldFailed && s.opts.Field == FieldPercent {
			a.activeMask &^= a.sharedPercent
			a.failedMask |= a.sharedPercent
		}
	}
	// Every new lane now has the exact state preceding b. Later splits
	// of the shared percent group copy its own decoded state.
	if a.reusePending&fieldTriggers[b] != 0 {
		a.reusePending &^= fieldTriggers[b]
		prefix.reuseRaw = a.reusePending == 0
	}
	prefix.push(b)
	raw.push(b, i, s)
}

func (s *SyntaxState) finishAlternatives() {
	if s.opts.SuffixStart != 0 {
		s.finishSuffix()
	}
	a := s.alternatives
	p := s.profile
	if s.opts.Field != FieldIdentity {
		p = &a.raw
	}
	for modes := a.pendingMask; modes != 0; modes &= modes - 1 {
		mode := FieldEncoding(bits.TrailingZeros8(uint8(modes)))
		f := a.lanes[mode]
		f.field.view.Summary = &s.out
		f.field.view.Mapped = p.out.Bytes
		f.profile.snapshot(p, mode, &a.rawGrams)
	}
	for modes := (a.activeMask | a.failedMask) &^ a.sharedPercent; modes != 0; modes &= modes - 1 {
		mode := FieldEncoding(bits.TrailingZeros8(uint8(modes)))
		f := a.lanes[mode]
		l := &f.field.decoder
		d := f.parser
		d.out.Bytes = s.out.Bytes
		d.finishField(l, s.out.Bytes > uint64(s.opts.MaxBytes))
		d.finishProfile()
	}
	for modes := a.sharedPercent; modes != 0; modes &= modes - 1 {
		mode := FieldEncoding(bits.TrailingZeros8(uint8(modes)))
		f := a.lanes[mode]
		_, profile, view := s.percentSource()
		f.field.view.copyFrom(view)
		f.field.view.Encoding = mode
		f.profile.snapshot(profile, mode, &a.percentGrams)
	}
}

// Both stream kernels feed committed bytes to the same scheduler.
func pushFieldBytes(s *SyntaxState, chunk []byte, raw *syntaxLexer, declared *fieldLexer) {
	if s.opts.SuffixStart != 0 {
		for _, b := range chunk {
			s.pushWithSuffix(b, raw, declared)
		}
		return
	}
	a, p := s.alternatives, s.rawProfile()
	var declaredMask FieldSet
	if s.opts.Field != FieldIdentity {
		declaredMask = 1 << s.opts.Field
	}
	// While every surviving decoder shares the original prefix, only
	// the raw observer consumes ordinary bytes. A trigger forks before the
	// byte is consumed. An active decoder must see every subsequent byte.
	for _, b := range chunk {
		if a.activeMask|(a.pendingMask|declaredMask)&fieldTriggers[b] != 0 ||
			declaredMask != 0 && declared.state != fieldPrefix {
			s.pushAlternatives(b, raw, declared)
			continue
		}
		i := p.out.Bytes
		p.push(b)
		raw.push(b, i, s)
	}
}
