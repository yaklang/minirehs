package ragel

import "math/bits"

// FieldSet selects independent decoders with one bit per FieldEncoding.
// Use 1<<FieldPercent | 1<<FieldForm to request two views. The original
// field is retained automatically, so bit zero is reserved.
type FieldSet uint8

const AllFieldEncodings FieldSet = (1 << (FieldHTMLReferences + 1)) - 2

// alternativeProfile matches RAGEL_FIELD_ALTERNATIVES. In this mode the
// C kernel returns committed raw bytes instead of batching syntax tokens.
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
			target = f.parser
		}
	default:
		return FieldView{}, false
	}
	var profile *FieldProfile
	var grams *FieldGrams
	if state != nil {
		profile = &state.out
		if state.collectGrams {
			grams = &state.grams.out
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
	modes FieldSet
	raw   fieldProfileState
	lanes [FieldHTMLReferences + 1]*fieldAlternative
}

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
	a.modes = s.opts.FieldAlternatives &^ (1 << s.opts.Field)
	if s.opts.Field != FieldIdentity {
		a.raw.reset(s.opts.FieldGrams)
	}
	for modes := a.modes; modes != 0; modes &= modes - 1 {
		mode := FieldEncoding(bits.TrailingZeros8(uint8(modes)))
		f := a.lanes[mode]
		if f == nil {
			f = new(fieldAlternative)
			a.lanes[mode] = f
		}
		f.field.decoder = fieldLexer{mode: mode}
		f.field.view = FieldSyntax{Encoding: mode, ErrorAt: -1}
	}
}

func (s *SyntaxState) declaredLexer() *fieldLexer {
	if s.opts.Field == FieldIdentity {
		return nil
	}
	return &s.field.decoder
}

// Fork only at the first byte that can distinguish a view. Copy the
// unfinished token, parser stacks, optional observers and profile at the
// same boundary. The normal syntax callback only sees the primary stream.
func (s *SyntaxState) pushAlternatives(b byte, raw *syntaxLexer, declared *fieldLexer) {
	a := s.alternatives
	prefix := s.profile
	if s.opts.Field != FieldIdentity {
		prefix = &a.raw
	}
	i := prefix.out.Bytes
	for modes := a.modes; modes != 0; modes &= modes - 1 {
		mode := FieldEncoding(bits.TrailingZeros8(uint8(modes)))
		f := a.lanes[mode]
		l := &f.field.decoder
		if l.state == fieldPrefix {
			if !startsField(mode, b) {
				continue
			}
			if f.parser == nil {
				f.parser = new(SyntaxState)
			}
			d := f.parser
			d.prepareObservers(s.opts)
			s.forkInto(d)
			f.profile.fork(prefix)
			d.opts.Field, d.opts.FieldProfile = mode, true
			d.opts.FieldGrams = s.opts.FieldGrams
			d.profile, d.field, d.fieldOnly = &f.profile, &f.field, true
		}
		l.push(b, i, raw, f.parser)
	}
	if s.opts.Field != FieldIdentity {
		declared.push(b, i, raw, s)
		if declared.state == fieldPrefix {
			s.profile.push(b)
		}
	}
	prefix.push(b)
	raw.push(b, i, s)
}

func (s *SyntaxState) finishAlternatives() {
	a := s.alternatives
	p := s.profile
	if s.opts.Field != FieldIdentity {
		a.raw.finish(FieldIdentity, &s.out, true)
		p = &a.raw
	}
	for modes := a.modes; modes != 0; modes &= modes - 1 {
		mode := FieldEncoding(bits.TrailingZeros8(uint8(modes)))
		f := a.lanes[mode]
		l := &f.field.decoder
		if l.state == fieldPrefix {
			f.field.view.Summary = &s.out
			f.field.view.Mapped = p.out.Bytes
			f.profile.fork(p)
			f.profile.out.Encoding = mode
			continue
		}
		d := f.parser
		d.out.Bytes = s.out.Bytes
		d.finishField(l, s.out.Bytes > uint64(s.opts.MaxBytes))
		d.finishProfile()
	}
}
