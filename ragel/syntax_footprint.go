package ragel

import "math/bits"

// SyntaxFootprint describes the spatial support of committed tokens and
// grammar completions, including competing parses. Bit i represents the
// half-open byte interval [i<<Shift, (i+1)<<Shift), clipped to Extent.
// Each bit reports intersection, not exact containment. Up to 64 bytes
// this is exact. For longer fields the cell width doubles as needed.
// Never use a shared cell as proof of a binding or an exact source span.
//
// All masks use this track's coordinates and include the whole observed
// prefix. Check SyntaxSummary.Status and FieldSyntax separately. ByLanguage
// covers the same completed relations as SyntaxSummary.Relations, ordered
// SQL, HTML, JavaScript, CSS, XML, JSON, PromQL. Recovery and isolated
// lexical events do not count as complete relations.
type SyntaxFootprint struct {
	Extent                                    uint32
	Shift                                     uint8
	Tokens, Words, Punctuation                uint64
	Names, Values, Operators, Keywords        uint64
	Comments, Calls, Scopes, Recovery, Nested uint64
	ByLanguage                                [7]uint64
}

// Cells returns the touched cells of a nonempty interval contained
// in the observed prefix, or zero for an invalid interval.
func (p *SyntaxFootprint) Cells(from, to uint32) uint64 {
	if p == nil || from >= to || to > p.Extent {
		return 0
	}
	a, b := from>>p.Shift, (to-1)>>p.Shift
	return (^uint64(0) >> (63 - (b - a))) << a
}

// Bytes reports the size of the union of occupied cells, clipping the
// last cell at Extent. This is an upper bound on the marked byte count.
func (p *SyntaxFootprint) Bytes(mask uint64) uint32 {
	if p == nil || p.Extent == 0 || mask == 0 {
		return 0
	}
	last := (p.Extent - 1) >> p.Shift
	mask &= ^uint64(0) >> (63 - last)
	n := uint32(bits.OnesCount64(mask)) << p.Shift
	if mask&(uint64(1)<<last) != 0 {
		n -= ((last + 1) << p.Shift) - p.Extent
	}
	return n
}

// Fold two adjacent cells with OR. Repeated folding preserves exactly
// the set of touched coarse cells, regardless of completion order.
func foldCells(x uint64) uint64 {
	x = (x | x>>1) & 0x5555555555555555
	x = (x | x>>1) & 0x3333333333333333
	x = (x | x>>2) & 0x0f0f0f0f0f0f0f0f
	x = (x | x>>4) & 0x00ff00ff00ff00ff
	x = (x | x>>8) & 0x0000ffff0000ffff
	return (x | x>>16) & 0xffffffff
}

func (p *SyntaxFootprint) extend(end uint32) {
	if end <= p.Extent {
		return
	}
	p.Extent = end
	for (end-1)>>p.Shift >= 64 {
		p.Shift++
		p.Tokens = foldCells(p.Tokens)
		p.Words = foldCells(p.Words)
		p.Punctuation = foldCells(p.Punctuation)
		p.Names = foldCells(p.Names)
		p.Values = foldCells(p.Values)
		p.Operators = foldCells(p.Operators)
		p.Keywords = foldCells(p.Keywords)
		p.Comments = foldCells(p.Comments)
		p.Calls = foldCells(p.Calls)
		p.Scopes = foldCells(p.Scopes)
		p.Recovery = foldCells(p.Recovery)
		p.Nested = foldCells(p.Nested)
		for i, m := range p.ByLanguage {
			p.ByLanguage[i] = foldCells(m)
		}
	}
}

func (p *SyntaxFootprint) token(t syntaxToken) {
	p.extend(t.to)
	mask := p.Cells(t.from, t.to)
	p.Tokens |= mask
	switch sequenceToken(t) {
	case TokenNameClass, TokenNumberClass:
		p.Words |= mask
	case TokenGroupClass, TokenSeparatorClass, TokenQuoteClass, TokenOperatorClass:
		p.Punctuation |= mask
	}
}

func (p *SyntaxFootprint) event(e SyntaxEvent, structural bool) {
	p.extend(e.To)
	mask := p.Cells(e.From, e.To)
	if e.Role == RoleRecovery {
		p.Recovery |= mask
		return
	}
	if structural {
		p.ByLanguage[bits.TrailingZeros8(uint8(e.Language))] |= mask
		if e.Depth > 0 {
			p.Nested |= mask
		}
	}
	switch sequenceRoles[e.Role] {
	case RoleAtomClass:
		p.Names |= mask
	case RoleValueClass:
		p.Values |= mask
	case RoleOperatorClass:
		p.Operators |= mask
	case RoleKeywordClass:
		p.Keywords |= mask
	case RoleGroupClass:
		p.Scopes |= mask
	}
	switch e.Role {
	case RoleComment:
		p.Comments |= mask
	case RoleCall:
		p.Calls |= mask
	}
}

// Footprint borrows the observation until Reset. Nil means disabled
// or unfinished, distinct from a completed track with no syntax.
func (s *SyntaxState) Footprint() *SyntaxFootprint {
	if s == nil || !s.done || !s.opts.Footprint {
		return nil
	}
	return s.footprint
}

// FieldFootprint uses the coordinate system of FieldSyntax.
func (s *SyntaxState) FieldFootprint() *SyntaxFootprint {
	f := s.FieldSyntax()
	if f == nil || f.Summary == nil {
		return nil
	}
	if f.Summary == &s.out {
		return s.Footprint()
	}
	return s.fieldTarget().Footprint()
}

// TrackFootprint has the availability and lifetime of TrackSyntax.
func (sc *Scratch) TrackFootprint(track TrackKind) *SyntaxFootprint {
	if sc.TrackSyntax(track) == nil {
		return nil
	}
	return sc.trackPtr(track).grammar.Footprint()
}

// FieldFootprint borrows the observation of the protocol field view.
func (sc *Scratch) FieldFootprint() *SyntaxFootprint {
	if sc.FieldSyntax() == nil {
		return nil
	}
	return sc.rawTrack.grammar.FieldFootprint()
}

// SyntaxAlignment maps a footprint onto the grid of the raw track from
// the same scan. A source cell is usable only if its entire interval
// can be projected into the processed raw prefix. For example, a cell
// crossing the separator between two Base64 sections is unavailable.
// Shared raw cells are approximate co-location, never event attribution.
// The map is detached and contains at most 64 entries.
type SyntaxAlignment struct {
	available uint64
	raw       [64]uint64
}

// Project returns the raw cells touched by mask and the subset of mask
// that could not be mapped. A missing cell is unknown, even if other
// cells in the same mask were projected successfully.
func (a *SyntaxAlignment) Project(mask uint64) (raw, missing uint64) {
	if a == nil {
		return 0, mask
	}
	for bitsLeft := mask & a.available; bitsLeft != 0; bitsLeft &= bitsLeft - 1 {
		raw |= a.raw[bits.TrailingZeros64(bitsLeft)]
	}
	return raw, mask &^ a.available
}

func (a *SyntaxAlignment) align(raw, view *SyntaxFootprint, field *FieldSyntax, sc sourceMap, kind TrackKind) bool {
	if raw == nil || view == nil {
		return false
	}
	width := uint32(1) << view.Shift
	for start := uint32(0); start < view.Extent; start += width {
		end := min(start+width, view.Extent)
		var cells uint64
		if field != nil {
			if x, y, ok := field.RawRange(start, end); ok {
				cells = raw.Cells(x, y)
			}
		} else if x, y, ok := sc.TrackRawRange(kind, int(start), int(end)); ok && y <= int(raw.Extent) {
			cells = raw.Cells(uint32(x), uint32(y))
		}
		if cells != 0 {
			i := start >> view.Shift
			a.raw[i] = cells
			a.available |= 1 << i
		}
	}
	return true
}

// TrackAlignment builds a map from TrackFootprint(kind) to the raw
// footprint using the existing offset index. False means a footprint
// is unavailable. Consult Project for partial mapping and TrackSyntax
// for the completeness of the original observations.
func (sc *Scratch) TrackAlignment(kind TrackKind) (a SyntaxAlignment, ok bool) {
	if sc == nil {
		return
	}
	ok = a.align(sc.TrackFootprint(TrackRaw), sc.TrackFootprint(kind), nil, sc.sourceMap(), kind)
	return
}

// FieldAlignment projects the field view using its own edit map. No
// assumption is made that generic normalization agrees with the field.
func (sc *Scratch) FieldAlignment() (a SyntaxAlignment, ok bool) {
	ok = a.align(sc.TrackFootprint(TrackRaw), sc.FieldFootprint(), sc.FieldSyntax(), sourceMap{}, TrackRaw)
	return
}
