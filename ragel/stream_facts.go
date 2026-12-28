package ragel

import (
	"math/bits"
	"slices"
)

// ObserveLiterals binds a dictionary of passive facts to the main stream's
// literal transitions. Each bit can have several spellings. Calls share one
// 64-bit namespace (bits 0..63), and ASCII matching is case-insensitive.
// A bank reserves an aligned word from the flag budget. Ordinary flag APIs
// continue to include the physical flags. Use DecisionFlags and
// ZeroDecisionEffects when testing only the other effects of a program.
func (b *Builder) ObserveLiterals(spec ...LiteralBit) {
	if len(spec) == 0 {
		return
	}
	for _, e := range spec {
		if e.Bit < 0 || e.Bit >= 64 || len(e.Text) == 0 {
			panic("ragel: invalid stream literal fact")
		}
	}
	if b.factIndex == 0 {
		b.factIndex = b.reserveFacts(1) + 1
	}
	b.registerFacts(b.factIndex-1, spec)
}

type literalBinding struct {
	mask         *LiteralMask
	base, words  uint8
	shift, width uint8 // width zero denotes the complete aligned word(s)
}

func (b *Builder) reserveFacts(words uint8) uint8 {
	base := (b.numFlags + 63) &^ 63
	end := base + int(words)*64
	if end > MaxFlags {
		panic("ragel: no flag word available for literal facts")
	}
	for b.numFlags < end {
		b.Flag("")
	}
	index := uint8(base >> 6)
	b.factWord |= ((uint32(1) << words) - 1) << index
	return index
}

// packFacts is shared by independent, passive subscriptions. Whole
// words used by a decision, a primary dictionary or a multiword mask are
// never offered here. First-fit is deterministic in declaration order.
func (b *Builder) packFacts(width uint8) (base, shift uint8, ok bool) {
	if width == 0 || width > 64 {
		return 0, 0, false
	}
	for i, used := range b.passiveUsed {
		if used != 0 && used+width <= 64 {
			b.passiveUsed[i] += width
			return uint8(i), used, true
		}
	}
	if (b.numFlags+63)&^63 > MaxFlags-64 {
		return 0, 0, false
	}
	base = b.reserveFacts(1)
	b.passiveUsed[base] = width
	return base, 0, true
}

func (b *Builder) registerFacts(index uint8, spec []LiteralBit) {
	for _, e := range spec {
		b.RuleFlag(FlagID(int(index)*64+e.Bit), b.LitI(e.Text))
	}
}

// ObserveMask binds an existing ASCII-folded literal dictionary to the
// stream. Raw, decoded and base64 tracks each produce separate bits,
// without running the standalone matcher. Binding the same dictionary
// twice is idempotent. Each distinct dictionary uses one aligned word
// of the flag budget, or two if any bit is in 64..127.
func (b *Builder) ObserveMask(mask *LiteralMask) {
	if mask == nil || len(mask.terms) == 0 {
		panic("ragel: expected a compiled literal mask")
	}
	for _, m := range b.observedMasks {
		if m.mask == mask {
			return
		}
	}
	n := uint8(1)
	for _, t := range mask.terms {
		if t.Bit >= 64 {
			n = 2
			break
		}
	}
	base := b.reserveFacts(n)
	b.observedMasks = append(b.observedMasks, literalBinding{mask: mask, base: base, words: n})
	b.registerFacts(base, mask.terms)
}

// ObserveMasks compiles independent passive dictionaries together. Small
// results share aligned flag words, without exposing a peer's bits to a
// reader. Equal declarations share both their output and their AC actions.
// Multiword masks keep the ObserveMask layout. As with ObserveMask, call
// before Compile. An invalid mask or an exhausted flag budget panics.
func (b *Builder) ObserveMasks(masks ...*LiteralMask) {
	type request struct {
		mask  *LiteralMask
		width int
	}
	items := make([]request, 0, len(masks))
	for _, m := range masks {
		if m == nil || len(m.terms) == 0 {
			panic("ragel: expected a compiled literal mask")
		}
		w := 0
		for _, t := range m.terms {
			w = max(w, t.Bit+1)
		}
		items = append(items, request{m, w})
	}
	slices.SortStableFunc(items, func(a, b request) int { return b.width - a.width })
	for _, r := range items {
		if b.bindExistingMask(r.mask) {
			continue
		}
		if r.width >= 64 {
			b.ObserveMask(r.mask)
			continue
		}
		index, shift, ok := b.packFacts(uint8(r.width))
		if !ok {
			panic("ragel: no flag word available for literal facts")
		}
		base := int(index)*64 + int(shift)
		b.observedMasks = append(b.observedMasks, literalBinding{
			mask: r.mask, base: index, words: 1, shift: shift, width: uint8(r.width),
		})
		for _, t := range r.mask.terms {
			b.RuleFlag(FlagID(base+t.Bit), b.LitI(t.Text))
		}
	}
}

func (b *Builder) bindExistingMask(m *LiteralMask) bool {
	for _, v := range b.observedMasks {
		if v.mask == m {
			return true
		}
	}
	for _, v := range b.observedMasks {
		if slices.Equal(v.mask.terms, m.terms) {
			v.mask = m
			b.observedMasks = append(b.observedMasks, v)
			return true
		}
	}
	return false
}

// LiteralProjection borrows the passive observations of one completed
// track. It exposes neither the input nor scanner controls. A projection
// expires on the next scan of the lane or when its region callback returns.
// Its zero value means unknown, never an empty set of matches.
type LiteralProjection struct {
	track      *trackRuntime
	alphabet   *[4]uint64
	foldedOnly bool
}

// ProjectLiterals selects the entire track. A private spelling, a shorter
// prefix and a different field must not use the projection, even when their
// lengths happen to agree.
func (sc *Scratch) ProjectLiterals(kind TrackKind, width int) LiteralProjection {
	if sc == nil || width <= 0 || sc.Stats.ZeroSignalCertified {
		return LiteralProjection{}
	}
	var alphabet *[4]uint64
	switch kind {
	case TrackRaw:
		if sc.Stats.BytesTotal != width {
			return LiteralProjection{}
		}
		if sc.statsDirtyMorph {
			alphabet = &sc.Stats.RawByteMask
		}
	case TrackDecoded:
		if sc.Stats.NormLen != width {
			return LiteralProjection{}
		}
		if sc.statsDirtyNorm {
			alphabet = &sc.Stats.NormByteMask
		}
	case TrackBase64:
		if sc.Stats.B64Len != width {
			return LiteralProjection{}
		}
	default:
		return LiteralProjection{}
	}
	t := sc.trackPtr(kind)
	if t == nil || t.prog == nil {
		return LiteralProjection{}
	}
	return LiteralProjection{track: t, alphabet: alphabet}
}

// FoldedProjection is for a successful first-layer decode of the same
// input, of the stated width. The original spelling still owns its case,
// spans and validation status.
func (p *PercentPlan) FoldedProjection(sc *Scratch, width int) LiteralProjection {
	if p == nil || sc == nil || !p.foldAligned(sc) {
		return LiteralProjection{}
	}
	return sc.ProjectLiterals(TrackDecoded, width).FoldedOnly()
}

// FoldedOnly restricts reuse to ASCII-case-independent observations. It
// cannot grant new coverage. Callers must prove alignment separately.
func (v LiteralProjection) FoldedOnly() LiteralProjection {
	v.foldedOnly = true
	return v
}

// HasFoldedByte queries the complete track alphabet. ASCII letters of
// either case match. A track without a collected alphabet returns unknown.
func (v LiteralProjection) HasFoldedByte(c byte) (present, known bool) {
	a := v.alphabet
	if a == nil {
		return false, false
	}
	if c|32 >= 'a' && c|32 <= 'z' {
		return a[1]&(uint64(1)<<(c&63)|uint64(1)<<((c^32)&63)) != 0, true
	}
	return a[c>>6]&(uint64(1)<<(c&63)) != 0, true
}

// ObservedMask reads the two words for an entire committed track.
// The bool distinguishes an empty match set from an unbound dictionary,
// a deferred lane or a missing track. Dictionary identity is exact.
// Never apply these bits to an arbitrary subspan or another spelling.
func (sc *Scratch) ObservedMask(kind TrackKind, mask *LiteralMask) (result [2]uint64, ok bool) {
	if sc == nil || kind > TrackBase64 || mask == nil || sc.Stats.ZeroSignalCertified {
		return
	}
	return LiteralProjection{track: sc.trackPtr(kind)}.Mask(mask)
}

// Mask returns the selected dictionary words without scanning. Unbound
// dictionaries cannot provide evidence of absence.
func (v LiteralProjection) Mask(mask *LiteralMask) (result [2]uint64, ok bool) {
	t := v.track
	if t == nil || t.prog == nil || mask == nil {
		return
	}
	for _, bound := range t.prog.observedMasks {
		if bound.mask != mask {
			continue
		}
		i := bound.base
		dirty := t.dirtyFlagWords >> i
		if dirty&1 != 0 {
			result[0] = t.flags[i]
			if bound.width != 0 {
				result[0] = (result[0] >> bound.shift) & (uint64(1)<<bound.width - 1)
			}
		}
		if bound.words == 2 && dirty&2 != 0 {
			result[1] = t.flags[i+1]
		}
		return result, true
	}
	return
}

// DecisionFlags excludes all passive banks from a flag selection, e.g. a
// complement mask computed by a consumer. Explicit rule flags are unchanged.
func (p *Program) DecisionFlags(flags [FlagWords]uint64) [FlagWords]uint64 {
	if p != nil {
		for active := p.factWord; active != 0; active &= active - 1 {
			flags[bits.TrailingZeros32(active)] = 0
		}
	}
	return flags
}

// LiteralFacts reads one finished track. A false second result means that
// there was no fact bank or this track was unavailable. A certified
// lane exposes the complete fact bank after MaterializeCurrent.
func (sc *Scratch) LiteralFacts(kind TrackKind) (uint64, bool) {
	if sc == nil || kind > TrackBase64 || sc.Stats.ZeroSignalCertified {
		return 0, false
	}
	return LiteralProjection{track: sc.trackPtr(kind)}.Bits()
}

// Bits reads the primary ObserveLiterals bank. The second return value
// distinguishes an unbound bank from zero matches.
func (v LiteralProjection) Bits() (uint64, bool) {
	t := v.track
	if t == nil || t.prog == nil || t.prog.factIndex == 0 {
		return 0, false
	}
	idx := t.prog.factIndex - 1
	if t.dirtyFlagWords&(uint32(1)<<idx) == 0 {
		return 0, true
	}
	return t.flags[idx], true
}

// ZeroDecisionEffects is ZeroTrackEffects with the optional passive facts
// excluded. A match in a bank has no chain, register or slot effects.
func (sc *Scratch) ZeroDecisionEffects() bool {
	if sc == nil {
		return false
	}
	var ignore uint32
	var ignoreRegs [2]uint64
	if p := sc.rawTrack.prog; p != nil {
		ignore = p.factWord
		ignoreRegs = p.passiveRegMask
	}
	return sc.zeroTrackEffectsExcept(ignore, ignoreRegs)
}

// ZeroDecisionEffects reports whether a delivered region recorded zero
// chain, register or decision-flag effects across its tracks.
func (o RegionOutput) ZeroDecisionEffects() bool {
	if o.lane == nil || o.Length(TrackRaw) == 0 || o.width != o.lane.Stats.BytesTotal {
		return false
	}
	return o.lane.ZeroDecisionEffects()
}
