package ragel

import "math/bits"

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
	mask        *LiteralMask
	base, words uint8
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
	b.observedMasks = append(b.observedMasks, literalBinding{mask, base, n})
	b.registerFacts(base, mask.terms)
}

// ObservedMask reads the two words for an entire committed track.
// The bool distinguishes an empty match set from an unbound dictionary,
// a deferred lane or a missing track. Dictionary identity is exact.
// Never apply these bits to an arbitrary subspan or another spelling.
func (sc *Scratch) ObservedMask(kind TrackKind, mask *LiteralMask) (result [2]uint64, ok bool) {
	if sc == nil || kind > TrackBase64 || mask == nil || sc.Stats.ZeroSignalCertified {
		return
	}
	t := sc.trackPtr(kind)
	if t == nil || t.prog == nil {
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
	t := sc.trackPtr(kind)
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
	if p := sc.rawTrack.prog; p != nil {
		ignore = p.factWord
	}
	return sc.zeroTrackEffectsExcept(ignore)
}
