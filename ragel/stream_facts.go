package ragel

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
	if b.factWord == 0 {
		base := (b.numFlags + 63) &^ 63
		if base+64 > MaxFlags {
			panic("ragel: no flag word available for literal facts")
		}
		for b.numFlags < base+64 {
			b.Flag("")
		}
		b.factWord = uint32(1) << (base >> 6)
		b.factIndex = uint8(base >> 6)
	}
	for _, e := range spec {
		b.RuleFlag(FlagID(int(b.factIndex)*64+e.Bit), b.LitI(e.Text))
	}
}

// DecisionFlags excludes the passive bank from a flag selection, e.g. a
// complement mask computed by a consumer. Explicit rule flags are unchanged.
func (p *Program) DecisionFlags(flags [FlagWords]uint64) [FlagWords]uint64 {
	if p != nil && p.factWord != 0 {
		flags[p.factIndex] = 0
	}
	return flags
}

// LiteralFacts reads one finished track. A false second result means that
// there was no fact bank or this track was unavailable. A lightweight
// pre-scan has no complete facts until the full stream is materialized.
func (sc *Scratch) LiteralFacts(kind TrackKind) (uint64, bool) {
	if sc == nil || kind > TrackBase64 || sc.Stats.ZeroSignalCertified {
		return 0, false
	}
	t := sc.trackPtr(kind)
	if t == nil || t.prog == nil || t.prog.factWord == 0 {
		return 0, false
	}
	if t.dirtyFlagWords&t.prog.factWord == 0 {
		return 0, true
	}
	return t.flags[t.prog.factIndex], true
}

// ZeroDecisionEffects is ZeroTrackEffects with the optional passive fact
// bank excluded. A match in the bank has no chain, register or slot effects.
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
