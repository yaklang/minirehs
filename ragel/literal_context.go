package ragel

import "errors"

// RelativeClass constrains one position relative to the start of a
// literal. Edge includes a missing position at either field boundary.
type RelativeClass struct {
	Offset int
	Mask   [4]uint64
	Edge   bool
}

// LiteralContext observes a match on an exact, completed spelling. All
// Required classes must hold. Each exception is a conjunction. Offsets
// are local to the active track and never cross a region boundary.
type LiteralContext struct {
	Triggers  []string
	FoldASCII bool
	Required  []RelativeClass
	Except    [][]RelativeClass
}

type contextStep struct {
	offset int
	clear  [257]uint64
}

type ContextPlan struct {
	triggers []string
	fold     bool
	states   uint64
	steps    []contextStep
}

type contextBinding struct {
	plan   *ContextPlan
	flag   FlagID
	tracks TrackMask
}

// CompileLiteralContext projects conditions on the same offset together.
// A bounded lookup clears incompatible rows. Bit zero is the required
// row. At most 25 positions and 63 exclusions are admitted.
func CompileLiteralContext(q LiteralContext) (*ContextPlan, error) {
	if len(q.Triggers) == 0 || len(q.Triggers) > 256 || len(q.Except) > 63 {
		return nil, errors.New("ragel: invalid context size")
	}
	p := &ContextPlan{triggers: append([]string(nil), q.Triggers...), fold: q.FoldASCII, states: uint64(1)<<(len(q.Except)+1) - 1}
	for _, lit := range p.triggers {
		if len(lit) == 0 || len(lit) > 16 {
			return nil, errors.New("ragel: invalid context trigger")
		}
	}
	var steps [25]*contextStep
	rows := append([][]RelativeClass{q.Required}, q.Except...)
	for i, row := range rows {
		if len(row) > 25 || i != 0 && len(row) == 0 {
			return nil, errors.New("ragel: invalid context row")
		}
		for _, c := range row {
			if c.Offset < -8 || c.Offset > 16 {
				return nil, errors.New("ragel: invalid context offset")
			}
			pos := c.Offset + 8
			if steps[pos] == nil {
				steps[pos] = &contextStep{offset: c.Offset}
			}
			d := steps[pos]
			for j := 0; j < 256; j++ {
				if c.Mask[j>>6]&(1<<(j&63)) == 0 {
					d.clear[j] |= 1 << i
				}
			}
			if !c.Edge {
				d.clear[256] |= 1 << i
			}
		}
	}
	// Read required positions first. A failed requirement retires the
	// event before speculative look-behind and look-ahead are evaluated.
	for _, c := range q.Required {
		j := c.Offset + 8
		if d := steps[j]; d != nil {
			p.steps = append(p.steps, *d)
			steps[j] = nil
		}
	}
	for _, d := range steps {
		if d != nil {
			p.steps = append(p.steps, *d)
		}
	}
	return p, nil
}

func (p *ContextPlan) accepts(data []byte, start, end int) bool {
	if start < 0 || start >= end || end > len(data) {
		return false
	}
	live := p.states
	for i := range p.steps {
		step := &p.steps[i]
		sym := 256
		if at := start + step.offset; uint(at) < uint(len(data)) {
			sym = int(data[at])
		}
		live &^= step.clear[sym]
		if live&1 == 0 {
			return false
		}
	}
	return live == 1
}

// fixedContext reduces the predicate against the literal itself. A bit in
// must survives every spelling, a bit in may survives at least one possible
// spelling. Context outside the literal is unknown, including at field edges.
// An unconditional outcome needs no execution-time predicate or native stop.
func (p *ContextPlan) fixedContext(lit string) (value, fixed bool) {
	if p.fold {
		for i := 0; i < len(lit); i++ {
			if lit[i] >= 128 {
				return false, false
			}
		}
	}
	must, may := p.states, p.states
	for i := range p.steps {
		step := &p.steps[i]
		if uint(step.offset) >= uint(len(lit)) {
			// No outside position may be assumed to satisfy a condition.
			for _, bits := range step.clear {
				must &^= bits
			}
			continue
		}
		c := lit[step.offset]
		any, all := step.clear[c], step.clear[c]
		if p.fold && (c|32) >= 'a' && (c|32) <= 'z' {
			alt := step.clear[c^32]
			all &= alt
			any |= alt
		}
		must &^= any
		may &^= all
	}
	if may&1 == 0 || must&^1 != 0 {
		return false, true
	}
	if must&1 != 0 && may == 1 {
		return true, true
	}
	return false, false
}

// ObserveContext attaches a passive result to shared literal matches.
// Decoded and transfer streams may be incomplete at a literal callback.
// Look-ahead on those streams therefore requires a different subscription.
func (b *Builder) ObserveContext(p *ContextPlan, tracks TrackMask) error {
	if p == nil || len(p.triggers) == 0 || tracks != TrackMaskRaw {
		return errors.New("ragel: context requires a complete raw spelling")
	}
	for _, q := range b.contexts {
		if q.plan == p {
			return nil
		}
	}
	base, shift, ok := b.packFacts(1)
	if !ok {
		return errors.New("ragel: context output budget exceeded")
	}
	flag := FlagID(int(base)*64 + int(shift))
	b.contexts = append(b.contexts, contextBinding{p, flag, tracks})
	// Keep distinct origins as literal edges. Factoring alternatives
	// into one regexp may turn common prefix bytes into a short,
	// unfilterable expression before the literal automaton is built.
	for _, trigger := range p.triggers {
		e := b.Lit(trigger)
		if p.fold {
			e = b.LitI(trigger)
		}
		if value, fixed := p.fixedContext(trigger); fixed {
			if value {
				b.RuleFlag(flag, b.GuardTrack(tracks, e))
			}
			continue
		}
		b.RuleFlagIf(flag, b.GuardFlagClear(flag, b.GuardTrack(tracks, e)), p.accepts)
	}
	return nil
}

// Context is conclusive only for the complete track used by the plan.
func (v LiteralProjection) Context(p *ContextPlan) (bool, bool) {
	t := v.track
	if t == nil || t.prog == nil || v.foldedOnly || p == nil {
		return false, false
	}
	for _, b := range t.prog.contexts {
		if b.plan == p && b.tracks&(1<<t.trackKind) != 0 {
			i := b.flag >> 6
			return t.dirtyFlagWords&(1<<i) != 0 && t.flags[i]&(1<<(b.flag&63)) != 0, true
		}
	}
	return false, false
}
