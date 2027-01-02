package ragel

import "errors"

// ActivationDemand is a one-way restriction on a declared role. A closed
// track is unavailable, not an empty result. Symbol spellings do not
// inherit either restriction. They keep the current token and DFA prefix.
type ActivationDemand struct {
	WithoutNormalized bool
	RawUntilPercent   bool
	RawUntil          [4]uint64
	NormalizedUntil   [4]uint64
}

const (
	closeRaw uint8 = 1 << iota
	closeNormalized
)

type activationGate struct {
	flags           [256]uint8
	percent, noNorm bool
}

// RestrictActivation compiles byte predicates once for a group of roles.
// Reject overlapping restrictions instead of silently changing subscribers.
func (b *Builder) RestrictActivation(p *ActivationPlan, roles uint64, d ActivationDemand) error {
	a := b.viewTerms.scopes
	if a == nil || p == nil || a.activation != p || roles == 0 || roles&^a.activationRoles != 0 {
		return errors.New("ragel: activation demand without activation subscription")
	}
	g := &activationGate{percent: d.RawUntilPercent, noNorm: d.WithoutNormalized}
	for i := range g.flags {
		bit := uint64(1) << uint(i&63)
		if d.RawUntil[i>>6]&bit != 0 {
			g.flags[i] |= closeRaw
		}
		if d.NormalizedUntil[i>>6]&bit != 0 {
			g.flags[i] |= closeNormalized
		}
	}
	next := *a
	for i, prior := range a.gates {
		if roles&(1<<uint(i)) == 0 {
			continue
		}
		if prior != nil && *prior != *g {
			return errors.New("ragel: conflicting activation demand")
		}
		next.gates[i] = g
	}
	b.viewTerms.scopes = &next
	return nil
}

func (c *activationColumn) admit(b byte, sc *Scratch) {
	g := c.gate
	if g == nil {
		return
	}
	flags := g.flags[b]
	if flags&closeNormalized != 0 {
		sc.scopes.norm.activation = nil
		c.marks = c.marks[:0]
	}
	c.closed = c.closed || flags&closeRaw != 0 || g.percent && (sc.Stats.URLEncBytes > 0 || sc.Stats.QueryPlusDecoded)
	if c.closed && sc.scopes.norm.activation == nil {
		c.gate = nil
	}
}
