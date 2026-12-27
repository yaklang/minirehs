package ragel

import (
	"errors"
	"math/bits"
)

// Following subscribes to an ASCII expression immediately after a literal.
// Completing the same trigger restarts that subscription. Every completed
// prefix contributes its bit, including shorter prefixes of other matches.
// The trigger uses the ordinary shared literal machine. The expression
// selects its own case policy independently of FoldTrigger.
type Following struct {
	Trigger, Expression string
	FoldTrigger         bool
	Bit                 uint8
}

// FollowingPlan is immutable. A plan is bound once per builder, and the
// identity of that binding is checked before publishing negative evidence.
type FollowingPlan struct {
	groups []followingGroup
	width  uint8
}
type followingGroup struct {
	trigger string
	fold    bool
	machine *ASCIIClassifier
}

type followingBinding struct {
	plan        *FollowingPlan
	base, shift uint8
}

// CompileFollowing combines all subscriptions at a trigger into a
// multi-output machine. maxStates bounds each product before minimization.
func CompileFollowing(spec []Following, maxStates int) (*FollowingPlan, error) {
	if len(spec) == 0 || len(spec) > 64 {
		return nil, errors.New("ragel: invalid following specification")
	}
	type key struct {
		word string
		fold bool
	}
	type group struct {
		k     key
		expr  []string
		masks []uint64
	}
	var groups []group
	p := new(FollowingPlan)
	for _, s := range spec {
		if s.Bit >= 64 || len(s.Trigger) < 2 || len(s.Trigger) > 256 {
			return nil, errors.New("ragel: invalid following trigger or bit")
		}
		w := []byte(s.Trigger)
		for j, b := range w {
			if b >= 128 {
				return nil, errors.New("ragel: non-ASCII following trigger")
			}
			if s.FoldTrigger {
				w[j] = asciiLowerLUT[b]
			}
		}
		k := key{string(w), s.FoldTrigger}
		i := 0
		for i < len(groups) && groups[i].k != k {
			i++
		}
		if i == len(groups) {
			groups = append(groups, group{k: k})
		}
		g := &groups[i]
		j := 0
		for j < len(g.expr) && g.expr[j] != s.Expression {
			j++
		}
		if j == len(g.expr) {
			g.expr = append(g.expr, s.Expression)
			g.masks = append(g.masks, 0)
		}
		g.masks[j] |= 1 << s.Bit
		p.width = max(p.width, s.Bit+1)
	}
	for _, g := range groups {
		m, err := CompileASCIIClassifier(g.expr, maxStates)
		if err != nil {
			return nil, err
		}
		if len(m.next) < 2 || m.output[1] != 0 {
			return nil, errors.New("ragel: following expression accepts empty input")
		}
		m, err = m.WithOutputs(g.masks...)
		if err != nil {
			return nil, err
		}
		p.groups = append(p.groups, followingGroup{g.k.word, g.k.fold, m})
	}
	return p, nil
}

// ObserveFollowing attaches passive outcomes. No decision flag, scoring
// register, chain, slot, callback or independent scan is required.
func (b *Builder) ObserveFollowing(p *FollowingPlan) error {
	if p == nil || len(p.groups) == 0 {
		return errors.New("ragel: missing following plan")
	}
	var binding followingBinding
	for _, entry := range b.following {
		if entry.plan == p {
			return nil
		}
		binding.base = entry.base
		binding.shift = entry.shift + entry.plan.width
	}
	if len(b.parallelDFAs)+len(p.groups) > MaxParallelDFAs {
		return errors.New("ragel: following DFA budget exceeded")
	}
	if len(b.following) == 0 || int(binding.shift)+int(p.width) > 64 {
		if (b.numFlags+63)&^63 > MaxFlags-64 {
			return errors.New("ragel: following output budget exceeded")
		}
		binding.base, binding.shift = b.reserveFacts(1), 0
	}
	binding.plan = p
	b.following = append(b.following, binding)
	base := int(binding.base)*64 + int(binding.shift)
	for _, g := range p.groups {
		m := g.machine
		id := b.DefineParallelDFA("following", false, func(d *ParallelDFABuilder) {
			live := make([]bool, len(m.next))
			for i := 1; i < len(m.next); i++ {
				if i > 1 {
					d.NewState("")
				}
				for _, to := range m.next[i] {
					if to != 0 {
						live[i] = true
						break
					}
				}
			}
			for i := 1; i < len(m.next); i++ {
				for c, to := range m.next[i] {
					if to == 0 {
						continue
					}
					target := DeadDFAState
					if live[to] {
						target = DFAState(to - 1)
					}
					var effects []DFAEffect
					for mask := m.output[to]; mask != 0; mask &= mask - 1 {
						effects = append(effects, EffectSetFlag(FlagID(base+bits.TrailingZeros64(mask))))
					}
					d.OnByte(DFAState(i-1), byte(c), target, effects...)
				}
			}
		})
		if g.fold {
			b.RuleRestartDFA(id, b.LitI(g.trigger))
		} else {
			b.RuleRestartDFA(id, b.Lit(g.trigger))
		}
	}
	return nil
}

// Following returns only committed results for the subscribed spelling.
// FoldedOnly is insufficient for general case-sensitive suffixes.
func (v LiteralProjection) Following(p *FollowingPlan) (uint64, bool) {
	t := v.track
	if t == nil || t.prog == nil || p == nil || v.foldedOnly {
		return 0, false
	}
	for _, f := range t.prog.following {
		if f.plan == p {
			if t.dirtyFlagWords&(1<<f.base) == 0 {
				return 0, true
			}
			return (t.flags[f.base] >> f.shift) & ((uint64(1) << p.width) - 1), true
		}
	}
	return 0, false
}
