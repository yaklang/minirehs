package ragel

import (
	"errors"
	"math/bits"
)

// EffectGroup declares an OR reduction of committed stream actions. Output
// bits can have multiple sources and sources can feed multiple outputs.
// ChainActivity denotes any current progress (including completed chains).
// ChainWord additionally reports the inability to represent the active set
// in a single word, exactly like TrackActiveChainMask.
type EffectGroup struct {
	Tracks                   TrackMask
	Output                   uint64
	Flags                    []FlagID
	FlagSet                  [FlagWords]uint64
	Regs                     []RegID
	SlotSet                  [MaxSlots / 64]uint64
	ChainActivity, ChainWord bool
}

// EffectPlan owns the field-independent part of a projection. No caller
// storage is retained. There is no per-field traversal of the declaration.
type EffectPlan struct {
	tracks [3]*effectTable
}

// A dirty word costs one intersection. Only subscribed set bits reach the
// fanout array. A cleared slot/register must not reappear as an effect.
type effectTable struct {
	flagWords   uint32
	flags       [FlagWords]uint64
	slots       [MaxSlots / 64]uint64
	regs        [MaxRegs / 64]uint64
	chain, word uint64
	results     []uint64
}

const (
	effectSlotStart = MaxFlags
	effectRegStart  = MaxFlags + MaxSlots
)

func CompileEffectPlan(groups ...EffectGroup) (*EffectPlan, error) {
	if len(groups) == 0 {
		return nil, errors.New("ragel: empty effect plan")
	}
	var p EffectPlan
	for _, g := range groups {
		if g.Tracks == 0 || g.Tracks & ^TrackMaskAll != 0 || g.Output == 0 {
			return nil, errors.New("ragel: invalid effect group")
		}
		for _, id := range g.Flags {
			if id >= MaxFlags {
				return nil, errors.New("ragel: invalid effect flag")
			}
			g.FlagSet[id>>6] |= 1 << (id & 63)
		}
		for _, r := range g.Regs {
			if r >= MaxRegs {
				return nil, errors.New("ragel: invalid effect register")
			}
		}
		for k, t := range p.tracks {
			if g.Tracks&(1<<k) == 0 {
				continue
			}
			if t == nil {
				t = &effectTable{results: make([]uint64, MaxFlags+MaxSlots+MaxRegs)}
				p.tracks[k] = t
			}
			if g.ChainActivity {
				t.chain |= g.Output
			}
			if g.ChainWord {
				t.word |= g.Output
			}
			for i, m := range g.FlagSet {
				if m == 0 {
					continue
				}
				t.flagWords |= 1 << i
				t.flags[i] |= m
				for ; m != 0; m &= m - 1 {
					t.results[64*i+bits.TrailingZeros64(m)] |= g.Output
				}
			}
			for i, m := range g.SlotSet {
				t.slots[i] |= m
				for ; m != 0; m &= m - 1 {
					t.results[effectSlotStart+64*i+bits.TrailingZeros64(m)] |= g.Output
				}
			}
			for _, r := range g.Regs {
				t.regs[r>>6] |= 1 << (r & 63)
				t.results[effectRegStart+int(r)] |= g.Output
			}
		}
	}
	return &p, nil
}

// EffectOutput is a small value that survives lane reuse. Missing tracks
// and absent results are distinct. All bits are local to the issuing plan.
type EffectOutput struct {
	Raw, Decoded, Base64 uint64
	Valid                TrackMask
	ZeroDecision         bool
}

// Effects does not expose the source bytes or the execution workspace.
func (o RegionOutput) Effects(p *EffectPlan) EffectOutput {
	if o.Length(TrackRaw) == 0 {
		return EffectOutput{}
	}
	return p.Project(o.lane)
}

// Project is the corresponding adapter for standalone stream scans.
func (p *EffectPlan) Project(sc *Scratch) (out EffectOutput) {
	if p == nil || sc == nil || sc.Stats.ZeroSignalCertified {
		return
	}
	out.ZeroDecision = sc.ZeroDecisionEffects()
	if t := p.tracks[TrackRaw]; t != nil {
		out.Raw = t.project(&sc.rawTrack)
		out.Valid = TrackMaskRaw
	}
	if sc.Stats.HasDecoded && sc.decTrack.trackRuntime != nil {
		if t := p.tracks[TrackDecoded]; t != nil {
			out.Decoded = t.project(sc.decTrack.trackRuntime)
			out.Valid |= TrackMaskDecoded
		}
	}
	if sc.Stats.B64Len > 0 && sc.b64Track.trackRuntime != nil {
		if t := p.tracks[TrackBase64]; t != nil {
			out.Base64 = t.project(sc.b64Track.trackRuntime)
			out.Valid |= TrackMaskBase64
		}
	}
	return
}

func (t *effectTable) project(rt *trackRuntime) (x uint64) {
	for dirty := rt.dirtyFlagWords & t.flagWords; dirty != 0; dirty &= dirty - 1 {
		i := bits.TrailingZeros32(dirty)
		for m := rt.flags[i] & t.flags[i]; m != 0; m &= m - 1 {
			x |= t.results[64*i+bits.TrailingZeros64(m)]
		}
	}
	for i, used := range rt.dirtySlotMask {
		for m := used & t.slots[i]; m != 0; m &= m - 1 {
			k := 64*i + bits.TrailingZeros64(m)
			if rt.slots[k] != 0 {
				x |= t.results[effectSlotStart+k]
			}
		}
	}
	for i, used := range rt.dirtyRegMask {
		for m := used & t.regs[i]; m != 0; m &= m - 1 {
			k := 64*i + bits.TrailingZeros64(m)
			if rt.regs[k] != 0 {
				x |= t.results[effectRegStart+k]
			}
		}
	}
	if len(rt.chainHits) <= 64 {
		if rt.dirtyChainMask[0] != 0 {
			x |= t.chain | t.word
		}
	} else {
		x |= t.word
		if t.chain != 0 && rt.committedChain() {
			x |= t.chain
		}
	}
	return
}

func (r *trackRuntime) committedChain() bool {
	if len(r.chainHits) > DirtyChainWords*64 {
		for i, n := range r.chainHits {
			if n > 0 || r.chainDepth[i] > 0 {
				return true
			}
		}
		return false
	}
	for w, m := range r.dirtyChainMask {
		for ; m != 0; m &= m - 1 {
			i := w*64 + bits.TrailingZeros64(m)
			if i < len(r.chainHits) && (r.chainHits[i] > 0 || r.chainDepth[i] > 0) {
				return true
			}
		}
	}
	return false
}
