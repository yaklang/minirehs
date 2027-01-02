package ragel

import (
	"errors"
	"math/bits"
)

// ChainEdgeSpec describes a finite lookbehind at an unfenced completion.
// Suffix lists byte classes from left to right ending at the exclusive end.
// Before/After independently classify the immediate neighbors if Suffix fits.
type ChainEdgeSpec struct {
	Tracks        TrackMask
	Suffix        []string
	Before, After string
}

type ChainEdgePlan struct {
	tracks        TrackMask
	width         int
	accept        [256]uint16
	before, after [4]uint64
}

// CompileChainEdges recognizes up to sixteen byte classes without creating
// another matcher for the chain or changing its acceptance conditions.
func CompileChainEdges(s ChainEdgeSpec) (*ChainEdgePlan, error) {
	if s.Tracks == 0 || s.Tracks&^TrackMaskAll != 0 || len(s.Suffix) == 0 || len(s.Suffix) > 16 {
		return nil, errors.New("ragel: invalid chain edge range")
	}
	p := &ChainEdgePlan{tracks: s.Tracks, width: len(s.Suffix), before: BuildByteSetMask(s.Before), after: BuildByteSetMask(s.After)}
	for i, set := range s.Suffix {
		if len(set) == 0 {
			return nil, errors.New("ragel: empty chain edge class")
		}
		for k := 0; k < len(set); k++ {
			p.accept[set[k]] |= 1 << i
		}
	}
	return p, nil
}

type chainEdgeBinding struct {
	plan              *ChainEdgePlan
	chain             ChainID
	base, shift, slot uint8
}

// ObserveChainEdges attaches a passive result to the chain's existing
// frontier. Multiple consumers of the same binding share the output.
func (b *Builder) ObserveChainEdges(id ChainID, p *ChainEdgePlan) error {
	if int(id) >= len(b.chains) || p == nil || p.width == 0 {
		return errors.New("ragel: invalid chain edge subscription")
	}
	for _, e := range b.chainEdges {
		if e.chain == id {
			if e.plan == p {
				return nil
			}
			return errors.New("ragel: conflicting chain edge subscription")
		}
	}
	if len(b.chainEdges) >= 64 {
		return errors.New("ragel: too many chain edge subscriptions")
	}
	base, shift, ok := b.packFacts(4)
	if !ok {
		return errors.New("ragel: insufficient chain edge output slots")
	}
	b.chainEdges = append(b.chainEdges, chainEdgeBinding{p, id, base, shift, uint8(len(b.chainEdges))})
	return nil
}

func (p *Program) stepCompletesChain(cid ChainID, step uint8) bool {
	L := int(p.totalSteps[cid])
	opt := p.chainOptMask[cid]
	reach := int(step)
	for reach+1 < L && (opt&(1<<uint(reach+1))) != 0 {
		reach++
	}
	return reach+1 == L
}

func (p *Program) bindChainEdges(bindings []chainEdgeBinding, neighbors []neighborhoodBinding) {
	if len(bindings) == 0 && len(neighbors) == 0 {
		return
	}
	p.chainEdges = append([]chainEdgeBinding(nil), bindings...)
	p.edgeByChain = make([]*chainEdgeBinding, p.numChains)
	for i := range p.chainEdges {
		e := &p.chainEdges[i]
		p.edgeByChain[e.chain] = e
	}
	p.nearByChain = make([]*neighborhoodBinding, p.numChains)
	for _, b := range neighbors {
		v := b
		p.nearByChain[b.chain] = &v
	}
	// A native interval ends only at bindings that can complete a subscribed
	// chain. Non-completing entries/advances stay on the regular native fast path.
	for i := range p.machines {
		for _, group := range p.machines[i].localPatBinds {
			for j := range group {
				b := &group[j]
				entryEdge := false
				advEdge := false
				for _, x := range p.entryTable[b.entryStart:b.entryEnd] {
					if (p.edgeByChain[x.chainID] != nil || p.nearByChain[x.chainID] != nil) &&
						p.stepCompletesChain(x.chainID, 0) {
						entryEdge = true
					}
				}
				for _, x := range p.advanceTable[b.advanceStart:b.advanceEnd] {
					if (p.edgeByChain[x.chainID] != nil || p.nearByChain[x.chainID] != nil) &&
						p.stepCompletesChain(x.chainID, x.stepIdx) {
						advEdge = true
					}
				}
				if entryEdge || advEdge {
					b.edge = true
					if !entryEdge && len(b.actions) == 0 {
						b.edgeAdvOnly = true
					}
				}
			}
		}
	}
}

type ChainEdgeFacts struct{ Suffix, Before, After bool }

const (
	probeSuffix uint64 = 1 << iota
	probeBefore
	probeAfter
	probeReady
)

func probeMember(m *[4]uint64, b byte) bool { return m[b>>6]&(1<<(b&63)) != 0 }

func (b *chainEdgeBinding) complete(tr *trackRuntime, view []byte, end int) {
	if b == nil || b.plan.tracks&(1<<tr.trackKind) == 0 {
		return
	}
	q := b.plan
	tr.pendingEdges &^= 1 << b.slot
	v := probeReady
	start := end - q.width
	if start >= 0 && end <= len(view) {
		v |= probeSuffix
		for i := 0; i < q.width; i++ {
			if q.accept[view[start+i]]&(1<<i) == 0 {
				v &^= probeSuffix
				break
			}
		}
		if v&probeSuffix != 0 {
			if start != 0 && probeMember(&q.before, view[start-1]) {
				v |= probeBefore
			}
			if end < len(view) {
				if probeMember(&q.after, view[end]) {
					v |= probeAfter
				}
			} else if tr.trackKind == TrackDecoded {
				// This decoded chunk may end at the match. Wait for one more
				// committed byte or EOF instead of treating the chunk as final.
				tr.pendingEdges |= 1 << b.slot
			}
		}
	}
	tr.flags[b.base] = tr.flags[b.base]&^(uint64(15)<<b.shift) | v<<b.shift
	tr.dirtyFlagWords |= 1 << b.base
}

// resumeEdges visits just the single pending neighbor for each binding.
// A later match supersedes its predecessor, including negative evidence.
func (p *Program) resumeEdges(tr *trackRuntime, view []byte, final bool) {
	for pending := tr.pendingEdges; pending != 0; pending &= pending - 1 {
		w := &p.chainEdges[bits.TrailingZeros64(pending)]
		i := int(tr.lastUnfencedEnd[w.chain])
		if uint(i) < uint(len(view)) {
			if probeMember(&w.plan.after, view[i]) {
				tr.flags[w.base] |= probeAfter << w.shift
			}
		} else if !final {
			continue
		}
		tr.pendingEdges &^= 1 << w.slot
	}
}

// ChainEdges reports evidence for the last unfenced completion only.
func (a *ActionFacts) ChainEdges(t TrackKind, c ChainID, p *ChainEdgePlan) (ChainEdgeFacts, bool) {
	r := a.track(t)
	if r == nil || r.prog == nil || int(c) >= len(r.prog.edgeByChain) || p == nil || r.unfencedHits[c] == 0 {
		return ChainEdgeFacts{}, false
	}
	b := r.prog.edgeByChain[c]
	if b == nil || b.plan != p || r.pendingEdges&(1<<b.slot) != 0 {
		return ChainEdgeFacts{}, false
	}
	x := r.flags[b.base] >> b.shift
	return ChainEdgeFacts{x&probeSuffix != 0, x&probeBefore != 0, x&probeAfter != 0}, x&probeReady != 0
}
