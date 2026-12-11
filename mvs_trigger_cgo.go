//go:build cgo

package minirehs

// #include "native/mvscan/mvscan_trigger.h"
import "C"
import (
	"math"
	"runtime"
)

type triggerPlan struct {
	always        []int
	rules         []C.tr_rule
	lits          []C.tr_literal
	edges         []C.tr_edge
	chains        []C.tr_chain
	slots, offset []int32
	text          []byte
}
type triggerScratch struct {
	required            C.int32_t
	gen                 uint32
	state               []C.tr_state
	history             []C.tr_history
	out                 []C.tr_event
	pairs, next, queues []int32
}

func (d *mvsDB) buildTriggerPlan() {
	pf, ok := d.pf.(*cgoPrefilter)
	if !nativeTriggerFusionEnabled || !ok || pf.handle == nil || !pf.useTeddy() || d.n > math.MaxInt32/4 {
		return
	}
	c := &d.chains
	// Small dictionaries made entirely of ordered chains usually stop at
	// the Go gate. Native staging cost more in the Missing/Infix ABBA runs.
	if d.n <= 32 && len(c.plans) == d.n && !pf.indexedConfirm() {
		return
	}
	p := &triggerPlan{rules: make([]C.tr_rule, d.n), slots: c.slots}
	p.text, p.offset = flattenLiterals(c.literals)
	for _, chain := range c.plans {
		r := C.tr_chain{start: C.int32_t(chain.start), split: C.int32_t(chain.split), count: C.int32_t(chain.count),
			minGap: C.int32_t(chain.minGap), maxGap: C.int32_t(chain.maxGap), head: C.int32_t(chain.head), tail: C.int32_t(chain.tail)}
		if chain.prefix {
			r.prefix = 1
		}
		p.chains = append(p.chains, r)
	}
	for idx := range p.rules {
		if !d.hasLiterals[idx] {
			p.always = append(p.always, idx)
		}
		r := &p.rules[idx]
		r.head = C.int32_t(d.win[idx].head)
		r.tail = C.int32_t(d.win[idx].tail)
		r.gateHead = C.int32_t(d.gateHead[idx])
		if len(c.byPattern) > 0 {
			r.chain = C.int32_t(c.byPattern[idx])
		}
		if d.canClampChain(int32(idx)) {
			r.clamp = 1
		}
		switch {
		case d.windowable[idx]:
			r.route = C.TR_WINDOW
			r.width = C.int32_t(2 * d.all[idx].winW)
		case d.anchorable[idx] && d.nfas[idx].hasAssert:
			r.route = C.TR_ASSERT_ANCHOR
		case d.anchorable[idx]:
			r.route = C.TR_ANCHOR
		case d.biAnchorable[idx]:
			r.route = C.TR_BI
		case d.batchable[idx] && !(d.gate[idx] && d.gateHead[idx] >= 0):
			r.route = C.TR_BATCH
		default:
			r.route = C.TR_GO
		}
		if n := d.nfas[idx]; n != nil && n.nword > 8 && r.route != C.TR_GO && r.route != C.TR_ASSERT_ANCHOR {
			r.wide = 1
		}
	}
	for lit := range pf.li.literals {
		l := C.tr_literal{start: C.int32_t(len(p.edges))}
		if lit < len(c.byLiteral) {
			l.slot = C.int32_t(c.byLiteral[lit])
		}
		p.lits = append(p.lits, l)
		if lit >= len(d.litToPat) {
			continue
		}
		if len(d.litToPat[lit]) > math.MaxInt32-len(p.edges) {
			return
		}
		for j, idx := range d.litToPat[lit] {
			e := C.tr_edge{idx: C.int32_t(idx), head: -1, tail: -1}
			if d.anchorable[idx] {
				e.head = C.int32_t(d.litHead[lit][j])
			}
			if d.biAnchorable[idx] {
				e.head = C.int32_t(d.litBiHead[lit][j])
				e.tail = C.int32_t(d.litBiTail[lit][j])
			}
			p.edges = append(p.edges, e)
		}
	}
	p.lits = append(p.lits, C.tr_literal{start: C.int32_t(len(p.edges))})
	pf.prepareTriggers()
	d.fusion = p
}

func (d *mvsDB) scanNativeTriggers(data []byte, sc *scratch, handler MatchHandler) (bool, bool, error) {
	p := d.fusion
	pf, ok := d.pf.(*cgoPrefilter)
	if p == nil || !ok || d.kernel == nil || d.kernel.testStatus != nil || sc.allow != nil || len(data) > math.MaxInt32 || anchorCBatchEnabled || anchorMergedEnabled {
		return false, false, nil
	}
	t := &sc.trigger
	if len(t.state) != d.n || len(t.history) != len(p.offset)-1 {
		*t = triggerScratch{state: make([]C.tr_state, d.n), history: make([]C.tr_history, len(p.offset)-1), out: make([]C.tr_event, d.n), queues: make([]int32, d.n*4), next: make([]int32, cgoPrefilterInitialPairCapacity), pairs: make([]int32, cgoPrefilterInitialPairCapacity*2)}
	}
	deferred := 0
	if runtime.GOMAXPROCS(0) > 1 {
		deferred = 1
	}
	t.gen++
	if t.gen == 0 {
		clear(t.state)
		clear(t.history)
		t.gen = 1
	}
	count, need := p.run(d.kernel, pf, data, t, deferred)
	if count == -1 && need > len(t.next) && need <= math.MaxInt32/2 {
		t.next = make([]int32, need)
		t.pairs = make([]int32, 2*need)
		count, _ = p.run(d.kernel, pf, data, t, deferred)
	}
	if count < 0 {
		return false, false, nil
	}
	for _, e := range t.out[:count] {
		idx := int(e.idx)
		var stop bool
		var err error
		switch e.kind {
		case C.TR_HIT:
			stop, err = d.finalizeHit(idx, data, sc, handler)
		case C.TR_ERROR, C.TR_ANCHOR_ERROR:
			stage := "exists"
			if e.kind == C.TR_ANCHOR_ERROR {
				stage = "anchored"
			}
			return true, false, &nativeExecutionError{stage: stage, index: idx, code: int(e.lo)}
		case C.TR_REVERSE, C.TR_ASSERT:
			span := [1]anchorSpan{{int32(e.lo), int32(e.hi)}}
			hit := false
			if e.kind == C.TR_ASSERT {
				hit = d.nfas[idx].existsInAssertAnchored(data, d.sharedBound(data, sc), span[:], sc.anchorPrev, sc.anchorCand)
			} else {
				hit = d.revNFAs[idx].existsInReverseAnchored(data, span[:], sc.anchorPrev, sc.anchorCand, sc.anchorActive)
			}
			if hit {
				stop, err = d.finalizeHit(idx, data, sc, handler)
			}
		case C.TR_VERIFY, C.TR_DEFER:
			winLo := int(e.lo)
			if e.kind == C.TR_DEFER {
				var hit bool
				hit, err = d.existsNoReport(idx, data, winLo, sc)
				if err == nil && hit {
					stop = !handler(Match{ID: d.all[idx].id, From: -1, To: -1})
				}
			} else if winLo >= 0 {
				stop, err = d.verifyGateLocalized(idx, data, winLo, sc, handler)
			} else {
				stop, err = d.verifyOne(idx, data, sc, handler)
			}
		}
		if stop || err != nil {
			return true, stop, err
		}
	}
	return true, false, nil
}

func (t *triggerScratch) hitBufferBytes() uint64 {
	return 4 * (uint64(cap(t.pairs)) + uint64(cap(t.next)))
}
