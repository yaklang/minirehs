package ragel

import (
	"errors"
	"math/bits"
)

// A fixed role normally has one logical spelling. Roles whose container
// is resolved by a separate production may need several. The bound is
// per role, not per grammar.
const activationVariants = 4

type activationRole struct {
	splitTail bool
	plans     [activationVariants]*SymbolPlan
	fork      [256]uint8
	n         int
}
type activationTransports struct {
	roles [MaxFieldRoles]*activationRole
	width int
}

// ObserveActivationSymbols attaches a logical alphabet to an activation
// already declared for the same roles. Repeated bindings share a lane.
// There is no late binding to a field, even for diagnostic consumers.
func (b *Builder) ObserveActivationSymbols(p *ActivationPlan, d *SymbolPlan, roles uint64) error {
	prev := b.viewTerms.scopes
	if prev == nil || p == nil || prev.activation != p || d == nil || roles == 0 || roles&^prev.activationRoles != 0 {
		return errors.New("ragel: activation symbols require a declared field grammar")
	}
	var transports activationTransports
	if prev.transports != nil {
		transports = *prev.transports
	}
	for ; roles != 0; roles &= roles - 1 {
		k := bits.TrailingZeros64(roles)
		var r activationRole
		if prior := transports.roles[k]; prior != nil {
			r = *prior
		}
		found := false
		for _, candidate := range r.plans[:r.n] {
			found = found || candidate == d
		}
		if found {
			continue
		}
		if r.n == len(r.plans) {
			return errors.New("ragel: too many activation spellings on one role")
		}
		r.plans[r.n] = d
		for i, action := range d.action {
			// Special transitions inspecting the last byte of a word
			// need independent lookbehind. Ordinary letters share it.
			c := byte(i)
			if p.source.words.Accepts(c) && (p.pairs.base[c] != 0 || c == ']' || c == ' ' || c == '-' || c == ';' || c == '.' || c == '!' || c == '=') {
				r.splitTail = true
			}
			if action != symByte {
				r.fork[i] |= 1 << r.n
			}
		}
		r.n++
		transports.roles[k] = &r
		transports.width = max(transports.width, r.n)
	}
	q := *prev
	q.transports = &transports
	b.viewTerms.scopes = &q
	return nil
}

type activationEvidence struct {
	trace activationTrace
	words activationSpans
}

func (e *activationEvidence) inherit(src *activationEvidence) {
	e.trace.count = src.trace.count
	copy(e.trace.rows[:], src.trace.rows[:src.trace.count])
	e.words.reset()
	e.words.n, e.words.discarded, e.words.logical = src.words.n, src.words.discarded, src.words.logical
	copy(e.words.buf.spans[:], src.words.buf.spans[:src.words.n])
}

type activationBranch struct {
	input symbolStream
	scan  activationLexer
	own   activationEvidence
}
type activationBranches struct {
	role             *activationRole
	prefix           activationEvidence
	views            []activationBranch
	attached, active uint8
}

func (g *activationBranches) start(x *activationLexer, r *activationRole) {
	g.role = r
	g.active, g.attached = 0, 0
	if r == nil {
		return
	}
	g.attached = (1 << r.n) - 1
	g.prefix.trace.count = 0
	g.prefix.words.reset()
	x.trace = &g.prefix.trace
	x.shared = &g.prefix.words
}

// Split immediately before the first semantic divergence. The token in
// flight is still waiting for one symbol. The last branch can take the
// prefix evidence in place. No prefix bytes are retained or replayed.
func (g *activationBranches) fork(x *activationLexer, mask uint8) {
	for ; mask != 0; mask &= mask - 1 {
		k := bits.TrailingZeros8(mask)
		v := &g.views[k]
		g.attached &^= 1 << k
		g.active |= 1 << k
		v.input.begin(g.role.plans[k])
		v.scan = *x
		v.scan.decoded = true
		v.scan.shared = nil
		e := &g.prefix
		if g.attached != 0 {
			v.own.inherit(e)
			e = &v.own
		} else {
			x.shared = nil
			x.trace = nil
		}
		v.scan.spans = &e.words
		v.scan.trace = &e.trace
	}
}
func (g *activationBranches) step(x *activationLexer, b byte, i int, sc *Scratch) {
	if g.attached != 0 {
		split := g.role.fork[b] & g.attached
		// A long logical identifier uses the last byte of its bounded
		// witness as lookbehind. Physical tokens retain the actual tail.
		if g.role.splitTail && x.token.run == activationWordRun && x.token.count >= activationPrefixSize ||
			(b == '/' || b == '\\') && x.token.first.Byte == '.' ||
			b == ':' && (x.firstTrimLB == '\'' || x.firstTrimLB == '"' || x.token.first.Byte == '\'' || x.token.first.Byte == '"') {

			split = g.attached
		}
		if split != 0 {
			g.fork(x, split)
		}
	}
	for mask := g.active; mask != 0; mask &= mask - 1 {
		v := &g.views[bits.TrailingZeros8(mask)]
		if v.input.n|v.input.count == 0 && v.input.high == 0 && v.input.p.action[b] == symByte {
			v.scan.push(Symbol{SymbolValue: SymbolValue{Byte: b}, Start: i, End: i + 1})
		} else {
			v.input.step(b, i, sc, v.scan.push)
		}
	}
}
func (g *activationBranches) finish(n int) {
	for mask := g.active; mask != 0; mask &= mask - 1 {
		v := &g.views[bits.TrailingZeros8(mask)]
		v.input.finish(n, v.scan.push)
		v.scan.seal(n)
	}
}

// SymbolActivation reads a committed logical activation, retaining
// physical spans only for exact source words and transport units.
// Trace strings are materialized solely for an explicit hit request.
func (p *ActivationPlan) SymbolActivation(f RegionFacts, d *SymbolPlan, project bool, work *LexemeWork, hits *[]ActivationHit) (uint32, LexemeField, bool) {
	x := f.scope(ViewSpec{Kind: ViewRaw})
	if x == nil || p == nil || d == nil || x.plan.activation != p || x.activation == nil {
		return 0, LexemeField{}, false
	}
	c := x.activation
	g := c.branches
	if g == nil || g.role == nil {
		return 0, LexemeField{}, false
	}
	for i, candidate := range g.role.plans[:g.role.n] {
		if d != candidate {
			continue
		}
		lit, words, trace := c.scan.lit, &g.prefix.words, &g.prefix.trace
		if g.active&(1<<i) != 0 {
			v := &g.views[i].scan
			lit, words, trace = v.lit, v.spans, v.trace
		}
		var field LexemeField
		if project {
			field = words.borrow(p, f, TrackRaw, work)
		}
		trace.appendTo(hits)
		return lit, field, true
	}
	return 0, LexemeField{}, false
}
