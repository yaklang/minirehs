package ragel

import "math/bits"

// A segment without a word hit can still produce facts, e.g. via its
// directory role, a negated predicate or an earlier segment's export.
// Specialize those decisions with the same evaluator as the general case.
// Only bits read by Prior are relevant. Wide layouts or byte-boundary
// predicates keep the general evaluator; no table grows with the input.
type pathDecisions struct {
	mask  uint64
	shift uint
	empty [][2]uint64
}

func compilePathDecisions(p *GrammarPlan) (d pathDecisions) {
	if len(p.rules) == 0 {
		return
	}
	for _, n := range p.nodes {
		switch n.op {
		case condBound:
			return pathDecisions{}
		case condPrior:
			d.mask |= n.arg & p.exports
		}
	}
	d.shift = uint(bits.TrailingZeros64(d.mask))
	const maxRows = 16
	last := d.mask >> d.shift
	if last >= maxRows {
		return pathDecisions{}
	}
	d.empty = make([][2]uint64, last+1)
	for i := range d.empty {
		prior := uint64(i) << d.shift
		d.empty[i][0] = p.pathResult(PathLeaf, prior, 0, 0, 0)
		d.empty[i][1] = p.pathResult(PathDirectory, prior, 0, 0, 0)
	}
	return
}

func (p *GrammarPlan) pathResult(role Role, prior, words uint64, classes Class, boundaries uint32) uint64 {
	eval := grammarEval{plan: p, prior: prior, field: MachineField{FieldFacts: FieldFacts{Role: role, Raw: ViewFacts{
		Words: words, Classes: classes, Boundaries: boundaries | MorphBoundEOF,
	}}}}
	eval.commit()
	return eval.field.Facts
}
