package ragel

// FoldedTokenSummary is a negative equality proof. Unequal sketches or
// lengths distinguish tokens. A collision is deliberately inconclusive.
type FoldedTokenSummary struct {
	Width  int
	Sketch uint64
	Valid  bool
}

// SummarizeToken consumes a field already bounded by its parent, without
// requiring a manufactured delimiter or retaining the normalized spelling.
func (p *FoldedTokenPlan) SummarizeToken(field string, limit int) FoldedTokenSummary {
	if p == nil || len(field) == 0 || len(field) > limit {
		return FoldedTokenSummary{Width: len(field)}
	}
	h := p.seed
	for i := 0; i < len(field); i++ {
		v := p.fold[field[i]]
		if v == 0 {
			return FoldedTokenSummary{Width: len(field)}
		}
		h = spellingNext(h, v)
	}
	return FoldedTokenSummary{Width: len(field), Sketch: h, Valid: true}
}
