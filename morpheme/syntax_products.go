package morpheme

// syntaxProducts and syntaxMeasures contain only structural results. A
// reduction borrows the lexical ring and symbols of the originating
// lane, with no reference to the input or independently advanced lexer.
type syntaxProducts struct {
	sr            shiftReduceState
	obs           langObserverState
	calls         callState
	literals      literalState
	sequences     sequenceState
	method        MemberCall
	totalComps    uint32
	totalRels     uint32
	retainedComps [MaxRetainedComps]CompositeAtom
	retainedCompN uint16
	relations     [MaxRelations]SemanticRelation
	relationN     uint16
	islands       [MaxGrammarIslands]GrammarIsland
	islandCount   uint8
}

type syntaxMeasures struct {
	compHist      [NumCompositeKinds]uint32
	truthHist     [6]uint32
	fragMask      FragmentMask
	completeComps uint32
	partialComps  uint32
	nestedComps   uint32
}

type reductionLane struct {
	*laneState
	*syntaxProducts
	*syntaxMeasures
}

// This view has no stored back-reference. A copied, closed workspace
// always owns the selected results.
func (w *Workspace) reduction(i int) reductionLane {
	l := &w.lanes[i]
	if a := w.branch; a != nil {
		return reductionLane{l, &a.products, &a.measures}
	}
	return reductionLane{l, &l.syntaxProducts, &l.syntaxMeasures}
}
