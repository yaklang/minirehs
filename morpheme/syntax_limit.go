package morpheme

// Limits on one structural branch must neither truncate the common
// token stream nor suppress the limit on a subsequent selection of
// that branch. Save a terminal only for a newly exhausted equivalence
// class. Its stack is closed while the source cursor is still current.
type syntaxLimits struct {
	pending [2]syntaxSet
	done    syntaxSet
	count   uint8
	closed  [31]*syntaxStop
}

type syntaxStop struct {
	set    syntaxSet
	result Workspace
}

func (w *Workspace) limitSyntax(lane int, status AnalysisStatus) {
	w.Status |= status | StatusPartial
	if w.cursor == nil || w.cursor.limits == nil {
		return
	}
	keys := w.cursor.choices[lane].primary
	if w.branch != nil {
		keys = w.branch.set
	}
	w.cursor.limits.pending[lane] |= keys &^ w.cursor.limits.done
}

func (s *syntaxLimits) read(mask uint32) *Workspace {
	if mask != 0 && mask&GrammarShiftReduce == 0 {
		return nil
	}
	k := syntaxKey(mask)
	if s.done&k != 0 {
		for _, x := range s.closed[:s.count] {
			if x.set&k != 0 {
				return &x.result
			}
		}
	}
	return nil
}

const structuralLimit = StatusOverflowDepth | StatusOverflowComposites

func (s *syntaxLimits) commit(w *Workspace) {
	for i, set := range s.pending {
		set &^= s.done
		if set == 0 {
			continue
		}
		q := &w.cursor.choices[i]
		if part := set & q.primary; part != 0 {
			s.halt(w, i, part, nil)
		}
		for _, v := range q.branches[:q.n] {
			if part := set & v.set; part != 0 {
				s.halt(w, i, part, v)
			}
		}
	}
	s.pending = [2]syntaxSet{}
	if w.Status&structuralLimit != 0 {
		w.Status &^= structuralLimit
		if w.Status == StatusPartial {
			w.Status = 0
		}
	}
}

func (s *syntaxLimits) halt(w *Workspace, lane int, set syntaxSet, choice *syntaxChoice) {
	if s.closed[s.count] == nil {
		s.closed[s.count] = new(syntaxStop)
	}
	slot := s.closed[s.count]
	s.count++
	slot.set = set
	s.done |= set
	x := &slot.result
	*x = *w
	x.cursor = nil
	if choice != nil {
		x.cfg.ActiveGrammars = choice.flags
		l := &x.lanes[lane]
		l.syntaxProducts, l.syntaxMeasures = choice.products, choice.measures
		x.Status |= choice.status
	}
	x.InsertTransportBoundary()
	x.Finish()
}
