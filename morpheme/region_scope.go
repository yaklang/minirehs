package morpheme

import "github.com/yaklang/minirehs/ragel"

// RegionScope pairs caller-pushed region inputs with active RegionOutput
// callbacks so morpheme reducers can operate on the current region without
// exposing raw slices or cross-package unsafe bridges.
type RegionScope struct {
	inline      [128][]byte
	heap        [][]byte
	slots       [][]byte
	activeIdx   int
	activeWidth int
	inCallback  bool
}

// Begin prepares storage for up to n indexed regions without heap allocation
// for messages up to 128 regions, and reuses the backing heap slice for larger
// messages across requests.
func (s *RegionScope) Begin(n int) {
	if s == nil {
		return
	}
	if n <= len(s.inline) {
		s.slots = s.inline[:n]
	} else {
		if cap(s.heap) < n {
			s.heap = make([][]byte, n)
		}
		s.slots = s.heap[:n]
	}
	clear(s.slots)
	s.inCallback = false
	s.activeIdx = -1
	s.activeWidth = 0
}

// Bind associates region index with raw until Clear is called.
func (s *RegionScope) Bind(index int, raw []byte) {
	if s == nil || index < 0 {
		return
	}
	if index >= len(s.slots) {
		need := index + 1
		if need <= len(s.inline) && len(s.slots) == 0 {
			s.slots = s.inline[:need]
		} else {
			if cap(s.heap) < need {
				grow := make([][]byte, need)
				copy(grow, s.slots)
				s.heap = grow
			} else {
				s.heap = s.heap[:need]
				if len(s.slots) > 0 && &s.slots[0] != &s.heap[0] {
					copy(s.heap, s.slots)
				}
			}
			s.slots = s.heap[:need]
		}
	}
	s.slots[index] = raw
}

// Enter opens the active RegionOutput delivery scope.
func (s *RegionScope) Enter(out ragel.RegionOutput) {
	if s == nil {
		return
	}
	s.activeIdx = out.Index()
	s.activeWidth = out.Width()
	s.inCallback = true
}

// Leave closes the active RegionOutput delivery scope.
func (s *RegionScope) Leave() {
	if s == nil {
		return
	}
	s.inCallback = false
	s.activeIdx = -1
	s.activeWidth = 0
}

// Clear drops all bound slice references after the region scan finishes.
func (s *RegionScope) Clear() {
	if s == nil {
		return
	}
	clear(s.slots)
	s.slots = s.slots[:0]
	s.Leave()
}

func (s *RegionScope) current(out ragel.RegionOutput) ([]byte, bool) {
	if s == nil || !s.inCallback {
		return nil, false
	}
	idx := out.Index()
	w := out.Width()
	if idx != s.activeIdx || w != s.activeWidth || idx < 0 || idx >= len(s.slots) {
		return nil, false
	}
	raw := s.slots[idx]
	if raw == nil || len(raw) != w {
		return nil, false
	}
	return raw, true
}

// HasTextTransferASCII checks the raw printable subscription without fetching its source.
func (s *RegionScope) HasTextTransferASCII(out ragel.RegionOutput) bool {
	if !s.inCallback || s.activeIdx != out.Index() || s.activeWidth != out.Width() {
		return false
	}
	x, ok := ragel.ReadPrintable(out.Facts(), ragel.RawView)
	return ok && x.Candidate
}

// ProveLimits runs bounded limit proof on the active delivered region.
func (s *RegionScope) ProveLimits(out ragel.RegionOutput, mode InputMode, fullStats bool, words *IdentifierField, exactNext bool) bool {
	raw, ok := s.current(out)
	if !ok {
		return false
	}
	var st *ragel.StreamStats
	if fullStats {
		st = out.BorrowStats()
	}
	return ProveFieldLimits(raw, mode, st, nil, words, exactNext)
}

// DeclaredOverflows checks whether declared-transport morpheme reduction overflows on the active region.
func (s *RegionScope) DeclaredOverflows(ws *Workspace, out ragel.RegionOutput, mode InputMode, fullStats bool, words *IdentifierField, form ragel.FormSpelling) bool {
	if ws == nil {
		return false
	}
	raw, ok := s.current(out)
	if !ok {
		return false
	}
	var st *ragel.StreamStats
	if fullStats {
		st = out.BorrowStats()
	}
	single, _ := SelectFieldViews(mode, len(raw), st, false, false)
	if !form.Valid() && (mode == ModeForm || mode == ModeQuery) {
		form = ragel.CommittedForm(out.Facts())
	}
	return ws.DeclaredFieldOverflowsWithForm(raw, mode, single, words, form)
}

// Reduce executes Workspace.ReduceField over the active delivered region.
func (s *RegionScope) Reduce(ws *Workspace, out ragel.RegionOutput, mode InputMode, req FieldRequest) bool {
	if ws == nil {
		return false
	}
	raw, ok := s.current(out)
	if !ok {
		return false
	}
	f := out.Facts()
	if !req.Form.Valid() && (mode == ModeForm || mode == ModeQuery) {
		req.Form = ragel.CommittedForm(f)
	}
	ws.reduceField(raw, mode, req, &f)
	return true
}
