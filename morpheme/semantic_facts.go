package morpheme

// SemanticFacts is a value snapshot of completed shape, boundary,
// salience and language measurements. It owns no tokens, identifiers,
// source bytes or scanner state. A snapshot preserves both transport
// and content coordinates and can be read concurrently after capture.
type SemanticFacts struct {
	counts   semanticCounters
	data     semanticMeasures
	sketch   structuralCounts
	captured bool
}

type semanticMeasures struct {
	status                                            AnalysisStatus
	derived                                           bool
	scanned, viewBytes, atoms, composites, boundaries uint32
	rawAtoms, rawComposites, identities               uint32
	fragments                                         FragmentMask
	language                                          LanguageSummary
	islandCount                                       uint8
	wire, content                                     semanticSurface
}

// Transport and effective lanes can differ in both source statistics
// and salience. Pool at the island boundary, before discarding the heads.
type semanticSurface struct {
	retained                                uint16
	international, mixed, wide              uint32
	comments, controls, separators, lowConf uint32
	first, second, third                    float32
}

func (s *semanticSurface) observe(l *laneState) {
	s.retained = l.retainedAtomN
	s.comments = l.boundBitCounts[3]
	s.controls = l.boundBitCounts[11]
	s.separators = l.boundBitCounts[12]
	s.lowConf = l.lowConfBounds
	for i := uint16(0); i < l.retainedAtomN; i++ {
		flags := l.retainedAtoms[i].Flags
		if flags&AtomFlagCJKOrIntlWord != 0 {
			s.international++
		}
		if flags&AtomFlagMixedScriptToken != 0 {
			s.mixed++
		}
		if flags&AtomFlagFullwidthFolded != 0 {
			s.wide++
		}
	}
}

func (s *semanticSurface) add(v float32) {
	if v > s.first {
		s.third, s.second, s.first = s.second, s.first, v
	} else if v > s.second {
		s.third, s.second = s.second, v
	} else if v > s.third {
		s.third = v
	}
}

func (w *Workspace) semanticMeasures(m *semanticMeasures, wire, content bool) *laneState {
	raw := &w.lanes[0]
	eff := raw
	m.derived = w.DerivedChanged()
	if m.derived {
		eff = &w.lanes[1]
	}
	m.status = w.Status
	m.scanned, m.viewBytes = w.Ledger.BytesScanned, eff.lexer.viewPos
	m.atoms, m.composites, m.boundaries = eff.totalAtoms, eff.totalComps, eff.totalBounds
	m.rawAtoms, m.rawComposites = raw.totalAtoms, raw.totalComps
	m.fragments = w.EffectiveFragments()
	m.language = eff.langSummary
	if wire {
		m.wire.observe(raw)
	}
	if content {
		if wire && raw == eff {
			m.content = m.wire
		} else {
			m.content.observe(eff)
		}
	}
	for i := uint16(0); i < eff.relationN; i++ {
		r := &eff.relations[i]
		if r.StructKind == StructSameIdentity && r.Flags&RelFlagExactByteVerified != 0 {
			m.identities++
		}
	}
	m.islandCount = eff.islandCount
	for i := uint8(0); i < eff.islandCount; i++ {
		g := &eff.islands[i]
		if wire {
			m.wire.add(g.Salience)
		}
		if content {
			x := g.Salience
			if g.Head.Flags&CompFlagFromDecodedView != 0 {
				head := g.Head
				head.Flags &^= CompFlagFromDecodedView
				x = computeCompositeSalience(&head)
			}
			m.content.add(x)
		}
	}
	return eff
}

// The sketch has three different weights. Integral counts let a snapshot
// reproduce the original additions without retaining any token spelling.
type structuralCounts struct {
	singles    [24]int16
	pairs      [24]uint16
	boundaries [24]uint16
}

// Capture cannot finalize a stream. Missing input invalidates the prior
// snapshot, whereas a completed partial or limited input retains status.
func (s *SemanticFacts) Capture(w *Workspace) bool {
	*s = SemanticFacts{}
	if w == nil || !w.finished {
		return false
	}
	eff := w.semanticMeasures(&s.data, true, true)
	s.counts = eff.semanticCounters
	s.sketch.observe(eff)
	s.captured = true
	return true
}

// Status reports the status at commit, including partial and overflow flags.
func (s *SemanticFacts) Status() AnalysisStatus { return s.data.status }

// BytesScanned, DerivedChanged and IslandCount describe the captured field.
func (s *SemanticFacts) BytesScanned() uint32 { return s.data.scanned }
func (s *SemanticFacts) DerivedChanged() bool { return s.data.derived }
func (s *SemanticFacts) IslandCount() int     { return int(s.data.islandCount) }

// Vector and ContentVector reproduce the wire and content observations.
// Core projections omit the structural sketch. Each reports false if
// the snapshot has not captured a completed workspace.
func (s *SemanticFacts) Vector() (Semantic128, bool)            { return s.project(false, true) }
func (s *SemanticFacts) ContentVector() (Semantic128, bool)     { return s.project(true, true) }
func (s *SemanticFacts) CoreVector() (Semantic128, bool)        { return s.project(false, false) }
func (s *SemanticFacts) ContentCoreVector() (Semantic128, bool) { return s.project(true, false) }

func (s *SemanticFacts) project(content, full bool) (Semantic128, bool) {
	if s == nil || !s.captured {
		return Semantic128{}, false
	}
	v := s.data.project(&s.counts, content)
	if full {
		s.sketch.project(&v)
	}
	return v, true
}

// Live lanes provide counters by reference. Only explicit capture copies
// this bounded table for use after workspace reuse.
type semanticCounters struct {
	atomHist        [NumAtomKinds]uint32
	famHist         [NumAtomFamilies]uint32
	famTrans        [NumAtomFamilies][NumAtomFamilies]uint32
	boundBitCounts  [24]uint32
	compHist        [NumCompositeKinds]uint32
	truthHist       [6]uint32
	fragMask        FragmentMask
	lowConfBounds   uint32
	decodedBounds   uint32
	decodedAtoms    uint32
	completeComps   uint32
	partialComps    uint32
	nestedComps     uint32
	exactIdents     uint32
	repeatedIdents  uint32
	maxQuoteDepth   uint8
	maxBracketDepth uint8
	curBracketDepth uint8
}
