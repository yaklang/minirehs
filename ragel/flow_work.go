package ragel

// Only the additive counters are attributable to a field. In particular
// shared prefixes are measured by the cursor, not inferred from byte masks.
type fieldWork struct {
	raw, derived, joined, matches, islands int
}

func fieldWorkAt(s *GrammarStats) fieldWork {
	return fieldWork{s.RawBytes, s.DerivedBytes, s.JoinedBytes, s.MatcherSteps, s.IslandStarts}
}

// TextWork returns a value snapshot for the current physical occurrence.
// Fields counts the occurrence even if the emitted spelling is empty.
// Framing, message-wide budgets and non-additive maxima stay on FlowCursor.
func (o FlowOutput) TextWork() GrammarStats {
	if o.field == nil || o.field.stream == nil {
		return GrammarStats{}
	}
	a, b := o.field.workStart, fieldWorkAt(&o.field.stream.stats)
	return GrammarStats{Fields: 1, RawBytes: b.raw - a.raw, DerivedBytes: b.derived - a.derived,
		JoinedBytes: b.joined - a.joined, MatcherSteps: b.matches - a.matches, IslandStarts: b.islands - a.islands}
}
