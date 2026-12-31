package morpheme

// Reading exposes the existing reduction heads without an input,
// scanner or decoder. Slices, pointers and token witnesses are borrowed
// and read-only until the next field starts. Store a projection or an
// evidence value to retain it longer.
type Reading interface {
	reading
}

// Embedding this restricted interface in a private window prevents even
// an interface assertion from revealing a writable Workspace.
type reading interface {
	ReadStatus() AnalysisStatus
	ReadLedger() ResourceLedger
	InputExtent() (consumed uint32, finished bool)
	CompleteSymbolicField() ([]Atom, []BoundaryEvidence, []SymbolicString, bool)
	ConditionalApplication() (CompositeAtom, int64, bool)
	DerivedChanged() bool
	DocumentFences() (seen, balanced bool)
	EffectiveArguments() *ArgumentList
	EffectiveCallNullTest() (CallNullTest, bool)
	EffectiveCallPredicate() (CallPredicate, bool)
	EffectiveComposites() []CompositeAtom
	EffectiveGuardedCall() *GuardedCall
	EffectiveIslands() []GrammarIsland
	EffectiveLiteralBindings() []LiteralBinding
	EffectiveMemberCall() *MemberCall
	EffectiveProjectedChoice() (ProjectedChoice, bool)
	EffectiveProjections() []Projection
	EffectiveQuotedOperand() (QuotedOperand, bool)
	EffectiveScalarExpression() (s ScalarExpression, ok bool)
	EffectiveScalarFilter() (ScalarFilter, bool)
	EffectiveSequences() []StatementSequence
	EffectiveStatementCalls() []StatementCall
	EffectiveStatementTail() *StatementTail
	EffectiveWordApplication() (WordApplication, bool)
	IdentifierIs(a Atom, name string) bool
	IdentifierIsFold(a Atom, name string) bool
	PrimaryAtoms() []Atom
	ProjectContentCoreVector() Semantic128
	ProjectCoreVector() Semantic128
	VersionedTail() []Atom
}

func (w *Workspace) ReadStatus() AnalysisStatus { return w.Status }
func (w *Workspace) ReadLedger() ResourceLedger { return w.Ledger }

type columnWindow struct{ reading }
