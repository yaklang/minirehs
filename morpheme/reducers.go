package morpheme

// CompositeKind classifies a Layer-3 higher-order morpheme reduced from
// Layer-1 Atoms and Layer-2 BoundaryEvidence (Section 6).
type CompositeKind uint8

const (
	CompNone CompositeKind = iota
	CompNumericComparison
	CompBinaryComparison
	CompArithmeticExpr
	CompAssignmentExpr
	CompFunctionCall
	CompGroupExpr
	CompMemberAccess
	CompLogicalExpr
	CompPredicateFragment // Cascaded: Comparison -> Boolean -> Logical -> PredicateFragment
	CompKeyValuePair
	CompElementStart
	CompClosedElement
	CompPipelineChain
	CompSubshellOrTemplate
	CompPathSequence
	CompClause // Adjacent structural keywords with a value and an explicit entry edge
	NumCompositeKinds
)

// FragmentKind classifies Layer-4 Streaming Partial AST / Grammar Island completeness
// and structural missing-context evidence without hallucinating unobserved tokens (Section 7).
type FragmentKind uint8

const (
	FragNone FragmentKind = iota
	FragCompleteExpression
	FragPartialExpression
	FragOpenExpression
	FragClosedExpression
	FragLeftOpenFragment         // Binds unobserved external left context: ' OR 1=1, "> <svg>, ) UNION
	FragRightOpenFragment        // Leaves open quote / trailing comment for external right context: '1'='1, --
	FragMissingOperand           // Operator missing LHS or RHS: 1 +, = 1
	FragMissingOperator          // Unexpected operand juxtaposition
	FragMissingTerminator        // Unclosed quote or /* comment at EOF/barrier
	FragUnmatchedDelimiter       // Unbalanced ) ] } >
	FragIncompleteCall           // fn(arg1, ... without ')'
	FragIncompleteStatement      // Clause keyword + partial body
	FragIsolatedPredicate        // Standalone boolean predicate without full SELECT/IF statement
	FragDetachedAttribute        // Markup attribute assignment (attr=...) outside an observed <tag
	FragDetachedValue            // Standalone scalar/value
	FragEmbeddedLanguageFragment // Inner grammar island inside outer host (JS in HTML attr, {{expr}}, $(cmd))
	FragAmbiguousFragment        // Competing language parses (e.g. math formula vs SQL, table pipe vs shell pipe)
	NumFragmentKinds
)

// FragmentMask tracks all simultaneously applicable FragmentKinds on an island or stream.
type FragmentMask uint32

func fragBit(k FragmentKind) FragmentMask {
	if k == FragNone || k >= NumFragmentKinds {
		return 0
	}
	return 1 << uint(k)
}

// CompositeFlags records provenance, boundary quality, and completeness on a CompositeAtom.
type CompositeFlags uint16

const (
	CompFlagComplete          CompositeFlags = 1 << 0
	CompFlagHasLowConfBound   CompositeFlags = 1 << 1 // Crossed comment, control-char, or ZWSP boundary
	CompFlagFromDecodedView   CompositeFlags = 1 << 2 // Emerged in derived/decoded view
	CompFlagCascadedHigherOrd CompositeFlags = 1 << 3 // Reduced from >=1 lower CompositeAtom
	CompFlagLeftExternalOpen  CompositeFlags = 1 << 4 // Preceded by unmatched quote/close-paren breakout
	CompFlagRightExternalOpen CompositeFlags = 1 << 5 // Followed by unclosed quote or comment tail
	CompFlagInsideDocFence    CompositeFlags = 1 << 6 // Observed inside Markdown ``` code fence
)

// CompositeAtom is a fixed-width, pointer-free Layer-3 higher-order morpheme.
type CompositeAtom struct {
	Kind      CompositeKind
	Frag      FragmentKind
	Op        OperatorCode
	Truth     EvalTruth
	ValRel    ValueRelation
	View      ViewKind
	Flags     CompositeFlags
	Depth     uint8
	FieldID   uint16
	RawStart  uint32
	RawEnd    uint32
	LeftRole  RoleMask
	RightRole RoleMask
}

// Binding ties a delimiter and the right operand to one reduction. A
// field-wide quote count or an unrelated true comparison is not a link.
type Binding struct {
	OperatorGap, OperandGap    BoundaryMask
	OperatorStart, OperatorEnd uint32
	LeftNumeric                bool
	Edge                       AtomKind
	EdgeGap                    BoundaryMask
	EdgeAfterPhrase            bool
	QualifiedEdge              bool // one interrupted identifier between edge and operator
	EdgeStart                  uint32
	OperandStart, OperandEnd   uint32
	OperandTruth               EvalTruth
	Numeric                    bool
	ProjectionComparison       bool // complete group on one side of this very comparison
	Terminated                 bool
}

func (m FragmentMask) Has(k FragmentKind) bool { return m&fragBit(k) != 0 }

// GrammarIsland summarizes a contiguous high-salience local partial-AST structure
// so long surrounding prose cannot dilute a complete local semantic island (Section 7 & 10.6).
type GrammarIsland struct {
	PrimaryComp CompositeKind
	// Head is the exact winning reduction. The island envelope can contain
	// subordinate expressions that must never donate a truth or a span.
	Head      CompositeAtom
	Binding   Binding
	FragMask  FragmentMask
	Truth     EvalTruth
	LangHint  LanguageMask
	View      ViewKind
	FieldID   uint16
	RawStart  uint32
	RawEnd    uint32
	AtomCount uint16
	CompCount uint16
	MaxDepth  uint8
	Salience  float32 // Structural completeness & relation density in [0, 1] (purely descriptive)
}

// LanguageID identifies the 11 supported formal/natural language observers (Section 9).
type LanguageID uint8

const (
	LangSQL LanguageID = iota
	LangJavaScript
	LangHTML
	LangShell
	LangJSON
	LangXML
	LangTemplate
	LangURLParams
	LangLDAP
	LangConfig
	LangProseDoc
	NumLanguages
)

// LanguageMask is a bitset of active candidate LanguageIDs.
type LanguageMask uint16

func langBit(id LanguageID) LanguageMask {
	return 1 << uint(id)
}

// LanguageSummary holds Layer-6 multi-language affinity, ambiguity, conflict, and embedding evidence.
type LanguageSummary struct {
	Affinity        [NumLanguages]float32 // Structural affinity in [0, 1] per language
	ActiveMask      LanguageMask          // Languages activated with non-trivial evidence
	Dominant        LanguageID
	Secondary       LanguageID
	Ambiguity       float32 // Entropy / closeness of top competing languages in [0, 1]
	Conflict        float32 // Incompatible syntax co-occurrence outside clean embedding
	EmbeddedCount   uint16  // Proven host->inner embedded language transitions (HTML->JS, String->Subshell, Text->Template)
	TransitionCount uint16
}

// stackItemKind classifies nodes on Route B / Hybrid BC's bounded 16-depth shift-reduce stack.
type stackItemKind uint8

const (
	stkOperand stackItemKind = iota
	stkOperator
	stkOpenDelim
	stkTagOpen
)

type exprStackNode struct {
	itemKind                                stackItemKind
	atomKind                                AtomKind
	compKind                                CompositeKind
	op                                      OperatorCode
	prec                                    uint8
	roles                                   RoleMask
	val                                     AbstractValue
	rawStart                                uint32
	rawEnd                                  uint32
	fieldID                                 uint16
	scopeID                                 uint8
	lowConf                                 bool
	decoded                                 bool
	inFence                                 bool
	argCount                                uint8
	attrCount                               uint8
	callee                                  bool
	indexed                                 bool
	looseOperand                            bool
	edge                                    delimiterEdge
	numericRelation                         bool
	projectionOperand, projectionComparison bool
	before                                  BoundaryMask
	member                                  bool
	keyStart                                uint32
	parent                                  recordPrefix
	argument                                argumentPrefix
}

type delimiterEdge struct {
	gap         BoundaryMask
	afterPhrase bool
	qualified   bool
	start       uint32
	kind        AtomKind
}

// fixedWindowState holds Route A's 8-slot register window.
type fixedWindowState struct {
	atoms  [8]Atom
	bounds [8]BoundaryEvidence
	count  uint8
}

// shiftReduceState holds Route B / Hybrid BC's bounded 16-depth stack and streaming partial-AST state.
type shiftReduceState struct {
	stack       [MaxExprStackDepth]exprStackNode
	depth       uint8
	openQuotes  uint8
	openTags    uint8
	pendingEdge delimiterEdge // consumed by the next atom only

	// Active Grammar Island accumulator
	curIsland     GrammarIsland
	islandActive  bool
	proseRunAtoms uint16
}

func (sr *shiftReduceState) reset() {
	sr.depth, sr.openQuotes, sr.openTags, sr.proseRunAtoms = 0, 0, 0, 0
	sr.pendingEdge, sr.islandActive = delimiterEdge{}, false
}

// langObserverState holds lightweight per-language structural state for Route C / Hybrid BC.
type langObserverState struct {
	activeMask      LanguageMask
	sqlClauses      uint16
	sqlPredicates   uint16
	sqlComments     uint16
	jsCalls         uint16
	jsMembers       uint16
	jsAssigns       uint16
	htmlOpenTags    uint16
	htmlCloseTags   uint16
	htmlAttrs       uint16
	htmlEventLike   uint16
	shellPipes      uint16
	shellSubshells  uint16
	shellFlags      uint16
	shellRedirects  uint16
	jsonBraces      uint16
	jsonPairs       uint16
	xmlTags         uint16
	tmplBlocks      uint16
	urlKVPairs      uint16
	ldapFilters     uint16
	configLines     uint16
	proseWords      uint16
	cjkWords        uint16
	sentences       uint16
	markdownFences  uint16
	embeddedIslands uint16
	transitions     uint16
	lastDomLang     LanguageID
	hasLastLang     bool
}

const morphemeBinaryRoles = RoleArithOp | RoleCmpOp | RoleBitwiseOp

func operatorPrecedence(op OperatorCode, roles RoleMask) uint8 {
	switch op {
	case OpDot, OpNamespace, OpArrow:
		return 70
	case OpMul, OpDiv, OpMod:
		return 60
	case OpAdd, OpSub, OpConcat:
		return 50
	case OpBitShift:
		return 45
	case OpEq, OpNeq, OpLt, OpLte, OpGt, OpGte, OpIs, OpIsNot, OpLike, OpIn, OpBetween:
		return 40
	case OpBitAnd:
		if roles&RoleSeparator != 0 {
			return 5
		}
		return 35
	case OpNot:
		// A punctuation prefix binds its operand before an infix
		// comparison. Word negation can govern the comparison itself.
		if roles&RoleDelimiter != 0 {
			return 65
		}
		return 30
	case OpAnd:
		return 25
	case OpXor:
		return 22
	case OpOr:
		return 20
	case OpFilter:
		return 16
	case OpAssign, OpColonKV:
		return 15
	case OpPipe, OpRedirect:
		return 10
	default:
		return 0
	}
}

func isValueAtom(a *Atom) bool {
	if a.IsNumeric() || a.IsIdentifierLike() {
		return a.Roles&RoleLogicalOp == 0 && a.Roles&RoleCmpOp == 0 && a.Op != OpDiv && a.Op != OpMod
	}
	return a.Kind == AtomStringLiteralCandidate || a.Kind == AtomQuotedSpan ||
		a.Roles&(RoleNullLiteral|RoleBoolLiteral) != 0
}

// processAtomAndBoundary dispatches (BoundaryEvidence, Atom) into the configured Layer-3/4/5/6 route.
func (w *Workspace) processAtomAndBoundary(laneIdx int, bnd *BoundaryEvidence, atom *Atom) {
	ln := w.reduction(laneIdx)

	// After a declared transport transform, wire punctuation is still
	// an L1/L2 observation but no longer application syntax. The fork
	// already owns all live prefix operands. Continue reducing exactly
	// that view; both raw lexical and decoded resource limits stay live.
	if laneIdx == 0 && w.cfg.DeclaredOnly && w.derived.drv.changed {
		return
	}

	// Enforce hard transport barrier: flush & isolate previous field's partial state!
	if bnd.BlocksReduction() {
		if w.cfg.grammarEnabled(GrammarShiftReduce) {
			w.flushShiftReduceAtBarrier(laneIdx, *bnd)
		}
		ln.win.count = 0
	}

	// Idle observers have no pending production to cancel or advance.
	if w.branch == nil && w.cfg.grammarEnabled(GrammarProjection) && (ln.projection.step != projOff || atom.Roles&RoleProjection != 0) {
		ln.observeProjection(*bnd, *atom)
	}
	callsLit := w.cfg.grammarEnabled(GrammarCallsAndLiterals)
	if callsLit && (ln.calls.pending.headLen != 0 || atom.Kind == AtomStringLiteralCandidate) {
		ln.observeCall(*bnd, *atom)
	}
	if atom.Kind == AtomStringLiteralCandidate {
		if w.branch == nil && (callsLit || w.cfg.grammarEnabled(GrammarStringsOnly|GrammarApplication)) {
			ln.observeString(*atom)
		}
		if callsLit {
			ln.bindLiteral(*bnd, *atom)
		}
	}
	switch w.cfg.Route {
	case RouteFixedWindowA:
		if w.cfg.grammarEnabled(GrammarShiftReduce) {
			w.reduceFixedWindowA(laneIdx, *bnd, *atom)
		}
	case RouteShiftReduceB:
		if w.cfg.grammarEnabled(GrammarShiftReduce) {
			w.reduceShiftReduceB(laneIdx, bnd, atom, false)
		}
	case RouteMultiObserverC:
		if w.cfg.grammarEnabled(GrammarLangObservers) {
			w.observeLanguagesC(laneIdx, bnd, atom, nil)
		}
	case RouteHybridBC:
		if w.cfg.grammarEnabled(GrammarShiftReduce) {
			w.reduceShiftReduceB(laneIdx, bnd, atom, w.cfg.grammarEnabled(GrammarLangObservers))
		}
	}
	if atom.Kind == AtomCommentBoundary && w.cfg.grammarEnabled(GrammarSequences) {
		ln.closeSequence(*atom)
	}
}

// ============================================================================
// Route A: Fixed-Window Register Token Reducer (8-slot sliding window, flat O(1))
// ============================================================================

func (w *Workspace) reduceFixedWindowA(laneIdx int, bnd BoundaryEvidence, atom Atom) {
	ln := w.reduction(laneIdx)
	win := &ln.win
	if int(win.count) < len(win.atoms) {
		win.atoms[win.count] = atom
		win.bounds[win.count] = bnd
		win.count++
	} else {
		copy(win.atoms[:7], win.atoms[1:8])
		copy(win.bounds[:7], win.bounds[1:8])
		win.atoms[7] = atom
		win.bounds[7] = bnd
	}

	n := int(win.count)
	// 3-atom flat patterns: A [op] B
	if n >= 3 && !win.bounds[n-1].BlocksReduction() && !win.bounds[n-2].BlocksReduction() {
		a0, opAtom, a2 := win.atoms[n-3], win.atoms[n-2], win.atoms[n-1]
		lowConf := (win.bounds[n-1].Flags|win.bounds[n-2].Flags)&BoundFlagLowersConfidence != 0
		var flags CompositeFlags
		if lowConf {
			flags |= CompFlagHasLowConfBound
		}
		if atom.View != ViewRaw || (a0.Transform|opAtom.Transform|a2.Transform) != 0 {
			flags |= CompFlagFromDecodedView
		}

		switch {
		case isValueAtom(&a0) && opAtom.Roles&RoleMemberAccess != 0 && a2.IsIdentifierLike():
			w.recordComposite(laneIdx, CompositeAtom{
				Kind: CompMemberAccess, Frag: FragCompleteExpression, Op: opAtom.Op,
				View: atom.View, Flags: flags | CompFlagComplete, FieldID: atom.FieldID,
				RawStart: a0.RawStart, RawEnd: a2.RawEnd, LeftRole: a0.Roles, RightRole: a2.Roles,
			})

		case isValueAtom(&a0) && opAtom.Roles&RoleArithOp != 0 && isValueAtom(&a2):
			folded := foldArithmetic(abstractValueFromAtom(a0), opAtom.Op, abstractValueFromAtom(a2))
			w.recordComposite(laneIdx, CompositeAtom{
				Kind: CompArithmeticExpr, Frag: FragCompleteExpression, Op: opAtom.Op,
				Truth: folded.Truth, View: atom.View, Flags: flags | CompFlagComplete,
				FieldID: atom.FieldID, RawStart: a0.RawStart, RawEnd: a2.RawEnd,
				LeftRole: a0.Roles, RightRole: a2.Roles,
			})

		case isValueAtom(&a0) && opAtom.Roles&RoleCmpOp != 0 && isValueAtom(&a2):
			vrel, truth, _ := w.evaluateComparison(abstractValueFromAtom(a0), opAtom.Op, abstractValueFromAtom(a2))
			ck := CompBinaryComparison
			if a0.IsNumeric() && a2.IsNumeric() {
				ck = CompNumericComparison
			}
			w.recordComposite(laneIdx, CompositeAtom{
				Kind: ck, Frag: FragCompleteExpression, Op: opAtom.Op,
				Truth: truth, ValRel: vrel, View: atom.View, Flags: flags | CompFlagComplete,
				FieldID: atom.FieldID, RawStart: a0.RawStart, RawEnd: a2.RawEnd,
				LeftRole: a0.Roles, RightRole: a2.Roles,
			})

		case a0.IsIdentifierLike() && (opAtom.Op == OpColonKV || opAtom.Roles&RoleAssignOp != 0) && isValueAtom(&a2):
			ck := CompAssignmentExpr
			if opAtom.Op == OpColonKV {
				ck = CompKeyValuePair
			}
			w.recordComposite(laneIdx, CompositeAtom{
				Kind: ck, Frag: FragCompleteExpression, Op: opAtom.Op,
				View: atom.View, Flags: flags | CompFlagComplete, FieldID: atom.FieldID,
				RawStart: a0.RawStart, RawEnd: a2.RawEnd, LeftRole: a0.Roles, RightRole: a2.Roles,
			})
		}
	}

	// 4-atom flat function call: IDENT '(' ARG ')' or 3-atom IDENT '(' ')'
	if n >= 3 && atom.Roles&RoleParenClose != 0 {
		if win.atoms[n-2].Roles&RoleParenOpen != 0 && win.atoms[n-3].IsIdentifierLike() {
			w.recordComposite(laneIdx, CompositeAtom{
				Kind: CompFunctionCall, Frag: FragCompleteExpression, View: atom.View,
				Flags: CompFlagComplete, FieldID: atom.FieldID,
				RawStart: win.atoms[n-3].RawStart, RawEnd: atom.RawEnd,
				LeftRole: win.atoms[n-3].Roles, RightRole: atom.Roles,
			})
		} else if n >= 4 && win.atoms[n-3].Roles&RoleParenOpen != 0 && win.atoms[n-4].IsIdentifierLike() {
			w.recordComposite(laneIdx, CompositeAtom{
				Kind: CompFunctionCall, Frag: FragCompleteExpression, View: atom.View,
				Flags: CompFlagComplete, FieldID: atom.FieldID,
				RawStart: win.atoms[n-4].RawStart, RawEnd: atom.RawEnd,
				LeftRole: win.atoms[n-4].Roles, RightRole: atom.Roles,
			})
		}
	}
}

// ============================================================================
// Route B & Hybrid BC: Bounded 16-Depth Shift-Reduce + Streaming Partial AST
// ============================================================================

func (w *Workspace) reduceShiftReduceB(laneIdx int, bnd *BoundaryEvidence, atom *Atom, notifyObservers bool) {
	ln := w.reduction(laneIdx)
	sr := &ln.sr
	lowConf := bnd.Flags&BoundFlagLowersConfidence != 0
	decoded := atom.View != ViewRaw || atom.Transform != 0 || bnd.Flags&BoundFlagDecoded != 0
	inFence := ln.lexer.inFenceRegion
	// A new independent line cannot complete the previous line's loose
	// operand or punctuation run. Preserve continued operators and groups.
	if bnd.KindMask&BoundLineBreak != 0 && sr.depth > 0 && findTopBarrierIndex(sr) < 0 &&
		(isValueAtom(atom) && sr.stack[sr.depth-1].itemKind == stkOperand ||
			atom.Roles&morphemeBinaryRoles != 0 && sr.stack[sr.depth-1].itemKind == stkOperator) {
		w.flushShiftReduceAtBarrier(laneIdx, *bnd)
	}
	edge := sr.pendingEdge
	sr.pendingEdge = delimiterEdge{}

	if notifyObservers {
		w.observeLanguagesC(laneIdx, bnd, atom, nil)
	}

	// Track prose runs vs structured islands for localized Grammar Island segmentation
	if atom.Roles&RoleNaturalWord != 0 && atom.Kind != AtomKeywordCandidate && sr.depth == 0 {
		sr.proseRunAtoms++
		if sr.proseRunAtoms >= 3 && sr.islandActive {
			w.commitCurrentIsland(laneIdx)
		}
	} else if atom.Kind.Family() == FamilyOperator || atom.Kind.Family() == FamilyTagMarkup || atom.Kind == AtomKeywordCandidate {
		sr.proseRunAtoms = 0
	}

	// 0. Detect unclosed string literal / Left-Open quote breakout!
	if atom.Flags&AtomFlagUnclosedQuote != 0 {
		ln.fragMask |= fragBit(FragMissingTerminator) | fragBit(FragRightOpenFragment)
		if sr.depth == 0 {
			ln.fragMask |= fragBit(FragLeftOpenFragment)
		}
	}
	// Detect leading single/double quote closed immediately followed by SQL/JS/Shell operator (e.g. '1' OR '1'='1 or ' OR 1=1)
	if atom.Kind == AtomQuote {
		if atom.Flags&AtomFlagUnclosedQuote != 0 {
			sr.pendingEdge = delimiterEdge{start: atom.RawStart, kind: AtomQuote, gap: bnd.EffectiveKindMask(),
				afterPhrase: ln.quoteAfterPhrase(*bnd)}
			ln.fragMask |= fragBit(FragLeftOpenFragment)
		}
		sr.openQuotes++
		if sr.depth == 0 && sr.openQuotes == 1 {
			ln.fragMask |= fragBit(FragLeftOpenFragment)
		}
	}

	// 1. Detect Embedded Language Fragments inside String Literals (e.g. "$(cmd)", "${expr}", "<tag>", "{{expr}}")
	if (atom.Kind == AtomStringLiteralCandidate || atom.Kind == AtomQuotedSpan) && atom.ByteLen >= 5 {
		// Lightweight structural cues from subshell/template/tag characters inside quoted span
		// (tracked via observer embedded transition when followed/preceded by active host context)
		if sr.openTags > 0 && sr.depth > 0 && sr.stack[sr.depth-1].op == OpEq {
			// Attribute value on an open HTML/XML tag: e.g. attr="fn(1)" or href="scheme:..."
			ln.fragMask |= fragBit(FragEmbeddedLanguageFragment)
			ln.obs.embeddedIslands++
		}
	}

	// 2. Statement terminator ';' or newline comment boundary: reduce pending expressions
	if atom.Kind == AtomStatementBoundary {
		w.reduceStackToPrec(laneIdx, 1, notifyObservers)
		// Check pipeline / chained statement: if an operand/call sits on stack before ';', record pipeline/chain readiness
		if sr.depth > 0 && sr.stack[sr.depth-1].itemKind == stkOperator {
			ln.fragMask |= fragBit(FragMissingOperand)
		}
		w.commitCurrentIsland(laneIdx)
		// Keep top completed statement summary if followed by next command, or collapse stack cleanly
		if sr.depth > 1 {
			sr.depth = 1
		}
		return
	}

	if atom.Kind == AtomCommentBoundary {
		// Trailing '--' or '#' after an expression creates a classic RightOpenFragment (commenting out external suffix!)
		w.reduceStackToPrec(laneIdx, 1, notifyObservers)
		ln.fragMask |= fragBit(FragRightOpenFragment)
		if sr.islandActive {
			sr.curIsland.FragMask |= fragBit(FragRightOpenFragment)
			if sr.curIsland.Head.RawEnd == ln.lexer.prevAtomEnd && (!sr.curIsland.Binding.QualifiedEdge || atom.Roles&RoleSuffixOp != 0) {
				sr.curIsland.Binding.Terminated = true
				sr.curIsland.Head.Flags |= CompFlagRightExternalOpen
			}
			w.commitCurrentIsland(laneIdx)
		}
		return
	}

	// 3. Markup Tag Open / Close handling (<tag attr=val> ... </tag>)
	markupOn := w.cfg.astEnabled(GrammarASTMarkup)
	if markupOn && atom.Roles&RoleTagOpen != 0 && (atom.Kind == AtomTagOpenCandidate || (atom.Op == OpLt && bnd.KindMask&BoundTag != 0 && !w.topIsNumericOrExpr(sr))) {
		// Defer '<' disambiguation: push as dual candidate; if followed by identifier with zero whitespace -> TagOpen!
		w.pushStackNode(laneIdx, &exprStackNode{
			itemKind: stkOperator,
			atomKind: atom.Kind,
			before:   bnd.EffectiveKindMask(),
			op:       OpLt,
			prec:     operatorPrecedence(OpLt, atom.Roles),
			roles:    atom.Roles,
			rawStart: atom.RawStart,
			rawEnd:   atom.RawEnd,
			fieldID:  atom.FieldID,
			scopeID:  atom.ScopeID,
			lowConf:  lowConf,
			decoded:  decoded,
			inFence:  inFence,
		})
		return
	}

	// Convert `<` + adjacent `ident` into `stkTagOpen` (`<tag`, `<img`, `</tag`, or sibling `<div><span>`)!
	if markupOn && atom.IsIdentifierLike() && sr.depth > 0 {
		top := &sr.stack[sr.depth-1]
		prevIsNonTagExpr := sr.depth >= 2 && sr.stack[sr.depth-2].itemKind == stkOperand &&
			sr.stack[sr.depth-2].compKind != CompElementStart && sr.stack[sr.depth-2].compKind != CompClosedElement
		if top.itemKind == stkOperator && top.roles&RoleTagOpen != 0 && bnd.Flags&BoundFlagContinuous != 0 && !prevIsNonTagExpr {
			// Collapse preceding completed sibling tag operand so sequential HTML tags stay O(1) stack depth!
			if sr.depth >= 2 && (sr.stack[sr.depth-2].compKind == CompElementStart || sr.stack[sr.depth-2].compKind == CompClosedElement) {
				sr.stack[sr.depth-2] = *top
				sr.depth--
				top = &sr.stack[sr.depth-1]
			}
			top.itemKind = stkTagOpen
			top.compKind = CompElementStart
			ln.literals.start = top.rawStart
			ln.literals.owner, ln.literals.length = ln.targetName(*atom)
			if top.atomKind == AtomTagOpenCandidate || inFence {
				ln.literals.length = 0
			}
			top.rawEnd = atom.RawEnd
			sr.openTags++
			w.touchIsland(laneIdx, CompElementStart, top.rawStart, atom.RawEnd, LangHTML)
			return
		}
	}

	// Close of `<tag ...>` on `>` or `/>`
	if markupOn && (atom.Op == OpGt || atom.Kind == AtomTagCloseCandidate) && sr.openTags > 0 {
		if idx := findTopTagOpen(sr); idx >= 0 {
			// Fold any attribute assignments inside `<tag attr=val>`
			w.reduceStackAbove(laneIdx, idx, 1, notifyObservers)
			tagNode := sr.stack[idx]
			sr.depth = uint8(idx)
			if sr.openTags > 0 {
				sr.openTags--
			}
			flags := CompositeFlags(CompFlagComplete)
			if tagNode.decoded || decoded {
				flags |= CompFlagFromDecodedView
			}
			if tagNode.inFence || inFence {
				flags |= CompFlagInsideDocFence
			}
			compKind := CompElementStart
			frag := FragClosedExpression
			if tagNode.atomKind == AtomTagOpenCandidate {
				// Closing tag `</tag>` pairs with preceding ElementStart -> CompClosedElement!
				compKind = CompClosedElement
				w.recordRelation(laneIdx, SemanticRelation{
					StructKind: StructOpenClose,
					View:       atom.View,
					Flags:      RelFlagSameField | RelFlagSameView,
					RawStart:   tagNode.rawStart,
					RawEnd:     atom.RawEnd,
				})
			}
			comp := CompositeAtom{
				Kind: compKind, Frag: frag, View: atom.View, Flags: flags,
				Depth: sr.depth, FieldID: atom.FieldID,
				RawStart: tagNode.rawStart, RawEnd: atom.RawEnd,
				LeftRole: RoleTagOpen, RightRole: RoleTagClose,
			}
			w.recordComposite(laneIdx, comp)
			if notifyObservers {
				w.observeLanguagesC(laneIdx, bnd, atom, &comp)
			}
			w.pushStackNode(laneIdx, &exprStackNode{
				itemKind: stkOperand,
				compKind: compKind,
				roles:    RoleTagClose,
				rawStart: tagNode.rawStart,
				rawEnd:   atom.RawEnd,
				fieldID:  atom.FieldID,
				scopeID:  atom.ScopeID,
				decoded:  decoded,
				inFence:  inFence,
			})
			return
		}
	}

	// 4. Open Brackets: '(', '[', '{', '{{', '$(', '${'
	if atom.Kind == AtomBracketOpen {
		callee := false
		// A completed scalar header precedes its own block. Finish it
		// before the brace takes the last operand. A call or group may
		// still own the block, as in a function declaration.
		if atom.Roles == RoleBraceOpen && sr.depth >= 3 && sr.stack[sr.depth-1].itemKind == stkOperand &&
			sr.stack[sr.depth-1].compKind == CompNone && sr.stack[sr.depth-2].itemKind == stkOperator {
			w.reduceStackAbove(laneIdx, findTopBarrierIndex(sr), 1, notifyObservers)
		}
		// Bind a qualified owner before arguments or a subscript. Each
		// owner can share a frame with its opening delimiter.
		callsOn := w.cfg.astEnabled(GrammarASTCalls)
		if callsOn && sr.depth >= 3 && sr.stack[sr.depth-2].roles&RoleMemberAccess != 0 &&
			atom.Roles&(RoleParenOpen|RoleSquareOpen) != 0 {
			w.reduceStackAbove(laneIdx, findTopBarrierIndex(sr), operatorPrecedence(OpDot, RoleMemberAccess), notifyObservers)
		}
		if callsOn && sr.depth > 0 && sr.stack[sr.depth-1].itemKind == stkOperand &&
			(sr.stack[sr.depth-1].roles&RoleIdentifier != 0 || sr.stack[sr.depth-1].compKind == CompMemberAccess) &&
			atom.Roles&RoleParenOpen != 0 && atom.Roles&RoleTemplateDelim == 0 {
			if sr.stack[sr.depth-1].roles&RoleGuard != 0 && ln.startsGuard(*atom) {
				// A guard owns a group, not the call's first argument.
				// The guard token survives on the typed ring.
				sr.depth--
			} else {
				callee = true
				sr.stack[sr.depth-1].roles |= RoleCallableCand
			}
		}
		if atom.Roles&RoleTemplateDelim != 0 && w.cfg.astEnabled(GrammarASTTemplate|GrammarASTShell) {
			ln.fragMask |= fragBit(FragEmbeddedLanguageFragment)
			ln.obs.embeddedIslands++
		}
		w.pushStackNode(laneIdx, &exprStackNode{
			itemKind: stkOpenDelim,
			atomKind: atom.Kind,
			before:   bnd.EffectiveKindMask(),
			roles:    atom.Roles,
			rawStart: atom.RawStart,
			rawEnd:   atom.RawEnd,
			fieldID:  atom.FieldID,
			scopeID:  atom.ScopeID,
			lowConf:  lowConf,
			decoded:  decoded,
			inFence:  inFence,
			callee:   callee,
		})
		return
	}

	// 5. Close Brackets: ')', ']', '}', '}}'
	if atom.Kind == AtomBracketClose {
		openIdx := findMatchingOpenDelim(sr)
		if openIdx < 0 {
			// Unmatched closing bracket! Classic Left-Open breakout fragment: `) OR (1=1`
			ln.fragMask |= fragBit(FragUnmatchedDelimiter) | fragBit(FragLeftOpenFragment)
			sr.pendingEdge = delimiterEdge{start: atom.RawStart, kind: atom.Kind, gap: bnd.EffectiveKindMask()}
			w.touchIsland(laneIdx, CompGroupExpr, atom.RawStart, atom.RawEnd, 0)
			sr.curIsland.FragMask |= fragBit(FragUnmatchedDelimiter) | fragBit(FragLeftOpenFragment)
			return
		}
		openNode := sr.stack[openIdx]
		if !matchesCloser(openNode.roles, atom.Roles) {
			// A mismatched pair cannot certify constant arithmetic or
			// supply an independent leading escape to the next operator.
			ln.fragMask |= fragBit(FragUnmatchedDelimiter)
			sr.popGroup(openIdx, openNode)
			w.pushStackNode(laneIdx, &exprStackNode{itemKind: stkOperand, rawStart: openNode.rawStart,
				rawEnd: atom.RawEnd, fieldID: atom.FieldID, scopeID: openNode.scopeID, inFence: inFence, decoded: decoded})
			return
		}
		w.reduceStackAbove(laneIdx, openIdx, 1, notifyObservers)
		var innerVal AbstractValue
		var innerNumeric, innerProjectionComparison bool
		hasInner := false
		if int(sr.depth) == openIdx+2 && sr.stack[sr.depth-1].itemKind == stkOperand &&
			openNode.roles&RoleParenOpen != 0 && openNode.roles&RoleTemplateDelim == 0 &&
			openNode.argCount == 0 && !openNode.looseOperand && !openNode.callee && !openNode.indexed {
			innerVal = sr.stack[sr.depth-1].val
			innerNumeric = sr.stack[sr.depth-1].numericRelation
			innerProjectionComparison = sr.stack[sr.depth-1].projectionComparison
			hasInner = true
		}
		sr.popGroup(openIdx, openNode)

		// Was this a FunctionCall `callee(args)`?
		if openNode.callee {
			flags := CompositeFlags(CompFlagComplete)
			if openNode.lowConf || lowConf {
				flags |= CompFlagHasLowConfBound
			}
			if openNode.decoded || decoded {
				flags |= CompFlagFromDecodedView
			}
			if openNode.inFence || inFence {
				flags |= CompFlagInsideDocFence
			}
			comp := CompositeAtom{
				Kind: CompFunctionCall, Frag: FragCompleteExpression,
				View: atom.View, Flags: flags, Depth: sr.depth, FieldID: atom.FieldID,
				RawStart: openNode.rawStart, RawEnd: atom.RawEnd,
				LeftRole: openNode.roles, RightRole: atom.Roles,
			}
			w.recordComposite(laneIdx, comp)
			w.recordRelation(laneIdx, SemanticRelation{
				StructKind: StructCalleeArgument,
				View:       atom.View,
				Flags:      RelFlagSameField | RelFlagSameView | RelFlagSameScope,
				RawStart:   openNode.rawStart,
				RawEnd:     atom.RawEnd,
				LeftSlot:   openNode.val.SymSlot,
			})
			if notifyObservers {
				w.observeLanguagesC(laneIdx, bnd, atom, &comp)
			}
			w.pushStackNode(laneIdx, &exprStackNode{
				itemKind: stkOperand,
				compKind: CompFunctionCall,
				roles:    RoleCallableCand,
				val:      AbstractValue{FieldID: atom.FieldID, View: atom.View, ScopeID: openNode.scopeID},
				rawStart: openNode.rawStart,
				rawEnd:   atom.RawEnd,
				fieldID:  atom.FieldID,
				scopeID:  openNode.scopeID,
				lowConf:  openNode.lowConf || lowConf,
				decoded:  openNode.decoded || decoded,
				inFence:  openNode.inFence || inFence,
			})
			return
		}

		// Template / Subshell `{{ ... }}`, `$( ... )`, `${ ... }` vs GroupExpression `( ... )`
		compKind := CompGroupExpr
		frag := FragClosedExpression
		if openNode.indexed && w.cfg.astEnabled(GrammarASTCalls) {
			compKind = CompMemberAccess
			w.recordRelation(laneIdx, SemanticRelation{StructKind: StructOwnerAttribute, View: atom.View,
				Flags: RelFlagSameField | RelFlagSameView, RawStart: openNode.rawStart, RawEnd: atom.RawEnd, LeftSlot: openNode.val.SymSlot})
		} else if openNode.roles&RoleTemplateDelim != 0 && w.cfg.astEnabled(GrammarASTTemplate|GrammarASTShell) {
			compKind = CompSubshellOrTemplate
			frag = FragEmbeddedLanguageFragment
		}
		flags := CompositeFlags(CompFlagComplete)
		if openNode.decoded || decoded {
			flags |= CompFlagFromDecodedView
		}
		if openNode.inFence || inFence {
			flags |= CompFlagInsideDocFence
		}
		if openNode.lowConf || lowConf {
			flags |= CompFlagHasLowConfBound
		}
		comp := CompositeAtom{
			Kind: compKind, Frag: frag, Truth: innerVal.Truth,
			View: atom.View, Flags: flags, Depth: sr.depth, FieldID: atom.FieldID,
			RawStart: openNode.rawStart, RawEnd: atom.RawEnd,
			LeftRole: openNode.roles, RightRole: atom.Roles,
		}
		w.recordComposite(laneIdx, comp)
		w.recordRelation(laneIdx, SemanticRelation{
			StructKind: StructOpenClose,
			Truth:      innerVal.Truth,
			View:       atom.View,
			Flags:      RelFlagSameField | RelFlagSameView,
			RawStart:   openNode.rawStart,
			RawEnd:     atom.RawEnd,
		})
		if notifyObservers {
			w.observeLanguagesC(laneIdx, bnd, atom, &comp)
		}
		if openNode.member {
			compKind, openNode.rawStart = CompKeyValuePair, openNode.keyStart
			relation := StructContainerMember
			switch openNode.op {
			case OpArrow:
				compKind, relation = CompMemberAccess, StructOwnerAttribute
			case OpAssign, OpEq:
				compKind, relation = CompAssignmentExpr, StructSourceDestination
			}
			w.recordComposite(laneIdx, CompositeAtom{Kind: compKind, Frag: FragClosedExpression,
				Op: openNode.op, Flags: flags, Depth: sr.depth, FieldID: atom.FieldID, View: atom.View,
				RawStart: openNode.keyStart, RawEnd: atom.RawEnd})
			w.recordRelation(laneIdx, SemanticRelation{StructKind: relation, Op: openNode.op, View: atom.View,
				Flags: RelFlagSameField | RelFlagSameView, RawStart: openNode.keyStart, RawEnd: atom.RawEnd})
			hasInner, innerNumeric = false, false
		}
		if !hasInner {
			innerVal = AbstractValue{FieldID: atom.FieldID, View: atom.View, ScopeID: openNode.scopeID}
		}
		w.pushStackNode(laneIdx, &exprStackNode{
			itemKind:             stkOperand,
			compKind:             compKind,
			roles:                openNode.roles,
			val:                  innerVal,
			numericRelation:      innerNumeric && compKind == CompGroupExpr,
			projectionOperand:    compKind == CompGroupExpr && ln.projection.closedEnd == atom.RawEnd && ln.projection.groupOpen == openNode.rawStart && ln.projection.cur.FieldID == atom.FieldID,
			projectionComparison: hasInner && innerProjectionComparison && compKind == CompGroupExpr,
			rawStart:             openNode.rawStart, before: openNode.before,
			rawEnd:  atom.RawEnd,
			fieldID: atom.FieldID,
			scopeID: openNode.scopeID,
			decoded: openNode.decoded || decoded,
			inFence: openNode.inFence || inFence,
		})
		return
	}

	// 6. Comma ',' inside function call / array / list
	if atom.Kind == AtomComma {
		openIdx := findMatchingOpenDelim(sr)
		if openIdx >= 0 {
			w.reduceStackAbove(laneIdx, openIdx, 1, notifyObservers)
			if sr.stack[openIdx].argCount < 255 {
				sr.stack[openIdx].argCount++
			}
			// Pop argument operand into argCount summary so stack stays O(1) bounded even for fn(1,2,...,1000)!
			if int(sr.depth) > openIdx+1 {
				sr.depth = uint8(openIdx + 1)
			}
		} else {
			w.reduceStackToPrec(laneIdx, 1, notifyObservers)
			if sr.depth > 1 {
				sr.depth = 1
			}
		}
		return
	}

	// A filter immediately following an unmatched delimiter introduces
	// a predicate on an external relation. Bind its RHS through the same
	// precedence stack as a logical operator; keep its own truth value.
	if atom.Roles&RoleFilterClause != 0 && edge.kind != AtomNone && !edge.afterPhrase {
		atom.Op, atom.Roles = OpFilter, atom.Roles|RoleLogicalOp
	}

	// 7. Value Operands (Numbers, Identifiers, Strings, Booleans, Null)
	if isValueAtom(atom) {
		if w.cfg.astEnabled(GrammarASTSQL) {
			w.reduceAdjacentClause(laneIdx, *atom)
		}
		// A branch delimiter ends the guard even inside an enclosing
		// group. Do not let its result arm replace the comparison RHS.
		if atom.Roles&RoleConsequent != 0 && sr.depth >= 3 && sr.stack[sr.depth-1].itemKind == stkOperand &&
			sr.stack[sr.depth-2].itemKind == stkOperator && sr.stack[sr.depth-2].roles&RoleCmpOp != 0 {
			if j := findTopBarrierIndex(sr); j >= 0 {
				w.reduceStackAbove(laneIdx, j, 1, notifyObservers)
			}
		}
		// Once two operands are adjacent at top level, finish a pending
		// expression before replacing its RHS with the next prose word.
		if sr.depth >= 3 && sr.stack[sr.depth-1].itemKind == stkOperand &&
			sr.stack[sr.depth-2].itemKind == stkOperator && findTopBarrierIndex(sr) < 0 {
			w.reduceStackToPrec(laneIdx, 1, notifyObservers)
			if sr.depth == 1 && sr.stack[0].compKind != CompNone {
				w.commitCurrentIsland(laneIdx)
			}
		}
		// Check hyphenated natural/config identifier join: IDENT '-' IDENT with zero whitespace (e.g. content-type, utf-8)
		if sr.depth >= 2 && bnd.Flags&BoundFlagContinuous != 0 &&
			sr.stack[sr.depth-1].itemKind == stkOperator && sr.stack[sr.depth-1].op == OpSub &&
			sr.stack[sr.depth-1].rawStart == sr.stack[sr.depth-2].rawEnd &&
			sr.stack[sr.depth-2].roles&RoleIdentifier != 0 &&
			(sr.stack[sr.depth-2].itemKind == stkOperand || sr.stack[sr.depth-2].op == OpNot && sr.stack[sr.depth-2].atomKind == AtomKeywordCandidate) &&
			atom.IsIdentifierLike() {
			// Merge into MixedIdentifier operand rather than bogus subtraction `content - type`!
			lhs := &sr.stack[sr.depth-2]
			if lhs.itemKind == stkOperator {
				// A hyphen-bound word with a prefix spelling is a
				// single name. Do not leave a pending unary frame.
				lhs.itemKind, lhs.op, lhs.roles = stkOperand, OpNone, RoleIdentifier
				lhs.val = AbstractValue{FieldID: atom.FieldID, View: atom.View, ScopeID: atom.ScopeID}
			}
			lhs.atomKind = AtomMixedIdentifier
			lhs.rawEnd = atom.RawEnd
			lhs.val.Kind = absSymbol
			lhs.val.SymSlot = 0
			sr.depth-- // pop '-'
			return
		}

		// Adjacent operands across normal whitespace without binary operator (e.g. prose words or SQL clause keywords / shell args)
		if sr.depth > 0 && sr.stack[sr.depth-1].itemKind == stkOperand {
			if j := findTopBarrierIndex(sr); j >= 0 {
				sr.stack[j].looseOperand = true
			}
			// If top operand is an incomplete SQL/command keyword or prose word, keep latest value operand bounded
			if atom.Kind == AtomKeywordCandidate {
				ln.fragMask |= fragBit(FragIncompleteStatement)
			}
			// Collapse older loose operand so stack depth never grows linearly on long prose!
			dst := &sr.stack[sr.depth-1]
			dst.resetTerminal(stkOperand, atom, bnd, lowConf, decoded, inFence)
			ln.lexer.fillOperand(&dst.val, atom)
			return
		}
		node := sr.terminalSlot()
		if node == nil {
			node = &exprStackNode{}
		}
		node.resetTerminal(stkOperand, atom, bnd, lowConf, decoded, inFence)
		ln.lexer.fillOperand(&node.val, atom)
		w.pushStackNode(laneIdx, node)
		return
	}

	// 8. Operators (Arithmetic, Comparison, Logical, MemberAccess, Assignment, ColonKV, Pipe)
	if w.cfg.astEnabled(GrammarASTPath) && (atom.Op == OpDiv || atom.Kind == AtomEscape && atom.Roles&RolePathSlash != 0) &&
		w.reduceRelativeSegment(laneIdx, *atom) {
		return
	}
	prec := operatorPrecedence(atom.Op, atom.Roles)
	if prec > 0 {
		// Detect leading binary/logical operator with NO left operand (e.g. `OR 1=1`, `= 1`, `| id`)!
		// Exclude valid unary/path/selector prefixes (NOT, -, +, /, ., ::, :)
		hasLHS := sr.depth > 0 && sr.stack[sr.depth-1].itemKind == stkOperand
		// A leading colon can qualify a symbol but has no key to
		// bind. Never keep one unfillable binary slot per record.
		if !hasLHS && atom.Op == OpColonKV {
			ln.fragMask |= fragBit(FragMissingOperand)
			if sr.depth > 0 && sr.stack[sr.depth-1].itemKind == stkOpenDelim {
				sr.stack[sr.depth-1].looseOperand = true
			}
			return
		}
		if !hasLHS && atom.Op != OpNot && atom.Op != OpSub && atom.Op != OpAdd &&
			atom.Op != OpDiv && atom.Op != OpDot && atom.Op != OpNamespace && atom.Op != OpColonKV {
			ln.fragMask |= fragBit(FragLeftOpenFragment) | fragBit(FragMissingOperand)
			if atom.Roles&RoleLogicalOp != 0 {
				ln.fragMask |= fragBit(FragIsolatedPredicate)
			}
		}

		// Standard operator-precedence reduction of stronger/equal pending operators on top of stack
		openFloor := findTopBarrierIndex(sr)
		w.reduceStackAbove(laneIdx, openFloor, prec, notifyObservers)
		if edge.kind == AtomNone && atom.Roles&RoleLogicalOp != 0 && sr.depth == 1 && sr.stack[0].itemKind == stkOperand {
			edge = ln.qualifiedEdge(*atom, *bnd, sr.stack[0])
		}

		node := sr.terminalSlot()
		if node == nil {
			node = &exprStackNode{}
		}
		node.resetTerminal(stkOperator, atom, bnd, lowConf, decoded, inFence)
		node.op, node.edge, node.prec = atom.Op, edge, prec
		w.pushStackNode(laneIdx, node)
	}
}

func findTopTagOpen(sr *shiftReduceState) int {
	for i := int(sr.depth) - 1; i >= 0; i-- {
		if sr.stack[i].itemKind == stkTagOpen {
			return i
		}
	}
	return -1
}

func findMatchingOpenDelim(sr *shiftReduceState) int {
	for i := int(sr.depth) - 1; i >= 0; i-- {
		if sr.stack[i].itemKind == stkOpenDelim {
			return i
		}
	}
	return -1
}

func findTopBarrierIndex(sr *shiftReduceState) int {
	for i := int(sr.depth) - 1; i >= 0; i-- {
		if sr.stack[i].itemKind == stkOpenDelim || sr.stack[i].itemKind == stkTagOpen {
			return i
		}
	}
	return -1
}

func (w *Workspace) topIsNumericOrExpr(sr *shiftReduceState) bool {
	if sr.depth == 0 {
		return false
	}
	top := &sr.stack[sr.depth-1]
	return top.itemKind == stkOperand && (top.val.Kind == absNumber || top.compKind != CompNone || top.roles&RoleIdentifier != 0)
}

// Reused slots may contain a reduced value, binding or delimiter from
// an earlier field. Clear the destination before filling the shared span.
func (n *exprStackNode) resetTerminal(kind stackItemKind, a *Atom, b *BoundaryEvidence, lowConf, decoded, inFence bool) {
	*n = exprStackNode{}
	n.itemKind, n.atomKind, n.roles = kind, a.Kind, a.Roles
	n.before = b.EffectiveKindMask()
	n.rawStart, n.rawEnd = a.RawStart, a.RawEnd
	n.fieldID, n.scopeID = a.FieldID, a.ScopeID
	n.lowConf, n.decoded, n.inFence = lowConf, decoded, inFence
}

// Stage new terminals above the live stack. At physical capacity the
// caller uses a local node because prepareShift may still make room
// before the configured depth budget is checked.
func (s *shiftReduceState) terminalSlot() *exprStackNode {
	if int(s.depth) == len(s.stack) {
		return nil
	}
	return &s.stack[s.depth]
}

func (w *Workspace) pushStackNode(laneIdx int, node *exprStackNode) {
	ln := w.reduction(laneIdx)
	sr := &ln.sr
	ln.prepareShift(node)
	maxD := int(w.cfg.Budget.MaxStackDepth)
	if maxD <= 0 || maxD > MaxExprStackDepth {
		maxD = MaxExprStackDepth
	}
	if int(sr.depth) >= maxD {
		// Explicit bounded overflow: record StatusOverflowDepth (NEVER silently pretend complete!)
		w.limitSyntax(laneIdx, StatusOverflowDepth)
		w.Ledger.StackOverflows++
		// Force-collapse oldest interior frame to keep progress bounded in O(1) space
		copy(sr.stack[:maxD-1], sr.stack[1:maxD])
		sr.depth = uint8(maxD - 1)
	}
	// Compaction or overflow can move the destination below a staged
	// terminal. Other producers still supply independent nodes.
	if dst := &sr.stack[sr.depth]; dst != node {
		*dst = *node
	}
	sr.depth++
	if sr.depth > w.Ledger.PeakStackDepth {
		w.Ledger.PeakStackDepth = sr.depth
	}
}

func (w *Workspace) reduceStackToPrec(laneIdx int, minPrec uint8, notifyObservers bool) {
	w.reduceStackAbove(laneIdx, -1, minPrec, notifyObservers)
}

func (w *Workspace) reduceStackAbove(laneIdx int, floorIdx int, minPrec uint8, notifyObservers bool) {
	ln := w.reduction(laneIdx)
	sr := &ln.sr

	for {
		d := int(sr.depth)
		avail := d - (floorIdx + 1)
		// Unary prefix reduction: [OpNot / unary -] [Operand]
		if avail >= 2 && sr.stack[d-1].itemKind == stkOperand && sr.stack[d-2].itemKind == stkOperator {
			opNode := &sr.stack[d-2]
			hasLeftOperand := (avail >= 3 && sr.stack[d-3].itemKind == stkOperand)
			if !hasLeftOperand && (opNode.op == OpNot || opNode.op == OpSub || opNode.op == OpAdd) && opNode.prec >= minPrec {
				rhs := &sr.stack[d-1]
				resVal := rhs.val
				compKind := CompArithmeticExpr
				if opNode.op == OpNot {
					compKind = CompLogicalExpr
					resVal.Kind = absBoolean
					resVal.Truth = foldLogical(TruthUnknown, OpNot, rhs.val.Truth)
				} else if opNode.op == OpSub {
					resVal = resVal.negateNumber()
				}
				sr.depth -= 2
				comp := CompositeAtom{
					Kind: compKind, Frag: FragCompleteExpression, Op: opNode.op,
					Truth: resVal.Truth, View: ln.lexer.view,
					Flags: CompFlagComplete, Depth: sr.depth, FieldID: rhs.fieldID,
					RawStart: opNode.rawStart, RawEnd: rhs.rawEnd,
					LeftRole: opNode.roles, RightRole: rhs.roles,
				}
				w.recordComposite(laneIdx, comp)
				w.pushStackNode(laneIdx, &exprStackNode{
					itemKind: stkOperand, compKind: compKind, roles: rhs.roles,
					val: resVal, rawStart: opNode.rawStart, rawEnd: rhs.rawEnd, before: opNode.before,
					fieldID: rhs.fieldID, scopeID: rhs.scopeID,
					lowConf: opNode.lowConf || rhs.lowConf,
					decoded: opNode.decoded || rhs.decoded,
					inFence: opNode.inFence || rhs.inFence,
				})
				continue
			}

			if opNode.op == OpAssign && opNode.member && opNode.prec >= minPrec {
				key := exprStackNode{itemKind: stkOperand, roles: RoleIdentifier, val: opNode.val,
					rawStart: opNode.keyStart, rawEnd: opNode.rawStart, fieldID: opNode.fieldID, scopeID: opNode.scopeID}
				rhs := &sr.stack[d-1]
				sr.depth -= 2
				w.applyBinaryReduction(laneIdx, &key, opNode, rhs, notifyObservers)
				continue
			}

			// Isolated right-hand predicate with missing LHS (e.g. `OR 1=1` reduced after `1=1` completes!)
			if !hasLeftOperand && opNode.roles&RoleLogicalOp != 0 && opNode.prec >= minPrec && w.cfg.astEnabled(GrammarASTSQL) {
				rhs := &sr.stack[d-1]
				truth := foldLogical(TruthUnknown, opNode.op, rhs.val.Truth)
				sr.depth -= 2
				flags := CompositeFlags(CompFlagLeftExternalOpen)
				if rhs.compKind != CompNone {
					flags |= CompFlagCascadedHigherOrd
				}
				if opNode.lowConf || rhs.lowConf {
					flags |= CompFlagHasLowConfBound
				}
				if opNode.decoded || rhs.decoded {
					flags |= CompFlagFromDecodedView
				}
				if opNode.inFence || rhs.inFence {
					flags |= CompFlagInsideDocFence
				}
				comp := CompositeAtom{
					Kind: CompPredicateFragment, Frag: FragIsolatedPredicate, Op: opNode.op,
					Truth: truth, View: ln.lexer.view, Flags: flags,
					Depth: sr.depth, FieldID: rhs.fieldID,
					RawStart: opNode.rawStart, RawEnd: rhs.rawEnd,
					LeftRole: opNode.roles, RightRole: rhs.roles,
				}
				ln.fragMask |= fragBit(FragIsolatedPredicate) | fragBit(FragLeftOpenFragment)
				w.recordBoundComposite(laneIdx, comp, opNode.binding(rhs))
				if notifyObservers {
					w.observeLanguagesC(laneIdx, &BoundaryEvidence{}, &Atom{View: ln.lexer.view}, &comp)
				}
				resVal := rhs.val
				resVal.Truth = truth
				w.pushStackNode(laneIdx, &exprStackNode{
					itemKind: stkOperand, compKind: CompPredicateFragment, roles: RoleLogicalOp,
					val: resVal, rawStart: opNode.rawStart, rawEnd: rhs.rawEnd, before: opNode.before,
					fieldID: rhs.fieldID, scopeID: rhs.scopeID,
					lowConf: opNode.lowConf || rhs.lowConf,
					decoded: opNode.decoded || rhs.decoded,
					inFence: opNode.inFence || rhs.inFence,
				})
				continue
			}
		}

		// Binary reduction: [LHS Operand] [Operator] [RHS Operand]
		if avail < 3 {
			break
		}
		lhs, opNode, rhs := &sr.stack[d-3], &sr.stack[d-2], &sr.stack[d-1]
		if lhs.itemKind != stkOperand || opNode.itemKind != stkOperator || rhs.itemKind != stkOperand {
			break
		}
		if opNode.prec < minPrec {
			break
		}

		sr.depth -= 3
		w.applyBinaryReduction(laneIdx, lhs, opNode, rhs, notifyObservers)
	}
}

// The popped nodes stay readable until the final push. Materialize
// the result before that push reuses the first free stack slot.
func (w *Workspace) applyBinaryReduction(laneIdx int, lhs, opNode, rhs *exprStackNode, notifyObservers bool) {
	ln := w.reduction(laneIdx)
	view := ln.lexer.view

	var compKind CompositeKind
	frag := FragCompleteExpression
	var resVal AbstractValue
	resVal.FieldID = lhs.fieldID
	resVal.View = view
	resVal.ScopeID = lhs.scopeID
	var vrel ValueRelation

	flags := CompositeFlags(CompFlagComplete)
	if lhs.compKind != CompNone || rhs.compKind != CompNone {
		flags |= CompFlagCascadedHigherOrd
	}
	if lhs.lowConf || opNode.lowConf || rhs.lowConf {
		flags |= CompFlagHasLowConfBound
	}
	if lhs.decoded || opNode.decoded || rhs.decoded {
		flags |= CompFlagFromDecodedView
	}
	if lhs.inFence || opNode.inFence || rhs.inFence {
		flags |= CompFlagInsideDocFence
	}
	if opNode.edge.afterPhrase {
		flags |= CompFlagHasLowConfBound
	}
	if opNode.edge.kind != AtomNone {
		flags |= CompFlagLeftExternalOpen
	}

	relFlags := RelFlagSameView
	if lhs.fieldID == rhs.fieldID {
		relFlags |= RelFlagSameField
	} else {
		relFlags |= RelFlagDifferentField
	}
	if lhs.scopeID == rhs.scopeID {
		relFlags |= RelFlagSameScope
	} else {
		relFlags |= RelFlagDifferentScope
	}
	if flags&CompFlagHasLowConfBound != 0 {
		relFlags |= RelFlagCrossedLowConfBnd
	}

	switch {
	case opNode.op == OpDot || opNode.op == OpNamespace || opNode.op == OpArrow:
		if !w.cfg.astEnabled(GrammarASTCalls | GrammarASTPath) {
			w.pushStackNode(laneIdx, &exprStackNode{
				itemKind: stkOperand, roles: rhs.roles, val: resVal,
				rawStart: lhs.rawStart, rawEnd: rhs.rawEnd, before: lhs.before,
				fieldID: lhs.fieldID, scopeID: lhs.scopeID,
				lowConf: lhs.lowConf || opNode.lowConf || rhs.lowConf,
				decoded: lhs.decoded || opNode.decoded || rhs.decoded,
				inFence: lhs.inFence || opNode.inFence || rhs.inFence,
			})
			return
		}
		compKind = CompMemberAccess
		w.recordRelation(laneIdx, SemanticRelation{
			StructKind: StructOwnerAttribute, Op: opNode.op, View: view, Flags: relFlags,
			RawStart: lhs.rawStart, RawEnd: rhs.rawEnd, LeftSlot: lhs.val.SymSlot, RightSlot: rhs.val.SymSlot,
		})

	case opNode.op == OpColonKV:
		compKind = CompKeyValuePair
		w.recordRelation(laneIdx, SemanticRelation{
			StructKind: StructContainerMember, Op: opNode.op, View: view, Flags: relFlags,
			RawStart: lhs.rawStart, RawEnd: rhs.rawEnd, LeftSlot: lhs.val.SymSlot,
		})

	case opNode.op == OpPipe || opNode.op == OpRedirect:
		if !w.cfg.astEnabled(GrammarASTShell | GrammarASTTemplate) {
			w.pushStackNode(laneIdx, &exprStackNode{
				itemKind: stkOperand, roles: rhs.roles, val: resVal,
				rawStart: lhs.rawStart, rawEnd: rhs.rawEnd, before: lhs.before,
				fieldID: lhs.fieldID, scopeID: lhs.scopeID,
				lowConf: lhs.lowConf || opNode.lowConf || rhs.lowConf,
				decoded: lhs.decoded || opNode.decoded || rhs.decoded,
				inFence: lhs.inFence || opNode.inFence || rhs.inFence,
			})
			return
		}
		compKind = CompPipelineChain
		sk := StructProducerConsumer
		if opNode.op == OpRedirect {
			sk = StructSourceDestination
		}
		w.recordRelation(laneIdx, SemanticRelation{
			StructKind: sk, Op: opNode.op, View: view, Flags: relFlags,
			RawStart: lhs.rawStart, RawEnd: rhs.rawEnd,
		})

	case opNode.op == OpDiv && (lhs.roles&RolePathSlash != 0 || (lhs.val.Kind == absSymbol && rhs.val.Kind == absSymbol)):
		// Disambiguate '/' between two bare identifiers/path segments (e.g. var/log/nginx vs arithmetic 8/2)!
		compKind = CompPathSequence
		resVal.Kind = absSymbol

	case opNode.roles&RoleArithOp != 0 && opNode.op != OpOr:
		compKind = CompArithmeticExpr
		resVal = foldArithmetic(lhs.val, opNode.op, rhs.val)
		rf := relFlags
		if resVal.Kind == absNumber || resVal.Truth == TruthInvalid {
			rf |= RelFlagConstantFolded
		}
		w.recordRelation(laneIdx, SemanticRelation{
			StructKind: StructOperatorOperand, Truth: resVal.Truth, Op: opNode.op, View: view,
			Flags: rf, RawStart: lhs.rawStart, RawEnd: rhs.rawEnd,
		})

	case opNode.op == OpEq && ln.sr.openTags == 0 && lhs.compKind == CompNone && lhs.val.Kind == absSymbol &&
		(ln.sr.depth == 0) && (w.cfg.Mode == ModeQuery || w.cfg.Mode == ModeForm || rhs.compKind == CompFunctionCall):
		// Deferred disambiguation of '=':
		// - In `onready=fn(1)` outside an observed `<tag`: DetachedAttribute / Assignment!
		// - In `key=val` standalone parameter: Assignment / KeyValuePair!
		if rhs.compKind == CompFunctionCall && isHTMLHandlerLike(w, laneIdx, lhs.val.SymSlot) {
			compKind = CompAssignmentExpr
			frag = FragDetachedAttribute
			ln.fragMask |= fragBit(FragDetachedAttribute) | fragBit(FragLeftOpenFragment)
		} else if w.cfg.Mode == ModeQuery || w.cfg.Mode == ModeForm {
			compKind = CompKeyValuePair
		} else {
			compKind = CompAssignmentExpr
		}
		w.recordRelation(laneIdx, SemanticRelation{
			StructKind: StructSourceDestination, Op: opNode.op, View: view, Flags: relFlags,
			RawStart: lhs.rawStart, RawEnd: rhs.rawEnd, LeftSlot: lhs.val.SymSlot,
		})

	case opNode.op == OpAssign:
		compKind = CompAssignmentExpr
		w.recordRelation(laneIdx, SemanticRelation{
			StructKind: StructSourceDestination, Op: opNode.op, View: view, Flags: relFlags,
			RawStart: lhs.rawStart, RawEnd: rhs.rawEnd, LeftSlot: lhs.val.SymSlot,
		})

	case opNode.roles&RoleCmpOp != 0:
		var folded bool
		vrel, resVal.Truth, folded = w.evaluateComparison(lhs.val, opNode.op, rhs.val)
		resVal.Kind = absBoolean
		if lhs.val.Kind == absNumber && rhs.val.Kind == absNumber {
			compKind = CompNumericComparison
		} else {
			compKind = CompBinaryComparison
		}
		rf := relFlags
		if folded {
			rf |= RelFlagConstantFolded
		}
		sk := StructOperatorOperand
		if lhs.val.Kind == absSymbol && rhs.val.Kind == absSymbol && lhs.val.SymSlot > 0 && lhs.val.SymSlot == rhs.val.SymSlot {
			sk = StructSameIdentity
			if w.symbolSlotExact(view, lhs.val.SymSlot) {
				rf |= RelFlagExactByteVerified
			}
		}
		w.recordRelation(laneIdx, SemanticRelation{
			StructKind: sk, ValRel: vrel, Truth: resVal.Truth, Op: opNode.op, View: view,
			Flags: rf, RawStart: lhs.rawStart, RawEnd: rhs.rawEnd,
			LeftSlot: lhs.val.SymSlot, RightSlot: rhs.val.SymSlot,
		})

	case opNode.roles&RoleLogicalOp != 0:
		resVal.Kind = absBoolean
		resVal.Truth = foldLogical(lhs.val.Truth, opNode.op, rhs.val.Truth)
		// Higher-order cascade: Logical combination of Comparison/Boolean -> PredicateFragment!
		if lhs.compKind == CompNumericComparison || lhs.compKind == CompBinaryComparison ||
			rhs.compKind == CompNumericComparison || rhs.compKind == CompBinaryComparison ||
			lhs.compKind == CompPredicateFragment || rhs.compKind == CompPredicateFragment || rhs.numericRelation {
			compKind = CompPredicateFragment
			flags |= CompFlagCascadedHigherOrd
		} else {
			compKind = CompLogicalExpr
		}
		w.recordRelation(laneIdx, SemanticRelation{
			StructKind: StructOperatorOperand, Truth: resVal.Truth, Op: opNode.op, View: view,
			Flags: relFlags | RelFlagConstantFolded, RawStart: lhs.rawStart, RawEnd: rhs.rawEnd,
		})

	default:
		compKind = CompBinaryComparison
	}

	comp := CompositeAtom{
		Kind: compKind, Frag: frag, Op: opNode.op,
		Truth: resVal.Truth, ValRel: vrel, View: view,
		Flags: flags, Depth: ln.sr.depth, FieldID: lhs.fieldID,
		RawStart: lhs.rawStart, RawEnd: rhs.rawEnd,
		LeftRole: lhs.roles, RightRole: rhs.roles,
	}
	binding := opNode.binding(rhs)
	binding.LeftNumeric = lhs.val.Kind == absNumber && lhs.compKind == CompNone && lhs.atomKind != AtomNumberSequence
	// A leading literal followed by a logical connective and a typed
	// relation is an isolated predicate, not a closed statement.
	if comp.Kind == CompPredicateFragment && binding.LeftNumeric && binding.Numeric && lhs.rawStart == 0 &&
		opNode.edge.kind == AtomNone && ln.sr.depth == 0 {
		comp.Frag = FragIsolatedPredicate
	}
	w.recordBoundComposite(laneIdx, comp, binding)
	if notifyObservers {
		w.observeLanguagesC(laneIdx, &BoundaryEvidence{}, &Atom{View: view}, &comp)
	}

	w.pushStackNode(laneIdx, &exprStackNode{
		itemKind:             stkOperand,
		compKind:             compKind,
		roles:                lhs.roles | rhs.roles,
		numericRelation:      compKind == CompNumericComparison,
		projectionComparison: compKind == CompBinaryComparison && (lhs.compKind == CompFunctionCall && rhs.projectionOperand || rhs.compKind == CompFunctionCall && lhs.projectionOperand),
		before:               lhs.before,
		val:                  resVal,
		rawStart:             lhs.rawStart,
		rawEnd:               rhs.rawEnd,
		fieldID:              lhs.fieldID,
		scopeID:              lhs.scopeID,
		lowConf:              lhs.lowConf || opNode.lowConf || rhs.lowConf,
		decoded:              lhs.decoded || opNode.decoded || rhs.decoded,
		inFence:              lhs.inFence || opNode.inFence || rhs.inFence,
	})
}

func isHTMLHandlerLike(w *Workspace, laneIdx int, symSlot uint8) bool {
	if symSlot == 0 || int(symSlot) > int(w.lanes[laneIdx].symbolCount) {
		return false
	}
	ent := &w.lanes[laneIdx].symbols[symSlot-1]
	return ent.ByteLen >= 4 && ent.ByteLen <= 24 &&
		lowerASCII(ent.InlineBytes[0]) == 'o' && lowerASCII(ent.InlineBytes[1]) == 'n'
}

// flushShiftReduceAtBarrier finalizes any open partial-AST structures on EOF or TransportBoundary,
// accurately classifying incomplete calls, unclosed groups/tags, and trailing missing operands
// WITHOUT hallucinating missing tokens.
func (w *Workspace) flushShiftReduceAtBarrier(laneIdx int, bnd BoundaryEvidence) {
	ln := w.reduction(laneIdx)
	sr := &ln.sr
	if sr.depth == 0 {
		if sr.islandActive {
			w.commitCurrentIsland(laneIdx)
		}
		sr.pendingEdge = delimiterEdge{}
		return
	}

	notify := (w.cfg.Route == RouteHybridBC)
	// First reduce all closed top expressions above any unclosed open delimiter
	for sr.depth > 0 {
		barIdx := findTopBarrierIndex(sr)
		w.reduceStackAbove(laneIdx, barIdx, 1, notify)

		// Check if top of stack is a dangling binary operator with missing RHS (`1 +`, `WHERE id =`, `1 OR`)!
		if sr.depth > 0 && sr.stack[sr.depth-1].itemKind == stkOperator {
			opNode := sr.stack[sr.depth-1]
			ln.fragMask |= fragBit(FragMissingOperand) | fragBit(FragRightOpenFragment) | fragBit(FragPartialExpression)
			if sr.islandActive {
				sr.curIsland.FragMask |= fragBit(FragMissingOperand) | fragBit(FragRightOpenFragment)
			}
			_ = opNode
			sr.depth--
			continue
		}

		if barIdx < 0 {
			break
		}

		// Unclosed open delimiter or unclosed `<tag` at EOF/TransportBoundary!
		barNode := sr.stack[barIdx]
		if barNode.itemKind == stkOpenDelim {
			if barNode.callee {
				ln.fragMask |= fragBit(FragIncompleteCall) | fragBit(FragOpenExpression) | fragBit(FragRightOpenFragment)
				startPos := barNode.rawStart
				w.recordComposite(laneIdx, CompositeAtom{
					Kind: CompFunctionCall, Frag: FragIncompleteCall, View: ln.lexer.view,
					FieldID: barNode.fieldID, RawStart: startPos, RawEnd: bnd.RawEnd,
					LeftRole: RoleCallableCand, RightRole: barNode.roles,
				})
			} else {
				ln.fragMask |= fragBit(FragOpenExpression) | fragBit(FragUnmatchedDelimiter) | fragBit(FragRightOpenFragment)
			}
		} else if barNode.itemKind == stkTagOpen {
			ln.fragMask |= fragBit(FragOpenExpression) | fragBit(FragPartialExpression) | fragBit(FragRightOpenFragment)
			w.recordComposite(laneIdx, CompositeAtom{
				Kind: CompElementStart, Frag: FragOpenExpression, View: ln.lexer.view,
				FieldID: barNode.fieldID, RawStart: barNode.rawStart, RawEnd: bnd.RawEnd,
				LeftRole: RoleTagOpen,
			})
		}
		sr.depth = uint8(barIdx)

	}

	sr.depth = 0
	sr.openTags = 0
	sr.openQuotes = 0
	sr.pendingEdge = delimiterEdge{}
	if sr.islandActive {
		w.commitCurrentIsland(laneIdx)
	}
}

// ============================================================================
// Route C & Hybrid BC: Lazy Multi-Language Observers & Affinity Disambiguation
// ============================================================================

func (w *Workspace) observeLanguagesC(laneIdx int, bnd *BoundaryEvidence, atom *Atom, comp *CompositeAtom) {
	ln := w.reduction(laneIdx)
	obs := &ln.obs

	if comp != nil {
		// Higher-order structural evidence from reduced CompositeAtoms (Hybrid BC)
		switch comp.Kind {
		case CompPredicateFragment:
			obs.sqlPredicates++
			obs.activeMask |= langBit(LangSQL) | langBit(LangJavaScript)
			w.touchLanguageTransition(obs, LangSQL)
		case CompNumericComparison, CompBinaryComparison:
			// Notice: A bare comparison `1 = 1` or `x < 10` does NOT lock into SQL alone;
			// it contributes mild shared evidence to SQL, JS, Template, and Config/Math!
			if comp.Flags&CompFlagLeftExternalOpen != 0 || comp.Flags&CompFlagHasLowConfBound != 0 {
				obs.sqlPredicates++
				obs.activeMask |= langBit(LangSQL)
			}
		case CompFunctionCall:
			obs.jsCalls++
			obs.activeMask |= langBit(LangJavaScript) | langBit(LangSQL)
		case CompMemberAccess:
			obs.jsMembers++
			obs.activeMask |= langBit(LangJavaScript) | langBit(LangTemplate)
		case CompAssignmentExpr:
			obs.jsAssigns++
			if comp.Frag == FragDetachedAttribute {
				obs.htmlEventLike++
				obs.activeMask |= langBit(LangHTML) | langBit(LangJavaScript)
			}
		case CompElementStart, CompClosedElement:
			obs.htmlOpenTags++
			obs.activeMask |= langBit(LangHTML) | langBit(LangXML)
			w.touchLanguageTransition(obs, LangHTML)
		case CompKeyValuePair:
			if w.cfg.Mode == ModeQuery || w.cfg.Mode == ModeForm {
				obs.urlKVPairs++
				obs.activeMask |= langBit(LangURLParams)
			} else {
				obs.jsonPairs++
				obs.activeMask |= langBit(LangJSON) | langBit(LangConfig)
			}
		case CompPipelineChain:
			obs.shellPipes++
			obs.activeMask |= langBit(LangShell)
			w.touchLanguageTransition(obs, LangShell)
		case CompSubshellOrTemplate:
			obs.tmplBlocks++
			obs.shellSubshells++
			obs.activeMask |= langBit(LangTemplate) | langBit(LangShell)
		}
		return
	}

	// Lexical & Boundary cues (active in both Route C and Hybrid BC)
	if bnd.KindMask&BoundDocRegion != 0 {
		obs.markdownFences++
		obs.activeMask |= langBit(LangProseDoc)
	}
	if bnd.KindMask&BoundCommentCandidate != 0 {
		obs.sqlComments++
		obs.activeMask |= langBit(LangSQL) | langBit(LangJavaScript)
	}
	if bnd.KindMask&BoundParameter != 0 {
		obs.urlKVPairs++
		obs.activeMask |= langBit(LangURLParams)
	}

	switch {
	case atom.Flags&AtomFlagCJKOrIntlWord != 0:
		obs.cjkWords++
		obs.proseWords++
		obs.activeMask |= langBit(LangProseDoc)
	case atom.Kind == AtomKeywordCandidate:
		if atom.Op == OpAnd || atom.Op == OpOr || atom.Op == OpXor || atom.Op == OpIs || atom.Op == OpLike || atom.Op == OpBetween {
			obs.sqlClauses++
			obs.activeMask |= langBit(LangSQL)
		} else {
			obs.sqlClauses++
			obs.activeMask |= langBit(LangSQL) | langBit(LangJavaScript)
		}
	case atom.Roles&RoleNaturalWord != 0:
		obs.proseWords++
		obs.activeMask |= langBit(LangProseDoc)
	case atom.Roles&(RoleBraceOpen|RoleBraceClose) != 0 && atom.Roles&RoleTemplateDelim == 0:
		obs.jsonBraces++
		obs.activeMask |= langBit(LangJSON) | langBit(LangJavaScript)
	case atom.Roles&RoleTemplateDelim != 0:
		obs.tmplBlocks++
		obs.activeMask |= langBit(LangTemplate) | langBit(LangShell)
	case atom.Roles&RoleParenOpen != 0:
		// LDAP filter cue: (&(uid=...) or (|(cn=...)
		obs.ldapFilters++
	case atom.Op == OpPipe || atom.Op == OpRedirect:
		// Distinguish Markdown table `| col |` (inside prose/doc lines) from Shell pipeline!
		if obs.proseWords > 6 && obs.markdownFences > 0 {
			obs.activeMask |= langBit(LangProseDoc)
		} else {
			obs.shellPipes++
			obs.activeMask |= langBit(LangShell)
		}
	case atom.Roles&RoleVarSigil != 0:
		obs.shellSubshells++
		obs.activeMask |= langBit(LangShell) | langBit(LangTemplate)
	}

	// Route C standalone composite emission (when Route B stack is NOT running)
	if w.cfg.Route == RouteMultiObserverC {
		w.reduceFixedWindowA(laneIdx, *bnd, *atom)
	}

	activeCnt := popcount16(uint16(obs.activeMask))
	if activeCnt > w.Ledger.PeakActiveLanguages {
		w.Ledger.PeakActiveLanguages = activeCnt
	}
}

func (w *Workspace) touchLanguageTransition(obs *langObserverState, lang LanguageID) {
	if obs.hasLastLang && obs.lastDomLang != lang {
		obs.transitions++
	}
	obs.lastDomLang = lang
	obs.hasLastLang = true
}

func popcount16(x uint16) uint8 {
	var c uint8
	for x != 0 {
		x &= x - 1
		c++
	}
	return c
}

func satNorm(count uint16, half float32) float32 {
	if count == 0 {
		return 0
	}
	x := float32(count)
	return x / (x + half)
}

func finalizeLanguageSummary(obs *langObserverState, totalAtoms uint32) LanguageSummary {
	var s LanguageSummary
	s.ActiveMask = obs.activeMask
	s.EmbeddedCount = obs.embeddedIslands
	s.TransitionCount = obs.transitions

	if totalAtoms == 0 {
		return s
	}

	s.Affinity[LangSQL] = satNorm(obs.sqlPredicates*2+obs.sqlClauses+obs.sqlComments, 3.0)
	s.Affinity[LangJavaScript] = satNorm(obs.jsCalls*2+obs.jsMembers+obs.jsAssigns, 3.0)
	s.Affinity[LangHTML] = satNorm(obs.htmlOpenTags*2+obs.htmlEventLike*2+obs.htmlAttrs, 2.5)
	s.Affinity[LangShell] = satNorm(obs.shellPipes*2+obs.shellSubshells*2+obs.shellRedirects, 2.5)
	s.Affinity[LangJSON] = satNorm(obs.jsonBraces+obs.jsonPairs*2, 3.0)
	s.Affinity[LangXML] = satNorm(obs.htmlOpenTags+obs.xmlTags, 4.0)
	s.Affinity[LangTemplate] = satNorm(obs.tmplBlocks*2, 2.0)
	s.Affinity[LangURLParams] = satNorm(obs.urlKVPairs*2, 2.5)
	if obs.ldapFilters >= 2 && obs.urlKVPairs+obs.jsAssigns >= 1 {
		s.Affinity[LangLDAP] = satNorm(obs.ldapFilters, 3.0)
	}
	if obs.jsonPairs > 0 && obs.jsonBraces == 0 {
		s.Affinity[LangConfig] = satNorm(obs.jsonPairs, 3.0)
	}
	s.Affinity[LangProseDoc] = satNorm(obs.proseWords+obs.cjkWords*2+obs.markdownFences*3, 5.0)

	// Find top-1 and top-2 language affinities to quantify Ambiguity & Conflict
	var top1, top2 float32
	dom, sec := LangProseDoc, LangProseDoc
	for i := LanguageID(0); i < NumLanguages; i++ {
		v := s.Affinity[i]
		if v > top1 {
			top2, sec = top1, dom
			top1, dom = v, i
		} else if v > top2 {
			top2, sec = v, i
		}
	}
	s.Dominant = dom
	s.Secondary = sec
	if top1 > 0.05 {
		// Ambiguity is high (near 1.0) when two distinct languages have nearly equal structural support
		s.Ambiguity = top2 / top1
		if s.EmbeddedCount == 0 && dom != LangProseDoc && sec != LangProseDoc && top2 > 0.35 {
			s.Conflict = top2
		}
	}
	return s
}

// ============================================================================
// Grammar Island Recording & Anti-Dilution Top-K Salience Retention
// ============================================================================

func computeCompositeSalience(c *CompositeAtom) float32 {
	base := float32(0.25)
	switch c.Kind {
	case CompPredicateFragment, CompClause:
		base = 0.78
	case CompNumericComparison, CompBinaryComparison:
		base = 0.50
	case CompFunctionCall, CompPipelineChain, CompSubshellOrTemplate:
		base = 0.68
	case CompElementStart, CompClosedElement:
		base = 0.62
	case CompAssignmentExpr:
		if c.Frag == FragDetachedAttribute {
			base = 0.80
		} else {
			base = 0.42
		}
	case CompMemberAccess:
		base = 0.40
	case CompArithmeticExpr, CompKeyValuePair, CompPathSequence:
		base = 0.30
	}
	if c.Truth == TruthConstantTrue || c.Truth == TruthConstantFalse {
		base += 0.14
	}
	if c.Flags&CompFlagLeftExternalOpen != 0 {
		base += 0.10
	}
	if c.Flags&CompFlagHasLowConfBound != 0 {
		base += 0.08
	}
	if c.Flags&CompFlagFromDecodedView != 0 {
		base += 0.06
	}
	if base > 1.0 {
		base = 1.0
	}
	return base
}

func (w *Workspace) touchIsland(laneIdx int, kind CompositeKind, rawStart, rawEnd uint32, lang LanguageID) {
	ln := w.reduction(laneIdx)
	sr := &ln.sr
	if !sr.islandActive {
		sr.islandActive = true
		sr.curIsland = GrammarIsland{
			PrimaryComp: kind,
			View:        ln.lexer.view,
			FieldID:     ln.lexer.fieldID,
			RawStart:    rawStart,
			RawEnd:      rawEnd,
			CompCount:   1,
			AtomCount:   ln.recentAtomCount(rawStart, rawEnd),
			MaxDepth:    sr.depth,
			Salience:    0.35,
		}
		if lang < NumLanguages {
			sr.curIsland.LangHint |= langBit(lang)
		}
		return
	}
	if rawStart < sr.curIsland.RawStart {
		sr.curIsland.RawStart = rawStart
	}
	if rawEnd > sr.curIsland.RawEnd {
		sr.curIsland.RawEnd = rawEnd
	}
	if sr.curIsland.CompCount < 0xffff {
		sr.curIsland.CompCount++
	}
	if sr.depth > sr.curIsland.MaxDepth {
		sr.curIsland.MaxDepth = sr.depth
	}
}

func (w *Workspace) commitCurrentIsland(laneIdx int) {
	ln := w.reduction(laneIdx)
	sr := &ln.sr
	if !sr.islandActive {
		return
	}
	sr.islandActive = false
	isl := sr.curIsland
	w.Ledger.IslandsFormed++

	if int(ln.islandCount) < MaxGrammarIslands {
		ln.islands[ln.islandCount] = isl
		ln.islandCount++
		return
	}
	// Bounded Top-K retention: replace the lowest-salience retained island if new island has higher salience!
	minIdx := 0
	minSal := ln.islands[0].Salience
	for i := 1; i < MaxGrammarIslands; i++ {
		if ln.islands[i].Salience < minSal {
			minSal = ln.islands[i].Salience
			minIdx = i
		}
	}
	if isl.Salience > minSal {
		ln.islands[minIdx] = isl
	}
}
