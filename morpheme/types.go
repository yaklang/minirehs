// Package morpheme implements a single-pass, bounded-memory
// streaming lexical morpheme, first-class boundary evidence, composite atom
// reduction, partial AST (grammar island), and local semantic relation kernel.
//
// It produces purely descriptive structural facts for downstream consumers:
//  1. TierObservedFact      (raw byte spans, UTF-8 validity, boundary presence)
//  2. TierLexicalCandidate  (language-agnostic atoms with multi-role masks)
//  3. TierSyntaxStructure   (composite atoms and streaming partial AST islands)
//  4. TierSemanticRelation  (bounded constant folding, 6-state truth, byte-verified identity)
//
// Downstream feature interpretation, model inference (Tier 5), and application
// verdicts (Tier 6) remain in the consuming application.
package morpheme

import "github.com/yaklang/minirehs/ragel"

// EpistemicTier explicitly tags the epistemic status of an observation or summary.
type EpistemicTier uint8

const (
	TierObservedFact EpistemicTier = iota + 1
	TierLexicalCandidate
	TierSyntaxStructure
	TierSemanticRelation
)

// InputMode declares the framing/decoding contract of the input stream.
// Declared protocol decoding is distinguished from heuristic hypothesis decoding.
type InputMode uint8

const (
	ModePayload   InputMode = iota // Raw standalone payload bytes
	ModeQuery                      // URL query parameter value (%XX + '+'->space)
	ModeForm                       // application/x-www-form-urlencoded value
	ModeJSON                       // JSON string/scalar value
	ModeHTTPField                  // Dissected HTTP field with explicit FieldID/Location
)

// ReducerRoute selects the Layer-3 composite atom reduction architecture for
// controlled empirical comparison (Section 6: Routes A, B, C, and Hybrid BC).
type ReducerRoute uint8

const (
	RouteFixedWindowA   ReducerRoute = iota // Route A: 8-slot fixed register window reducer
	RouteShiftReduceB                       // Route B: 16-depth bounded operator-precedence & partial-AST stack
	RouteMultiObserverC                     // Route C: shared atom/boundary event bus + lazy per-language observers
	RouteHybridBC                           // Hybrid BC: shared bounded shift-reduce + lazy language observers (default)
)

// ViewKind identifies the coordinate/decoding lane of an atom or boundary.
type ViewKind uint8

const (
	ViewRaw         ViewKind = iota // Exact raw input bytes
	ViewURL                         // Incremental percent/form-plus decoded view
	ViewJSON                        // Incremental JSON escape (\uXXXX, \", \n...) decoded view
	ViewHTMLEntity                  // Incremental HTML/XML entity (&lt;, &#x3c;...) decoded view
	ViewUnicodeFold                 // Single-pass compatibility/fullwidth/math-alnum folded view
	NumViewKinds
)

// TransformMask records which controlled transformations produced a derived rune/atom.
type TransformMask uint8

const (
	TransformNone          TransformMask = 0
	TransformURLPercent    TransformMask = 1 << 0
	TransformFormPlus      TransformMask = 1 << 1
	TransformJSONEscape    TransformMask = 1 << 2
	TransformHTMLEntity    TransformMask = 1 << 3
	TransformUnicodeCompat TransformMask = 1 << 4
	TransformNested        TransformMask = 1 << 5
	TransformHypothesis    TransformMask = 1 << 6 // Speculative rather than contract-mandated decoding
	TransformControl       TransformMask = 1 << 7 // Folded C1 or elided format control, retained on the effective token/gap.
)

// AnalysisStatus reports completeness, ambiguity, encoding errors, and budget overflows.
// Callers MUST check IsIncomplete(); incomplete/overflow states must NEVER be treated as safe.
type AnalysisStatus uint16

const (
	StatusComplete           AnalysisStatus = 1 << 0
	StatusPartial            AnalysisStatus = 1 << 1
	StatusAmbiguous          AnalysisStatus = 1 << 2
	StatusOverflowBytes      AnalysisStatus = 1 << 3
	StatusOverflowAtoms      AnalysisStatus = 1 << 4
	StatusOverflowComposites AnalysisStatus = 1 << 5
	StatusOverflowDepth      AnalysisStatus = 1 << 6
	StatusOverflowCandidates AnalysisStatus = 1 << 7
	StatusOverflowViews      AnalysisStatus = 1 << 8
	StatusInvalidEncoding    AnalysisStatus = 1 << 9
	StatusTruncated          AnalysisStatus = 1 << 10
	StatusUnsupported        AnalysisStatus = 1 << 11
)

// IsIncomplete returns true if any resource limit, truncation, or unsupported state occurred.
func (s AnalysisStatus) IsIncomplete() bool {
	const mask = StatusOverflowBytes | StatusOverflowAtoms | StatusOverflowComposites |
		StatusOverflowDepth | StatusOverflowCandidates | StatusOverflowViews |
		StatusTruncated | StatusUnsupported
	return s&mask != 0 || s&StatusComplete == 0
}

// HasOverflow returns true if any bounded resource budget was exceeded.
func (s AnalysisStatus) HasOverflow() bool {
	const mask = StatusOverflowBytes | StatusOverflowAtoms | StatusOverflowComposites |
		StatusOverflowDepth | StatusOverflowCandidates | StatusOverflowViews
	return s&mask != 0
}

// Fixed compile-time upper bounds for Worker-local Workspace arrays.
// All working memory is pre-allocated inline inside Workspace (O(1) space, 0 heap allocs/op).
const (
	AtomRingSize       = 64                       // Rolling O(1) window of recent lexical atoms per lane
	BoundaryRingSize   = 64                       // Rolling O(1) window of recent first-class boundaries per lane
	CompositeRingSize  = 64                       // Rolling O(1) window of reduced composite atoms
	MaxRetainedAtoms   = 128                      // Prefix/salient retained atom evidence slots
	MaxRetainedBounds  = 128                      // Prefix/salient retained boundary evidence slots
	MaxRetainedComps   = 96                       // Retained composite atom slots
	MaxExprStackDepth  = 16                       // Maximum bounded shift-reduce stack depth
	MaxGrammarIslands  = 24                       // Top-K + recent streaming partial-AST grammar islands
	MaxSymbolSlots     = 16                       // Bounded local symbol / value-numbering slots
	MaxRelations       = 48                       // Retained proven local semantic relations
	MaxActiveViews     = 2                        // Primary raw lane + 1 incremental derived view lane
	MaxVerifySpanBytes = ragel.ShortSpellingBytes // Inline prefix bytes per symbol slot for collision-free identity check
	MaxCarryBytes      = 16                       // Cross-chunk UTF-8 and inline-escape state carry buffer
)

// ResourceBudget configures per-input hard ceilings (all capped by the fixed Workspace capacities
// where applicable, or bounding total streaming work in O(n)).
type ResourceBudget struct {
	MaxInputBytes         uint32
	MaxAtoms              uint32
	MaxComposites         uint32
	MaxStackDepth         uint8
	MaxParallelCandidates uint8
	MaxDerivedViews       uint8
	MaxDecodeBytes        uint32
}

// DefaultBudget returns balanced production defaults with predictable linear upper bounds.
func DefaultBudget() ResourceBudget {
	return ResourceBudget{
		MaxInputBytes:         1 << 20, // 1 MiB per single field/stream pass
		MaxAtoms:              65536,
		MaxComposites:         32768,
		MaxStackDepth:         MaxExprStackDepth,
		MaxParallelCandidates: 8,
		MaxDerivedViews:       1,
		MaxDecodeBytes:        32768,
	}
}

// Selective L3 grammar module flags for Config.ActiveGrammars.
// Zero (default) enables all modules; set GrammarCustom | desired modules to
// power on only the sub-grammars ignited by L1 reactive lamps.
const (
	GrammarShiftReduce      uint32 = 1 << 0
	GrammarLangObservers    uint32 = 1 << 1
	GrammarProjection       uint32 = 1 << 2
	GrammarCallsAndLiterals uint32 = 1 << 3
	GrammarSequences        uint32 = 1 << 4
	GrammarApplication      uint32 = 1 << 5
	GrammarStringsOnly      uint32 = 1 << 6

	// Fine-grained L3 physical AST subtree masks inside shift-reduce & lexer.
	// When any GrammarAST* bit is set alongside GrammarCustom, unlit AST subtrees
	// are physically pruned (no HTML tag stack, no 48-keyword SQL lookup, etc.).
	GrammarASTSQL      uint32 = 1 << 7
	GrammarASTMarkup   uint32 = 1 << 8
	GrammarASTShell    uint32 = 1 << 9
	GrammarASTTemplate uint32 = 1 << 10
	GrammarASTPath     uint32 = 1 << 11
	GrammarASTCalls    uint32 = 1 << 12
	GrammarASTAll      uint32 = GrammarASTSQL | GrammarASTMarkup | GrammarASTShell | GrammarASTTemplate | GrammarASTPath | GrammarASTCalls

	GrammarCustom uint32 = 1 << 31
)

// Config controls a streaming morpheme scan pass.
type Config struct {
	Mode              InputMode
	Route             ReducerRoute
	Budget            ResourceBudget
	ActiveGrammars    uint32 // 0 = all modules active; GrammarCustom|mask = L3 on-demand modules
	EnableDerivedView bool   // Enable single-pass incremental derived view alongside raw view
	PreForkDerived    bool   // Start directly on derived lane when transport transform is pre-certified
	DeclaredOnly      bool   // Only the declared transport view supplies syntax after a transform.
	HypothesisDecode  bool   // Mark derived decoding (e.g. Cookie percent-encoding) as hypothesis
	StopOnOverflow    bool   // Stop FeedChunk immediately once Status.HasOverflow() is proven
	StopAfterRetained bool   // Switch to overflow-only checking once effective lane exceeds MaxRetainedAtoms
}

func (c *Config) grammarEnabled(mask uint32) bool {
	return c.ActiveGrammars == 0 || c.ActiveGrammars&mask != 0
}

func (c *Config) astEnabled(sub uint32) bool {
	if c.ActiveGrammars == 0 || c.ActiveGrammars&GrammarASTAll == 0 {
		return true
	}
	return c.ActiveGrammars&sub != 0
}

// DefaultConfig returns the default Hybrid-BC single-pass configuration for a standalone payload.
func DefaultConfig() Config {
	return Config{
		Mode:              ModePayload,
		Route:             RouteHybridBC,
		Budget:            DefaultBudget(),
		EnableDerivedView: true,
	}
}

// ResourceLedger provides an auditable per-input accounting of work and memory bounds.
type ResourceLedger struct {
	BytesScanned          uint32
	ChunksFed             uint32
	RunesDecoded          uint32
	DerivedBytesDecoded   uint32
	AtomsEmitted          uint32
	BoundariesEmitted     uint32
	CompositesReduced     uint32
	IslandsFormed         uint32
	RelationsProven       uint32
	PeakStackDepth        uint8
	PeakActiveLanguages   uint8
	ActiveViews           uint8
	MaxEventsOnSingleByte uint8
	AtomRingEvictions     uint32
	StackOverflows        uint16
	CandidateOverflows    uint16
}
