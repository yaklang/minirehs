// Package ragel provides a Go-native, zero-DSL Ragel-style operator chain and
// context-gated state-graph compiler on top of minirehs.Database (Teddy SIMD +
// C99 Glushkov bit-parallel MVS + PCRE2 fallback).
//
// Callers compose atomic operators (Lit, AnyLit, Re) and structural combinators
// (Seq, Alt, Opt, Gap, Step, Cat, GateToggle/Enter/Exit) directly in Go structs.
// Compile performs cross-chain operator interning, local sub-graph regex fusion,
// and shared-first-entry CSR progression table generation so a single byte-stream
// scan produces normalized per-chain progression depths (ChainDepth / UnfencedDepth),
// fence-aware hit counts, and 2nd-order category transition matrices (Bigram)
// with zero heap allocations per scan.
package ragel

import "github.com/yaklang/minirehs"

type (
	// ChainID identifies a registered operator chain R_m in a compiled Program.
	ChainID uint16
	// CategoryID identifies a 1st-order syntactic operator family [0..MaxCategories-1]
	// for 2nd-order Bigram[prevCat][currCat] transition counting.
	CategoryID uint8
	// ContextFlag is a bitmask of inline structural contexts (e.g., Markdown/HTML code fences).
	ContextFlag uint16
)

const (
	MaxCategories = 16

	CtxMarkdownFence ContextFlag = 1 << 0 // ``` or ~~~ fenced code block
	CtxHTMLCodeBlock ContextFlag = 1 << 1 // <code>...</code> or <pre>...</pre>
	CtxBlockComment  ContextFlag = 1 << 2 // /* ... */ inline or multi-line block comment

	// CtxCodeFenceMask masks document code-example fences that separate fenced tutorials
	// from unfenced live parameters/prose. (Note: CtxBlockComment is NOT a doc fence!)
	CtxCodeFenceMask ContextFlag = CtxMarkdownFence | CtxHTMLCodeBlock

	// DefaultMaxGap is the default maximum byte distance allowed between two adjacent
	// checkpoints in a Chain when no explicit Gap(n) precedes the step.
	DefaultMaxGap = 96

	// MaxLocalFusionGap is the upper bound on Gap(n) inside a step-free Seq(...)
	// eligible for Pass-2 single-regex sub-graph fusion.
	MaxLocalFusionGap = 48
)

// Expr is the compile-time AST node interface for all atomic operators and Ragel combinators.
type Expr interface {
	isRagelExpr()
}

type litAtomExpr struct {
	lits     []string
	caseless bool
}

func (*litAtomExpr) isRagelExpr() {}

type regexAtomExpr struct {
	expr  string
	flags minirehs.Flag
}

func (*regexAtomExpr) isRagelExpr() {}

type catWrapExpr struct {
	cat   CategoryID
	inner Expr
}

func (*catWrapExpr) isRagelExpr() {}

type seqCombExpr struct {
	items []Expr
}

func (*seqCombExpr) isRagelExpr() {}

type altCombExpr struct {
	branches []Expr
}

func (*altCombExpr) isRagelExpr() {}

type optCombExpr struct {
	inner Expr
}

func (*optCombExpr) isRagelExpr() {}

type gapCombExpr struct {
	maxBytes int
}

func (*gapCombExpr) isRagelExpr() {}

type stepCombExpr struct {
	inner Expr
}

func (*stepCombExpr) isRagelExpr() {}

type gateOp uint8

const (
	gateNone gateOp = iota
	gateToggle
	gateEnter
	gateExit
)

type gateSpec struct {
	op   gateOp
	flag ContextFlag
	expr Expr
}

type chainSpec struct {
	id    ChainID
	name  string
	group CategoryID
	steps []Expr
}

// Builder accumulates shared atomic operators, context gates, and named multi-step
// operator chains before compiling them into a single immutable *Program.
type Builder struct {
	chains          []chainSpec
	gates           []gateSpec
	machines        []machineSpec
	numFlags        int
	factWord        uint32
	factIndex       uint8 // one-based word for ObserveLiterals
	observedMasks   []literalBinding
	reference       *ReferencePlan
	viewTerms       viewTermPlan
	following       []followingBinding
	chainEdges      []chainEdgeBinding
	neighborhoods   []neighborhoodBinding
	contexts        []contextBinding
	anchors         []anchorBinding
	classifiers     []trackBinding
	endings         []endingBinding
	windows         []windowBinding
	prefixTally     *prefixTable
	trackStarts     [3]uint64
	passiveUsed     [FlagWords]uint8
	lexical         []lexicalBinding
	lineReducers    []lineReducerSlot
	bounds          []*LiteralBoundsPlan
	octets          *OctetSelection
	flagNames       []string
	numSlots        int
	slotNames       []string
	numRegs         int
	regNames        []string
	passiveRegMask  [2]uint64
	parallelDFAs    []parallelDFASpec
	trackStateSpecs []trackStateSpec
	subEOFGuards    map[SubMachineID]SubEOFGuard
	regionEOF       func(*ActionCtx, uint64, uint64) uint64
	modules         []string
	runePrefixes    bool
	acLookbehind    bool

	morphWordByStr      map[string]MorphemeVocabID
	morphVocab          []morphVocabSpec
	numMorphClasses     int
	morphClassNames     []string
	morphRules          []morphRuleSpec
	enclBadLinks        []string
	enclCellPlan        *TextPlan
	decodeSplitPrefixes []string
}

// DecodeSplitPrefixes registers lowercase ASCII-alpha prefixes (lengths 1..15,
// up to 32 unique entries) across which embedded tab/CR/LF control bytes before
// a ':' delimiter are folded away during inline normalization. When empty, no
// prefix-internal control-byte folding occurs.
func (b *Builder) DecodeSplitPrefixes(prefixes ...string) {
	for _, s := range prefixes {
		if s != "" {
			b.decodeSplitPrefixes = append(b.decodeSplitPrefixes, s)
		}
	}
}

// ExcludeEnclosureSchemes registers lowercase URI scheme prefixes (e.g.
// "javascript:") that disqualify markdown link-title enclosure context.
func (b *Builder) ExcludeEnclosureSchemes(schemes ...string) {
	for _, s := range schemes {
		if s != "" {
			b.enclBadLinks = append(b.enclBadLinks, s)
		}
	}
}

// ObserveEnclosureCells attaches an immutable TextPlan evaluated over bounded
// delimiter spans surrounding completed unfenced chains.
func (b *Builder) ObserveEnclosureCells(plan *TextPlan) {
	b.enclCellPlan = plan
}

// NewBuilder creates an empty Ragel-style operator chain compiler builder.
func NewBuilder() *Builder {
	return &Builder{
		machines: []machineSpec{{id: MachineMain, name: "main"}},
	}
}

// EnableRunePrefixes permits the streaming compiler to defer a leading
// UTF-8 class until its mandatory ASCII literal has matched. Matches still
// include the complete rune. As with other literal triggers, this changes
// when runners are admitted. Leave disabled for programs that depend on
// the original order of simultaneous callbacks or runner eviction.
func (b *Builder) EnableRunePrefixes() { b.runePrefixes = true }

// EnableACLookbehind lets the streaming compiler eliminate literal triggers
// whose mandatory left character class cannot match. Only use it when all
// callbacks consume the input contiguously, without FGoto, FCall, FRet or
// FHold. Multiple machines and per-byte hooks retain the ordinary DFA.
func (b *Builder) EnableACLookbehind() { b.acLookbehind = true }

// Lit constructs a case-sensitive literal operator.
func (b *Builder) Lit(s string) Expr {
	return &litAtomExpr{lits: []string{s}, caseless: false}
}

// LitI constructs a case-insensitive literal operator.
func (b *Builder) LitI(s string) Expr {
	return &litAtomExpr{lits: []string{s}, caseless: true}
}

// AnyLit constructs a case-sensitive multi-literal alternation operator (prefix-factored at compile time).
func (b *Builder) AnyLit(lits ...string) Expr {
	cp := append([]string(nil), lits...)
	return &litAtomExpr{lits: cp, caseless: false}
}

// AnyLitI constructs a case-insensitive multi-literal alternation operator (prefix-factored at compile time).
func (b *Builder) AnyLitI(lits ...string) Expr {
	cp := append([]string(nil), lits...)
	return &litAtomExpr{lits: cp, caseless: true}
}

// Re constructs a regular-expression operator with explicit minirehs flags.
func (b *Builder) Re(expr string, flags minirehs.Flag) Expr {
	return &regexAtomExpr{expr: expr, flags: flags}
}

// Cat binds a 1st-order syntactic CategoryID to an operator expression so matches
// increment Scratch.CatHits[cat] and 2nd-order Scratch.Bigram[prevCat][cat].
func (b *Builder) Cat(cat CategoryID, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &catWrapExpr{cat: cat, inner: e}
}

// Seq concatenates multiple operator expressions in order: r1 -> r2 -> ... -> rN.
func Seq(items ...Expr) Expr {
	cp := make([]Expr, 0, len(items))
	for _, it := range items {
		if it != nil {
			cp = append(cp, it)
		}
	}
	return &seqCombExpr{items: cp}
}

// Alt forms a parallel union of branches: r1 | r2 | ... (sharing first-entry triggers).
func Alt(branches ...Expr) Expr {
	cp := make([]Expr, 0, len(branches))
	for _, br := range branches {
		if br != nil {
			cp = append(cp, br)
		}
	}
	return &altCombExpr{branches: cp}
}

// Opt marks an operator or step expression as optional (e?).
func Opt(e Expr) Expr {
	if e == nil {
		return nil
	}
	return &optCombExpr{inner: e}
}

// Gap constrains the maximum byte distance allowed between the previous checkpoint's
// match end and the next checkpoint's match start.
func Gap(maxBytes int) Expr {
	if maxBytes < 0 {
		maxBytes = 0
	}
	return &gapCombExpr{maxBytes: maxBytes}
}

// Step explicitly marks an expression as a distinct ChainDepth checkpoint in a Chain.
func Step(e Expr) Expr {
	if e == nil {
		return nil
	}
	return &stepCombExpr{inner: e}
}

// GateToggle toggles flag in the active ContextFlag bitmask whenever e matches (e.g. ```).
func (b *Builder) GateToggle(flag ContextFlag, e Expr) {
	if e != nil && flag != 0 {
		b.gates = append(b.gates, gateSpec{op: gateToggle, flag: flag, expr: e})
	}
}

// GateEnter sets flag in the active ContextFlag bitmask whenever e matches (e.g. <pre>, /*).
func (b *Builder) GateEnter(flag ContextFlag, e Expr) {
	if e != nil && flag != 0 {
		b.gates = append(b.gates, gateSpec{op: gateEnter, flag: flag, expr: e})
	}
}

// GateExit clears flag in the active ContextFlag bitmask whenever e matches (e.g. </pre>, */).
func (b *Builder) GateExit(flag ContextFlag, e Expr) {
	if e != nil && flag != 0 {
		b.gates = append(b.gates, gateSpec{op: gateExit, flag: flag, expr: e})
	}
}

// Chain registers a named multi-step operator rule chain R_m and returns its stable ChainID.
func (b *Builder) Chain(name string, group CategoryID, steps ...Expr) ChainID {
	id := ChainID(len(b.chains))
	cp := make([]Expr, 0, len(steps))
	for _, st := range steps {
		if st != nil {
			cp = append(cp, st)
		}
	}
	b.chains = append(b.chains, chainSpec{
		id:    id,
		name:  name,
		group: group,
		steps: cp,
	})
	return id
}
