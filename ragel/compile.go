package ragel

import (
	"errors"
	"fmt"
	"regexp/syntax"
	"sort"
	"strings"
	"unsafe"

	"github.com/yaklang/minirehs"
)

type patternKey struct {
	expr  string
	flags minirehs.Flag
}

type patternMeta struct {
	catMask      uint16
	primaryCat   uint8 // 0 = none, else CategoryID + 1
	gOp          gateOp
	gFlag        ContextFlag
	entryStart   uint32
	entryEnd     uint32
	advanceStart uint32
	advanceEnd   uint32
}

type entryEdge struct {
	chainID ChainID
}

type advanceEdge struct {
	chainID ChainID
	stepIdx uint8 // target step index k in [1 .. totalSteps-1]
	maxGap  int32 // max allowed match.From - prevTo (0 = unlimited)
}

type compiledStep struct {
	pids     []minirehs.PatternID
	maxGap   int32 // applies when transitioning from step k-1 -> k
	optional bool
}

// Program is an immutable, thread-safe compiled operator-chain automaton backed by
// a single minirehs.Database and flat pointer-free CSR transition tables.
type Program struct {
	zeroSignalReject *[FlagWords]uint64

	db             minirehs.Database
	info           minirehs.DatabaseInfo
	cProg          unsafe.Pointer
	machines       []compiledMachine
	rawPairs       *rawPairs
	plain          *[256]uint32
	maxGlushkov    int
	numFlags       int
	factWord       uint32
	factIndex      uint8 // one-based word for ObserveLiterals
	observedMasks  []literalBinding
	following      []followingBinding
	contexts       []contextBinding
	anchors        []anchorBinding
	classifiers    []trackBinding
	windows        [3][]windowBinding
	prefixTally    *prefixTable
	trackStarts    [3]uint64
	lexical        []lexicalBinding
	bounds         []*LiteralBoundsPlan
	octets         *OctetSelection
	numSlots       int
	numRegs        int
	passiveRegMask [2]uint64
	numPatterns    int
	numChains      int
	chainNames     []string
	chainGroups    []CategoryID
	totalSteps     []uint8
	invTotalSteps  []float32
	modules        []string

	numParallelDFAs    int
	dfaAutoStartMask   uint64
	standaloneAutoMask uint64
	standaloneEOFMask  uint64
	cPureDFAMask       uint64
	prodDFAs           []compiledProductDFA
	eofProds           []uint16
	standaloneDFAs     []compiledParallelDFA
	dfaToStandalone    [MaxParallelDFAs]int8
	prodOfDFA          [MaxParallelDFAs]int8
	prodSlotOfDFA      [MaxParallelDFAs]int8

	numSubMachines     int
	subAutoStartMask   uint64
	regionEOF          func(*ActionCtx, uint64, uint64) uint64
	subEOFOnlyMask     uint64
	subNoEOFMask       uint64
	subEOFGuardMask    uint64
	subEOFGuards       []compiledSubEOFGuard
	deferredSketchMask uint64
	subFactories       []func() TrackState
	enclBadLinks       []string
	enclCellPlan       *TextPlan
	splitPrefixes      *splitPrefixTable

	// Flat CSR layout for active per-chain step tracking in Scratch:
	// step slot for (chain m, step k) is at chainStepBase[m] + uint32(k).
	chainStepBase  []uint32
	totalStepSlots int
	// Bitmask (up to 32 steps per chain) indicating which step indices are optional (epsilon-skip).
	chainOptMask []uint32

	patMeta      []patternMeta
	entryTable   []entryEdge
	advanceTable []advanceEdge
	morphProg    *compiledMorphemeProg
}

// NumMorphemeRules returns the number of precompiled reactive morpheme rules in Program.
func (p *Program) NumMorphemeRules() int {
	if p == nil || p.morphProg == nil {
		return 0
	}
	return p.morphProg.numRules
}

// NumPatterns returns the number of unique deduplicated patterns compiled into minirehs.Database.
func (p *Program) NumPatterns() int { return p.numPatterns }

// NumChains returns the number of registered operator rule chains.
func (p *Program) NumChains() int { return p.numChains }

// NumFlags returns the number of registered FlagIDs.
func (p *Program) NumFlags() int { return p.numFlags }

// NumSlots returns the number of registered SlotIDs.
func (p *Program) NumSlots() int { return p.numSlots }

// NumRegs returns the number of registered RegIDs.
func (p *Program) NumRegs() int { return p.numRegs }

// NumParallelDFAs returns the number of registered ParallelDFAs.
func (p *Program) NumParallelDFAs() int { return p.numParallelDFAs }

// NumProductDFAs returns the number of merged Product DFAs compiled into Program.
func (p *Program) NumProductDFAs() int { return len(p.prodDFAs) }

// NumSubMachines returns the number of registered TrackState sub-machines.
func (p *Program) NumSubMachines() int { return p.numSubMachines }

// Modules returns the ordered list of module names merged into this Program.
func (p *Program) Modules() []string { return append([]string(nil), p.modules...) }

// HasC99Kernel reports whether the compiled C99 fast streaming kernel is active on p.
func (p *Program) HasC99Kernel() bool { return p.hasC99Fast() }

// PureGoView returns a concurrency-safe shallow view of p that shares all immutable
// compiled automata tables while disabling the C99 fast kernel so ScanStream executes
// exclusively through the pure-Go engine (useful for bit-exact differential testing).
func (p *Program) PureGoView() *Program {
	if p == nil {
		return nil
	}
	cp := *p
	cp.cProg = nil
	return &cp
}

// ChainName returns the human-readable name of ChainID.
func (p *Program) ChainName(id ChainID) string {
	if int(id) < len(p.chainNames) {
		return p.chainNames[id]
	}
	return ""
}

// ChainGroup returns the primary CategoryID associated with ChainID.
func (p *Program) ChainGroup(id ChainID) CategoryID {
	if int(id) < len(p.chainGroups) {
		return p.chainGroups[id]
	}
	return 0
}

// TotalSteps returns the number of progression checkpoints L_m in ChainID.
func (p *Program) TotalSteps(id ChainID) int {
	if int(id) < len(p.totalSteps) {
		return int(p.totalSteps[id])
	}
	return 0
}

// Info returns the underlying minirehs.DatabaseInfo (SIMD status, backend tier, literal stats).
func (p *Program) Info() minirehs.DatabaseInfo {
	if p.db == nil {
		return p.info
	}
	return p.db.Info()
}

// Close releases the underlying native minirehs.Database and C99 fast-kernel resources.
func (p *Program) Close() error {
	p.freeC99Fast()
	if p.db != nil {
		return p.db.Close()
	}
	return nil
}

type compilerState struct {
	internMap map[patternKey]minirehs.PatternID
	patterns  []minirehs.Pattern
	metas     []patternMeta
}

func (cs *compilerState) intern(expr string, flags minirehs.Flag, cat int, gOp gateOp, gFlag ContextFlag) (minirehs.PatternID, error) {
	if expr == "" {
		return 0, errors.New("ragel: empty pattern expression")
	}
	key := patternKey{expr: expr, flags: flags}
	pid, ok := cs.internMap[key]
	if !ok {
		pid = minirehs.PatternID(len(cs.patterns))
		cs.internMap[key] = pid
		cs.patterns = append(cs.patterns, minirehs.Pattern{
			ID:    pid,
			Expr:  expr,
			Flags: flags,
		})
		cs.metas = append(cs.metas, patternMeta{})
	}
	m := &cs.metas[pid]
	if cat >= 0 && cat < MaxCategories {
		m.catMask |= 1 << uint(cat)
		if m.primaryCat == 0 {
			m.primaryCat = uint8(cat) + 1
		}
	}
	if gOp != gateNone {
		m.gOp = gOp
		m.gFlag |= gFlag
	}
	return pid, nil
}

// Compile executes the 3-pass compiler:
//   - Pass 1: Cross-chain & cross-machine atomic operator canonicalization, prefix factoring, & hash-consing interning
//   - Pass 2: Local step-free sub-graph regex fusion (Gap <= MaxLocalFusionGap)
//   - Pass 3: Alphabet-compressed Aho-Corasick DFA, byte-level Glushkov NFAs, and flat CSR transition tables
func (b *Builder) Compile(opts ...minirehs.Option) (*Program, error) {
	if len(b.chains) == 0 && len(b.gates) == 0 && !b.hasMachineRules() && len(b.morphRules) == 0 {
		return nil, errors.New("ragel.Compile: builder has no chains, gates, or machine rules")
	}
	return b.compileStreaming(opts...)
}

func appendUniqueEntry(slice []entryEdge, edge entryEdge) []entryEdge {
	for _, e := range slice {
		if e.chainID == edge.chainID {
			return slice
		}
	}
	return append(slice, edge)
}

// expandChainSteps flattens top-level items of a Chain into an ordered slice of checkpoints.
func (cs *compilerState) expandChainSteps(items []Expr) ([]compiledStep, error) {
	var rawItems []Expr
	flattenTopSeq(items, &rawItems)

	var out []compiledStep
	pendingGap := int32(DefaultMaxGap)
	hasExplicitGap := false

	for _, it := range rawItems {
		if g, ok := it.(*gapCombExpr); ok {
			pendingGap = int32(g.maxBytes)
			hasExplicitGap = true
			continue
		}
		isOpt := false
		target := it
		if st, ok := target.(*stepCombExpr); ok {
			target = st.inner
		}
		if op, ok := target.(*optCombExpr); ok {
			isOpt = true
			target = op.inner
			if st, ok := target.(*stepCombExpr); ok {
				target = st.inner
			}
		}

		pids, err := cs.compileTriggerSet(target, -1, gateNone, 0)
		if err != nil {
			return nil, err
		}
		if len(pids) == 0 {
			continue
		}
		gap := pendingGap
		if len(out) == 0 && !hasExplicitGap {
			gap = 0
		}
		out = append(out, compiledStep{
			pids:     pids,
			maxGap:   gap,
			optional: isOpt,
		})
		pendingGap = DefaultMaxGap
		hasExplicitGap = false
	}
	return out, nil
}

// flattenTopSeq unwraps nested Seq expressions ONLY when they contain explicit Step/Gap boundaries
// that cannot be locally fused into a single regex in Pass 2.
func flattenTopSeq(items []Expr, dst *[]Expr) {
	for _, it := range items {
		if it == nil {
			continue
		}
		if seq, ok := it.(*seqCombExpr); ok {
			if containsStepNode(seq) || !canFuseSeqRegex(seq) {
				flattenTopSeq(seq.items, dst)
				continue
			}
		}
		*dst = append(*dst, it)
	}
}

func containsStepNode(e Expr) bool {
	switch x := e.(type) {
	case *stepCombExpr:
		return true
	case *catWrapExpr:
		return containsStepNode(x.inner)
	case *optCombExpr:
		return containsStepNode(x.inner)
	case *seqCombExpr:
		for _, it := range x.items {
			if containsStepNode(it) {
				return true
			}
		}
	case *altCombExpr:
		for _, br := range x.branches {
			if containsStepNode(br) {
				return true
			}
		}
	}
	return false
}

// compileTriggerSet compiles a single checkpoint expression into one or more shared PatternIDs.
// Note: Alt(b1, b2, ...) expands into the union of PatternIDs for b1, b2, ... so atomic operators
// shared across multiple chains are compiled only ONCE in minirehs.Database!
func (cs *compilerState) compileTriggerSet(e Expr, inheritedCat int, gOp gateOp, gFlag ContextFlag) ([]minirehs.PatternID, error) {
	if e == nil {
		return nil, nil
	}
	switch x := e.(type) {
	case *catWrapExpr:
		return cs.compileTriggerSet(x.inner, int(x.cat), gOp, gFlag)
	case *stepCombExpr:
		return cs.compileTriggerSet(x.inner, inheritedCat, gOp, gFlag)
	case *altCombExpr:
		var out []minirehs.PatternID
		seen := make(map[minirehs.PatternID]bool, len(x.branches))
		for _, br := range x.branches {
			sub, err := cs.compileTriggerSet(br, inheritedCat, gOp, gFlag)
			if err != nil {
				return nil, err
			}
			for _, pid := range sub {
				if !seen[pid] {
					seen[pid] = true
					out = append(out, pid)
				}
			}
		}
		return out, nil
	case *litAtomExpr:
		expr, err := buildFactoredLiteralRegex(x.lits)
		if err != nil {
			return nil, err
		}
		var fl minirehs.Flag
		if x.caseless {
			fl |= minirehs.FlagCaseless
		}
		pid, err := cs.intern(expr, fl, inheritedCat, gOp, gFlag)
		if err != nil {
			return nil, err
		}
		return []minirehs.PatternID{pid}, nil
	case *regexAtomExpr:
		pid, err := cs.intern(x.expr, x.flags, inheritedCat, gOp, gFlag)
		if err != nil {
			return nil, err
		}
		return []minirehs.PatternID{pid}, nil
	case *seqCombExpr:
		// Pass 2: Local step-free sub-graph regex fusion!
		fused, fl, fusedCat, ok := fuseSubgraphRegex(x, inheritedCat)
		if ok && canCompileStreamingPattern(fused, fl) {
			pid, err := cs.intern(fused, fl, fusedCat, gOp, gFlag)
			if err != nil {
				return nil, err
			}
			return []minirehs.PatternID{pid}, nil
		}
		if leftSeq, rightSeq, splitOK := splitSeqBranch(x); splitOK {
			return cs.compileTriggerSet(&altCombExpr{branches: []Expr{leftSeq, rightSeq}}, inheritedCat, gOp, gFlag)
		}
		if !ok {
			return nil, errors.New("ragel: unfusible Seq inside single step (wrap inner items with Step or keep Gap <= 48)")
		}
		pid, err := cs.intern(fused, fl, fusedCat, gOp, gFlag)
		if err != nil {
			return nil, err
		}
		return []minirehs.PatternID{pid}, nil
	default:
		return nil, fmt.Errorf("ragel: unsupported checkpoint expression %T", e)
	}
}

func countSeqSplitBranches(e Expr) int {
	switch x := e.(type) {
	case *catWrapExpr:
		return countSeqSplitBranches(x.inner)
	case *stepCombExpr:
		return countSeqSplitBranches(x.inner)
	case *altCombExpr:
		if len(x.branches) == 1 {
			return countSeqSplitBranches(x.branches[0])
		}
		if len(x.branches) == 0 {
			return 0
		}
		sum := 0
		for _, br := range x.branches {
			w := countSeqSplitBranches(br)
			if w < 1 {
				w = 1
			}
			sum += w
		}
		return sum
	case *litAtomExpr:
		return len(x.lits)
	default:
		return 0
	}
}

func splitExprAtHalf(e Expr) (Expr, Expr, bool) {
	switch x := e.(type) {
	case *catWrapExpr:
		l, r, ok := splitExprAtHalf(x.inner)
		if !ok {
			return nil, nil, false
		}
		return &catWrapExpr{cat: x.cat, inner: l}, &catWrapExpr{cat: x.cat, inner: r}, true
	case *stepCombExpr:
		l, r, ok := splitExprAtHalf(x.inner)
		if !ok {
			return nil, nil, false
		}
		return &stepCombExpr{inner: l}, &stepCombExpr{inner: r}, true
	case *altCombExpr:
		if len(x.branches) == 1 {
			return splitExprAtHalf(x.branches[0])
		}
		if len(x.branches) < 2 {
			return nil, nil, false
		}
		mid := len(x.branches) / 2
		var left, right Expr
		if mid == 1 {
			left = x.branches[0]
		} else {
			left = &altCombExpr{branches: append([]Expr(nil), x.branches[:mid]...)}
		}
		if len(x.branches)-mid == 1 {
			right = x.branches[mid]
		} else {
			right = &altCombExpr{branches: append([]Expr(nil), x.branches[mid:]...)}
		}
		return left, right, true
	case *litAtomExpr:
		if len(x.lits) < 2 {
			return nil, nil, false
		}
		mid := len(x.lits) / 2
		left := &litAtomExpr{lits: append([]string(nil), x.lits[:mid]...), caseless: x.caseless}
		right := &litAtomExpr{lits: append([]string(nil), x.lits[mid:]...), caseless: x.caseless}
		return left, right, true
	default:
		return nil, nil, false
	}
}

func splitSeqBranch(seq *seqCombExpr) (*seqCombExpr, *seqCombExpr, bool) {
	bestIdx := -1
	bestCount := 1
	for i, it := range seq.items {
		if cnt := countSeqSplitBranches(it); cnt > bestCount {
			bestCount = cnt
			bestIdx = i
		}
	}
	if bestIdx < 0 {
		return nil, nil, false
	}
	leftItem, rightItem, ok := splitExprAtHalf(seq.items[bestIdx])
	if !ok {
		return nil, nil, false
	}
	leftItems := append([]Expr(nil), seq.items...)
	rightItems := append([]Expr(nil), seq.items...)
	leftItems[bestIdx] = leftItem
	rightItems[bestIdx] = rightItem
	return &seqCombExpr{items: leftItems}, &seqCombExpr{items: rightItems}, true
}

func canFuseSeqRegex(seq *seqCombExpr) bool {
	_, _, _, ok := fuseSubgraphRegex(seq, -1)
	return ok
}

// fuseSubgraphRegex fuses a step-free local Seq / Opt / Alt / Lit / Re subtree with
// bounded gaps (<= MaxLocalFusionGap) and compatible RE2 syntax into a single non-nullable regex.
func fuseSubgraphRegex(e Expr, inheritedCat int) (expr string, flags minirehs.Flag, outCat int, ok bool) {
	outCat = inheritedCat
	var haveFlags bool

	mergeFlags := func(f minirehs.Flag) bool {
		if !haveFlags {
			flags = f
			haveFlags = true
			return true
		}
		return flags == f
	}

	var render func(node Expr) (string, bool)
	render = func(node Expr) (string, bool) {
		switch n := node.(type) {
		case *catWrapExpr:
			if outCat < 0 {
				outCat = int(n.cat)
			}
			return render(n.inner)
		case *litAtomExpr:
			rx, err := buildFactoredLiteralRegex(n.lits)
			if err != nil {
				return "", false
			}
			var fl minirehs.Flag
			if n.caseless {
				fl |= minirehs.FlagCaseless
			}
			if !mergeFlags(fl) {
				return "", false
			}
			return rx, true
		case *regexAtomExpr:
			if _, err := syntax.Parse(n.expr, syntax.Perl); err != nil {
				return "", false // Do not fuse PCRE2-only lookaround/backref constructs
			}
			if !mergeFlags(n.flags) {
				return "", false
			}
			return "(?:" + n.expr + ")", true
		case *optCombExpr:
			inner, ok := render(n.inner)
			if !ok {
				return "", false
			}
			return "(?:" + inner + ")?", true
		case *altCombExpr:
			if len(n.branches) == 0 {
				return "", false
			}
			parts := make([]string, 0, len(n.branches))
			for _, br := range n.branches {
				s, ok := render(br)
				if !ok {
					return "", false
				}
				parts = append(parts, s)
			}
			return "(?:" + strings.Join(parts, "|") + ")", true
		case *seqCombExpr:
			if len(n.items) == 0 {
				return "", false
			}
			var sb strings.Builder
			sb.WriteString("(?:")
			nonOptAtoms := 0
			for _, it := range n.items {
				if g, isGap := it.(*gapCombExpr); isGap {
					if g.maxBytes <= 0 || g.maxBytes > MaxLocalFusionGap {
						return "", false
					}
					fmt.Fprintf(&sb, `[ -~\t\r\n]{0,%d}`, g.maxBytes)
					continue
				}
				_, isOpt := it.(*optCombExpr)
				part, ok := render(it)
				if !ok {
					return "", false
				}
				if !isOpt {
					nonOptAtoms++
				}
				sb.WriteString(part)
			}
			if nonOptAtoms == 0 {
				return "", false // Avoid nullable root patterns
			}
			sb.WriteByte(')')
			return sb.String(), true
		default:
			return "", false
		}
	}

	res, ok := render(e)
	if !ok {
		return "", 0, -1, false
	}
	if _, err := syntax.Parse(res, syntax.Perl); err != nil {
		return "", 0, -1, false
	}
	return res, flags, outCat, true
}

// buildFactoredLiteralRegex normalizes a literal list into a deduplicated, prefix-factored
// minimal non-capturing RE2 expression so minirehs's Teddy SIMD prefilter extracts clean anchors.
func buildFactoredLiteralRegex(rawLits []string) (string, error) {
	seen := make(map[string]bool, len(rawLits))
	lits := make([]string, 0, len(rawLits))
	for _, s := range rawLits {
		if s == "" {
			continue
		}
		if !seen[s] {
			seen[s] = true
			lits = append(lits, s)
		}
	}
	if len(lits) == 0 {
		return "", errors.New("ragel: empty literal set")
	}
	if len(lits) == 1 {
		return quoteRegexMeta(lits[0]), nil
	}
	sort.Strings(lits)
	return factorSortedLits(lits), nil
}

func quoteRegexMeta(s string) string {
	var b []byte
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '.', '+', '*', '?', '(', ')', '|', '[', ']', '{', '}', '^', '$':
			if b == nil {
				b = make([]byte, 0, len(s)+8)
				b = append(b, s[:i]...)
			}
			b = append(b, '\\', s[i])
		default:
			if b != nil {
				b = append(b, s[i])
			}
		}
	}
	if b == nil {
		return s
	}
	return string(b)
}

func factorSortedLits(lits []string) string {
	if len(lits) == 1 {
		return quoteRegexMeta(lits[0])
	}
	// Group adjacent sorted literals sharing at least a 2-byte common prefix
	var branches []string
	i := 0
	for i < len(lits) {
		j := i + 1
		for j < len(lits) && commonPrefixLen(lits[i], lits[j]) >= 2 {
			j++
		}
		if j-i == 1 {
			branches = append(branches, quoteRegexMeta(lits[i]))
			i++
			continue
		}
		lcp := len(lits[i])
		for k := i + 1; k < j; k++ {
			if p := commonPrefixLen(lits[i], lits[k]); p < lcp {
				lcp = p
			}
		}
		prefix := quoteRegexMeta(lits[i][:lcp])
		var suffixes []string
		hasEmptySuffix := false
		for k := i; k < j; k++ {
			rem := lits[k][lcp:]
			if rem == "" {
				hasEmptySuffix = true
			} else {
				suffixes = append(suffixes, rem)
			}
		}
		if len(suffixes) == 0 {
			branches = append(branches, prefix)
		} else {
			sub := factorSortedLits(suffixes)
			if hasEmptySuffix {
				branches = append(branches, prefix+"(?:"+sub+")?")
			} else {
				branches = append(branches, prefix+sub)
			}
		}
		i = j
	}
	if len(branches) == 1 {
		return branches[0]
	}
	return "(?:" + strings.Join(branches, "|") + ")"
}

func commonPrefixLen(a, b string) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	// Never split inside a multi-byte UTF-8 rune: if mismatch occurred at a UTF-8
	// continuation byte (10xxxxxx), step back to the leading rune-start byte!
	if (i < len(a) && (a[i]&0xC0) == 0x80) || (i < len(b) && (b[i]&0xC0) == 0x80) {
		for i > 0 && (a[i]&0xC0) == 0x80 {
			i--
		}
	}
	return i
}
