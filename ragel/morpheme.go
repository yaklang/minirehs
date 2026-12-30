//go:generate go run ./internal/genmorpheme .

package ragel

import (
	"fmt"
	"sync"
	"sync/atomic"
)

// MorphemeStatus encodes bounded resource ledger and encoding completeness flags.
type MorphemeStatus uint16

const (
	MorphemeStatusComplete           MorphemeStatus = 1 << 0
	MorphemeStatusPartial            MorphemeStatus = 1 << 1
	MorphemeStatusAmbiguous          MorphemeStatus = 1 << 2
	MorphemeStatusOverflowBytes      MorphemeStatus = 1 << 3
	MorphemeStatusOverflowAtoms      MorphemeStatus = 1 << 4
	MorphemeStatusOverflowComposites MorphemeStatus = 1 << 5
	MorphemeStatusOverflowDepth      MorphemeStatus = 1 << 6
	MorphemeStatusInvalidEncoding    MorphemeStatus = 1 << 9
	MorphemeStatusTruncated          MorphemeStatus = 1 << 10
)

// HasOverflow reports whether any bounded morpheme resource ceiling was exceeded.
func (s MorphemeStatus) HasOverflow() bool {
	const mask = MorphemeStatusOverflowBytes | MorphemeStatusOverflowAtoms |
		MorphemeStatusOverflowComposites | MorphemeStatusOverflowDepth
	return s&mask != 0
}

// MorphemePairFlags records single-pass structural 2-gram and 3-gram cues observed
// across raw and decoded tracks without requiring secondary string/byte rescans.
const (
	MorphPairDoubleDotSlash  uint32 = 1 << 0 // "../" or "..\"
	MorphPairSemiDashComment uint32 = 1 << 1 // ";--" or "; --"
	// bit 2 reserved
	MorphPairPercent25        uint32 = 1 << 3  // "%25"
	MorphPairPercent00        uint32 = 1 << 4  // "%00"
	MorphPairDollarBrace      uint32 = 1 << 5  // "${" or "$("
	MorphPairDoubleBrace      uint32 = 1 << 6  // "{{", "{%", or "<%"
	MorphPairTagOpen          uint32 = 1 << 7  // "<a".."<z", "</", "<!", "<?"
	MorphPairProtoSlash       uint32 = 1 << 8  // "//" or "\\"
	MorphPairDoubleUnderscore uint32 = 1 << 9  // "__"
	MorphPairCommentOpen      uint32 = 1 << 10 // "/*" or "<!--"
	MorphPairArrowOrAssign    uint32 = 1 << 11 // "=>", "->", or ":="
	MorphPairQuoteAdjOp       uint32 = 1 << 12 // quote adjacent to operator/delimiter
	MorphPairBracketPair      uint32 = 1 << 13 // '[' followed by ']'
	MorphPairBracePair        uint32 = 1 << 14 // '{' followed by '}'
	MorphPairParenPair        uint32 = 1 << 15 // '(' followed by ')'
)

// Layer-2 first-class BoundaryMask bits in MorphemeSummary.BoundMask.
const (
	MorphBoundWhitespace    uint32 = 1 << 0
	MorphBoundWhitespaceRun uint32 = 1 << 1
	MorphBoundLineBreak     uint32 = 1 << 2
	MorphBoundCommentCand   uint32 = 1 << 3
	MorphBoundString        uint32 = 1 << 4
	MorphBoundQuote         uint32 = 1 << 5
	MorphBoundIntraWord     uint32 = 1 << 6
	MorphBoundNumIdent      uint32 = 1 << 7
	MorphBoundOperator      uint32 = 1 << 8
	MorphBoundBracket       uint32 = 1 << 9
	MorphBoundTag           uint32 = 1 << 10
	MorphBoundControlChar   uint32 = 1 << 11
	MorphBoundUnicodeSep    uint32 = 1 << 12
	MorphBoundEncEscape     uint32 = 1 << 13
	MorphBoundDecodeDelta   uint32 = 1 << 14
	MorphBoundTypeChange    uint32 = 1 << 15
	MorphBoundParameter     uint32 = 1 << 16
	MorphBoundHTTPField     uint32 = 1 << 17
	MorphBoundJSONContainer uint32 = 1 << 18
	MorphBoundDocRegion     uint32 = 1 << 19
	MorphBoundEOF           uint32 = 1 << 21
	MorphBoundTruncation    uint32 = 1 << 22
	MorphBoundUnparseable   uint32 = 1 << 23
)

// Layer-3 CompositeKind ordinals in MorphemeSummary.CompMask and IslandComp.
const (
	MorphCompNone uint8 = iota
	MorphCompNumericCmp
	MorphCompBinaryCmp
	MorphCompArithExpr
	MorphCompAssignExpr
	MorphCompFuncCall
	MorphCompGroupExpr
	MorphCompMemberAccess
	MorphCompLogicalExpr
	MorphCompPredicateFrag
	MorphCompKVPair
	MorphCompElementStart
	MorphCompClosedElement
	MorphCompPipeline
	MorphCompInterpBlock
	MorphCompPathSeq
	MorphCompClause
)

// Layer-5 EvalTruth ordinals in MorphemeSummary.IslandTruth and TruthMask.
const (
	MorphTruthUnknown uint8 = iota
	MorphTruthTrue
	MorphTruthFalse
	MorphTruthNull
	MorphTruthOverflow
)

const (
	morphKindNone uint8 = iota
	morphKindDigit
	morphKindAlpha
	morphKindIdentJoiner
	morphKindWhitespace
	morphKindLineBreak
	morphKindControl
	morphKindQuote
	morphKindEscape
	morphKindBracketOpen
	morphKindBracketClose
	morphKindTagOpen
	morphKindTagClose
	morphKindArithOp
	morphKindCmpOp
	morphKindLogicalOp
	morphKindBitwiseOp
	morphKindMemberOp
	morphKindColon
	morphKindComma
	morphKindStmtBound
	morphKindSigil
)

const (
	morphFamNone uint8 = iota
	morphFamNumeric
	morphFamIdentifier
	morphFamOperator
	morphFamDelimiter
	morphFamQuoteString
	morphFamTagMarkup
	morphFamTextEncoding
	morphFamControlInvalid
)

const (
	morphOpNone uint8 = iota
	morphOpAdd
	morphOpSub
	morphOpMul
	morphOpDiv
	morphOpMod
	morphOpEq
	morphOpNeq
	morphOpLt
	morphOpLte
	morphOpGt
	morphOpGte
	morphOpCmpIdentity
	morphOpCmpPattern
	morphOpCmpSet
	morphOpCmpRange
	morphOpLogicAnd
	morphOpLogicOr
	morphOpLogicXor
	morphOpLogicNot
	morphOpAssign
	morphOpColonKV
	morphOpDot
	morphOpNamespace
	morphOpArrow
	morphOpPipe
	morphOpSemi
	morphOpComma
	morphOpBitAnd
	morphOpBitShift
)

const (
	morphXfURLPercent uint16 = 1 << iota
	morphXfFormPlus
	morphXfJSONEscape
	morphXfHTMLEntity
	morphXfUnicodeCompat
	morphXfControl
)

const (
	morphMaxStack = 16
	morphMaxBytes = 1 << 20
	morphMaxAtoms = 65536
	morphMaxComps = 32768
)

// MorphemeSummary is the 160-byte pointer-free single-pass morpheme, boundary,
// MagKey shift-reduce partial-AST, structural pair, and precompiled reactive rule
// hit summary produced inline during ScanStream / ScanStreamBatch when
// StreamOptions.EnableMorpheme is set (or when Program has reactive morpheme rules).
// Exact ABI match to C99 ragel_c_morpheme_summary.
type MorphemeSummary struct {
	RawHits         [4]uint64
	NormHits        [4]uint64
	Hits            [4]uint64
	BoundMask       uint32
	CompMask        uint32
	FragMask        uint32
	PairFlags       uint32
	TotalAtoms      uint32
	TotalBounds     uint32
	TotalComps      uint32
	LowConfBounds   uint32
	IslandStart     uint32
	IslandEnd       uint32
	AtomFamMask     uint16
	ScriptMask      uint16
	TransformMask   uint16
	Status          MorphemeStatus
	IslandCount     uint16
	FenceCount      uint16
	EqCount         uint16
	DotCount        uint16
	TruthMask       uint8
	MaxStackDepth   uint8
	MaxBracketDepth uint8
	OpenQuotes      uint8
	IslandComp      uint8
	IslandOp        uint8
	IslandTruth     uint8
	IslandView      uint8
}

const (
	mnOperand uint8 = iota
	mnOperator
	mnOpenDelim
)

const (
	mvUnknown uint8 = iota
	mvNumber
	mvIdent
	mvString
)

type morphStackNode struct {
	magKey   uint64
	symHash  uint64
	start    uint32
	end      uint32
	itemKind uint8
	valKind  uint8
	compKind uint8
	op       uint8
	prec     uint8
	truth    uint8
	delim    uint8
	callee   uint8
}

func morphMakeMagKey(neg bool, sigDigits int32, lead14 uint64) uint64 {
	if sigDigits <= 0 || lead14 == 0 {
		return 1 << 63
	}
	expBiased := uint64(sigDigits)
	if expBiased > 16383 {
		expBiased = 16383
	}
	pos := (uint64(1) << 63) | (expBiased << 48) | (lead14 & 0xffffffffffff)
	if neg {
		return ^pos
	}
	return pos
}

func morphClassifyScript(r uint32) uint16 {
	if r < 0x80 {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return 1 << 0
		}
		return 0
	}
	switch {
	case (r >= 0x00C0 && r <= 0x024F) || (r >= 0x1E00 && r <= 0x1EFF):
		return 1 << 1
	case (r >= 0x4E00 && r <= 0x9FFF) || (r >= 0x3400 && r <= 0x4DBF) ||
		(r >= 0xF900 && r <= 0xFAFF) || (r >= 0x20000 && r <= 0x2EBE0):
		return 1 << 2
	case (r >= 0x3040 && r <= 0x30FF) || (r >= 0xAC00 && r <= 0xD7AF) || (r >= 0x1100 && r <= 0x11FF):
		return 1 << 3
	case r >= 0x0400 && r <= 0x052F:
		return 1 << 4
	case r >= 0x0370 && r <= 0x03FF:
		return 1 << 5
	case r >= 0x0590 && r <= 0x06FF:
		return 1 << 6
	case (r >= 0xFF01 && r <= 0xFF60) || (r >= 0xFFE0 && r <= 0xFFE6) || (r >= 0xFE50 && r <= 0xFE6B):
		return 1 << 7
	case r >= 0x1D400 && r <= 0x1D7FF:
		return 1 << 8
	default:
		return 1 << 9
	}
}

func morphFoldRune(r uint32) (folded uint8, bound uint32, xf uint16) {
	if r >= 0x80 && r <= 0x9F {
		bound |= MorphBoundControlChar
		xf |= morphXfControl
		if r == 0x85 {
			bound |= MorphBoundLineBreak
			xf |= morphXfUnicodeCompat
			return '\n', bound, xf
		}
		return 0xff, bound, xf
	}
	if r == 0x00AD || (r >= 0x200B && r <= 0x200F) || (r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2060 && r <= 0x2069) || r == 0xFEFF || (r >= 0xE0000 && r <= 0xE007F) {
		bound |= MorphBoundControlChar
		xf |= morphXfControl | morphXfUnicodeCompat
		return 0xff, bound, xf
	}
	if r == 0x00A0 || r == 0x1680 || (r >= 0x2000 && r <= 0x200A) ||
		r == 0x202F || r == 0x205F || r == 0x3000 {
		bound |= MorphBoundUnicodeSep | MorphBoundWhitespace
		xf |= morphXfUnicodeCompat
		return ' ', bound, xf
	}
	if r == 0x2028 || r == 0x2029 {
		bound |= MorphBoundUnicodeSep | MorphBoundLineBreak
		xf |= morphXfUnicodeCompat
		return '\n', bound, xf
	}
	if r >= 0xFF01 && r <= 0xFF5E {
		return uint8(r - 0xFEE0), 0, morphXfUnicodeCompat
	}
	if r >= 0xFE50 && r <= 0xFE6B {
		if m := morphSmallFold[r-0xFE50]; m != 0 {
			return m, 0, morphXfUnicodeCompat
		}
	}
	if r >= 0x1D400 && r <= 0x1D6A3 {
		off := (r - 0x1D400) % 52
		if off < 26 {
			return uint8('A' + off), 0, morphXfUnicodeCompat
		}
		return uint8('a' + off - 26), 0, morphXfUnicodeCompat
	}
	if r >= 0x1D7CE && r <= 0x1D7FF {
		return uint8('0' + (r-0x1D7CE)%10), 0, morphXfUnicodeCompat
	}
	switch {
	case r >= 0x2460 && r <= 0x2468:
		return uint8('1' + r - 0x2460), 0, morphXfUnicodeCompat
	case r == 0x24EA:
		return '0', 0, morphXfUnicodeCompat
	case r >= 0x24B6 && r <= 0x24CF:
		return uint8('A' + r - 0x24B6), 0, morphXfUnicodeCompat
	case r >= 0x24D0 && r <= 0x24E9:
		return uint8('a' + r - 0x24D0), 0, morphXfUnicodeCompat
	case r == 0x017F:
		return 's', 0, morphXfUnicodeCompat
	case r == 0x212A:
		return 'K', 0, morphXfUnicodeCompat
	case r == 0x210E:
		return 'h', 0, morphXfUnicodeCompat
	}
	return 0, 0, 0
}

func morphEvalCmp(lhs *morphStackNode, op uint8, rhs *morphStackNode) uint8 {
	if lhs.valKind == mvNumber && rhs.valKind == mvNumber {
		if lhs.magKey == 0 || rhs.magKey == 0 {
			return MorphTruthUnknown
		}
		cmp := 0
		if lhs.magKey < rhs.magKey {
			cmp = -1
		} else if lhs.magKey > rhs.magKey {
			cmp = 1
		}
		var ok bool
		switch op {
		case morphOpEq:
			ok = cmp == 0
		case morphOpNeq:
			ok = cmp != 0
		case morphOpLt:
			ok = cmp < 0
		case morphOpLte:
			ok = cmp <= 0
		case morphOpGt:
			ok = cmp > 0
		case morphOpGte:
			ok = cmp >= 0
		default:
			return MorphTruthUnknown
		}
		if ok {
			return MorphTruthTrue
		}
		return MorphTruthFalse
	}
	if lhs.valKind == rhs.valKind && (lhs.valKind == mvIdent || lhs.valKind == mvString) &&
		lhs.symHash != 0 && lhs.symHash == rhs.symHash {
		if op == morphOpEq {
			return MorphTruthTrue
		}
		if op == morphOpNeq {
			return MorphTruthFalse
		}
	}
	return MorphTruthUnknown
}

func morphIslandPriority(comp uint8) int {
	switch comp {
	case MorphCompLogicalExpr, MorphCompFuncCall, MorphCompClause:
		return 3
	case MorphCompNumericCmp, MorphCompBinaryCmp, MorphCompPipeline:
		return 2
	case 0:
		return 0
	default:
		return 1
	}
}

func (sum *MorphemeSummary) recordComp(view, comp, op, truth, depth uint8, start, end uint32) {
	_ = depth
	if sum.TotalComps >= morphMaxComps {
		sum.Status |= MorphemeStatusOverflowComposites | MorphemeStatusPartial
		return
	}
	sum.TotalComps++
	sum.CompMask |= 1 << comp
	sum.TruthMask |= 1 << truth
	sum.FragMask |= 1 << 1
	if comp == MorphCompNumericCmp || comp == MorphCompBinaryCmp || comp == MorphCompLogicalExpr {
		sum.CompMask |= 1 << MorphCompPredicateFrag
	}
	if sum.IslandCount < 0xffff {
		sum.IslandCount++
	}
	curPri := morphIslandPriority(sum.IslandComp)
	newPri := morphIslandPriority(comp)
	if newPri > curPri || (newPri == curPri && (end-start) > (sum.IslandEnd-sum.IslandStart)) {
		sum.IslandComp = comp
		sum.IslandOp = op
		sum.IslandTruth = truth
		sum.IslandView = view
		sum.IslandStart = start
		sum.IslandEnd = end
	}
}

func (sum *MorphemeSummary) reduceAbove(view uint8, stack *[morphMaxStack]morphStackNode, depth *uint8, minPrec uint8) {
	d := *depth
	for d >= 3 {
		rhs := &stack[d-1]
		opn := &stack[d-2]
		lhs := &stack[d-3]
		if rhs.itemKind != mnOperand || opn.itemKind != mnOperator ||
			lhs.itemKind != mnOperand || opn.prec < minPrec {
			break
		}
		ck := MorphCompArithExpr
		truth := MorphTruthUnknown
		switch opn.op {
		case morphOpDot, morphOpNamespace, morphOpArrow:
			ck = MorphCompMemberAccess
		case morphOpEq, morphOpNeq, morphOpLt, morphOpLte, morphOpGt, morphOpGte,
			morphOpCmpIdentity, morphOpCmpPattern, morphOpCmpSet, morphOpCmpRange:
			if lhs.valKind == mvNumber && rhs.valKind == mvNumber {
				ck = MorphCompNumericCmp
			} else {
				ck = MorphCompBinaryCmp
			}
			truth = morphEvalCmp(lhs, opn.op, rhs)
		case morphOpLogicAnd:
			ck = MorphCompLogicalExpr
			if lhs.truth == MorphTruthFalse || rhs.truth == MorphTruthFalse {
				truth = MorphTruthFalse
			} else if lhs.truth == MorphTruthTrue && rhs.truth == MorphTruthTrue {
				truth = MorphTruthTrue
			}
		case morphOpLogicOr:
			ck = MorphCompLogicalExpr
			if lhs.truth == MorphTruthTrue || rhs.truth == MorphTruthTrue {
				truth = MorphTruthTrue
			} else if lhs.truth == MorphTruthFalse && rhs.truth == MorphTruthFalse {
				truth = MorphTruthFalse
			}
		case morphOpLogicXor:
			ck = MorphCompLogicalExpr
		case morphOpAssign:
			ck = MorphCompAssignExpr
		case morphOpColonKV:
			ck = MorphCompKVPair
		case morphOpPipe:
			ck = MorphCompPipeline
		}
		lhs.compKind = ck
		lhs.op = opn.op
		lhs.truth = truth
		lhs.end = rhs.end
		if ck == MorphCompArithExpr && lhs.valKind == mvNumber && rhs.valKind == mvNumber {
			lhs.valKind = mvNumber
		} else {
			lhs.valKind = mvUnknown
		}
		lhs.magKey = 0
		lhs.symHash = 0
		d -= 2
		sum.recordComp(view, ck, opn.op, truth, d, lhs.start, lhs.end)
	}
	*depth = d
}

func (sum *MorphemeSummary) pushNode(stack *[morphMaxStack]morphStackNode, depth *uint8, node morphStackNode) {
	d := *depth
	if d >= morphMaxStack {
		sum.Status |= MorphemeStatusOverflowDepth | MorphemeStatusPartial
		if sum.MaxStackDepth <= morphMaxStack {
			sum.MaxStackDepth = morphMaxStack + 1
		}
		return
	}
	stack[d] = node
	d++
	if d > sum.MaxStackDepth {
		sum.MaxStackDepth = d
	}
	*depth = d
}

// MaxMorphemeKeywordOps is the maximum number of caller-supplied alphabetic
// keyword-operator entries in the morpheme shift-reduce table.
const MaxMorphemeKeywordOps = 64

const (
	morphOpTabSize = 128
	morphOpTabMask = morphOpTabSize - 1
	morphOpMaxLen  = 16
)

// MorphemeKeywordFlags configure generic shift-reduce roles for caller-supplied
// alphabetic keyword operators.
const (
	MorphKeywordNone     uint8 = 0
	MorphKeywordClause   uint8 = 1 << 0
	MorphKeywordAfterVal uint8 = 1 << 1
)

// MorphemeKeywordOp maps one ASCII alphabetic word (1..16 letters, case-folded)
// to a generic morpheme operator code and shift-reduce role flags.
type MorphemeKeywordOp struct {
	Word   string
	OpCode uint8
	Flags  uint8
}

type morphOpWordCompiled struct {
	symHash uint64
	pack8   uint64
	wordLen uint8
	opCode  uint8
	flags   uint8
}

type morphOpTableGo struct {
	lenMask   uint32
	firstMask uint32
	maxLen    uint32
	specs     []MorphemeKeywordOp
	slots     [morphOpTabSize]morphOpWordCompiled
}

var (
	morphOpMu    sync.Mutex
	morphOpTable atomic.Pointer[morphOpTableGo]
)

// SetMorphemeKeywordOps configures the process-wide caller-supplied alphabetic
// keyword-operator table for both C99 and Pure-Go morpheme scanners.
// Passing nil or an empty slice clears all alphabetic keyword operators.
func SetMorphemeKeywordOps(ops []MorphemeKeywordOp) error {
	if len(ops) > MaxMorphemeKeywordOps {
		return fmt.Errorf("ragel: SetMorphemeKeywordOps count %d exceeds max %d", len(ops), MaxMorphemeKeywordOps)
	}
	tbl := &morphOpTableGo{
		specs: make([]MorphemeKeywordOp, 0, len(ops)),
	}
	compiled := make([]morphOpWordCompiled, 0, len(ops))
	for _, spec := range ops {
		w := spec.Word
		if len(w) == 0 || len(w) > morphOpMaxLen {
			return fmt.Errorf("ragel: invalid morpheme keyword length %d for %q (want 1..%d)", len(w), w, morphOpMaxLen)
		}
		if int(spec.OpCode) >= len(morphOpPrec) {
			return fmt.Errorf("ragel: invalid morpheme keyword op code %d for %q", spec.OpCode, w)
		}
		if spec.OpCode == morphOpNone && spec.Flags == MorphKeywordNone {
			return fmt.Errorf("ragel: morpheme keyword %q must set OpCode or Flags", w)
		}
		var normBuf [morphOpMaxLen]byte
		h := uint64(14695981039346656037)
		var p8 uint64
		for i := 0; i < len(w); i++ {
			c := w[i]
			if c >= 'A' && c <= 'Z' {
				c |= 32
			}
			if c < 'a' || c > 'z' {
				return fmt.Errorf("ragel: morpheme keyword %q must contain only ASCII letters", w)
			}
			normBuf[i] = c
			h = (h ^ uint64(c)) * 1099511628211
			if i < 8 {
				p8 |= uint64(c) << (uint(i) * 8)
			}
		}
		if h == 0 {
			h = 1
		}
		entry := morphOpWordCompiled{
			symHash: h,
			pack8:   p8,
			wordLen: uint8(len(w)),
			opCode:  spec.OpCode,
			flags:   spec.Flags,
		}
		slot := uint32(h^(h>>32)) & morphOpTabMask
		placed := false
		for probe := 0; probe < morphOpTabSize; probe++ {
			dst := &tbl.slots[slot]
			if dst.symHash == 0 {
				*dst = entry
				placed = true
				break
			}
			if dst.symHash == entry.symHash && dst.wordLen == entry.wordLen && dst.pack8 == entry.pack8 {
				return fmt.Errorf("ragel: duplicate morpheme keyword %q", w)
			}
			slot = (slot + 1) & morphOpTabMask
		}
		if !placed {
			return fmt.Errorf("ragel: morpheme keyword table full")
		}
		tbl.lenMask |= uint32(1) << uint(len(w))
		tbl.firstMask |= uint32(1) << uint(normBuf[0]-'a')
		if uint32(len(w)) > tbl.maxLen {
			tbl.maxLen = uint32(len(w))
		}
		tbl.specs = append(tbl.specs, MorphemeKeywordOp{
			Word:   string(normBuf[:len(w)]),
			OpCode: spec.OpCode,
			Flags:  spec.Flags,
		})
		compiled = append(compiled, entry)
	}

	morphOpMu.Lock()
	defer morphOpMu.Unlock()
	if len(compiled) == 0 {
		morphOpTable.Store(nil)
	} else {
		morphOpTable.Store(tbl)
	}
	syncMorphemeKeywordOpsC(compiled)
	return nil
}

// MorphemeKeywordOps returns a copy of the currently configured caller-supplied
// morpheme keyword-operator specifications.
func MorphemeKeywordOps() []MorphemeKeywordOp {
	tbl := morphOpTable.Load()
	if tbl == nil || len(tbl.specs) == 0 {
		return nil
	}
	out := make([]MorphemeKeywordOp, len(tbl.specs))
	copy(out, tbl.specs)
	return out
}

func morphLookupKeywordOpGo(symHash, pack8 uint64, wlen uint32, lo0 byte) (op uint8, flags uint8) {
	if wlen == 0 || wlen > morphOpMaxLen || lo0 < 'a' || lo0 > 'z' {
		return morphOpNone, 0
	}
	tbl := morphOpTable.Load()
	if tbl == nil || (tbl.lenMask&(uint32(1)<<wlen)) == 0 || (tbl.firstMask&(uint32(1)<<(lo0-'a'))) == 0 {
		return morphOpNone, 0
	}
	if symHash == 0 {
		symHash = 1
	}
	slot := uint32(symHash^(symHash>>32)) & morphOpTabMask
	wl := uint8(wlen)
	for probe := 0; probe < morphOpTabSize; probe++ {
		e := &tbl.slots[slot]
		if e.symHash == 0 {
			return morphOpNone, 0
		}
		if e.symHash == symHash && e.wordLen == wl && e.pack8 == pack8 {
			return e.opCode, e.flags
		}
		slot = (slot + 1) & morphOpTabMask
	}
	return morphOpNone, 0
}

func morphDecodeUTF8(data []byte, i int) (cp uint32, width int) {
	n := len(data)
	c := data[i]
	if c&0xE0 == 0xC0 && c >= 0xC2 && i+1 < n && data[i+1]&0xC0 == 0x80 {
		return (uint32(c&0x1F) << 6) | uint32(data[i+1]&0x3F), 2
	}
	if c&0xF0 == 0xE0 && i+2 < n && data[i+1]&0xC0 == 0x80 && data[i+2]&0xC0 == 0x80 {
		cp = (uint32(c&0x0F) << 12) | (uint32(data[i+1]&0x3F) << 6) | uint32(data[i+2]&0x3F)
		if cp >= 0x0800 && !(cp >= 0xD800 && cp <= 0xDFFF) {
			return cp, 3
		}
	} else if c&0xF8 == 0xF0 && c <= 0xF4 && i+3 < n &&
		data[i+1]&0xC0 == 0x80 && data[i+2]&0xC0 == 0x80 && data[i+3]&0xC0 == 0x80 {
		cp = (uint32(c&0x07) << 18) | (uint32(data[i+1]&0x3F) << 12) |
			(uint32(data[i+2]&0x3F) << 6) | uint32(data[i+3]&0x3F)
		if cp >= 0x10000 && cp <= 0x10FFFF {
			return cp, 4
		}
	}
	return 0, 0
}

func morphFeedQuoteByte(c byte, fold bool, shash, foldHash, pack8 *uint64, innerLen *uint32) {
	*shash = (*shash ^ uint64(c)) * 1099511628211
	lo := c
	if fold && lo >= 'A' && lo <= 'Z' {
		lo |= 32
	}
	if *innerLen < 8 {
		*pack8 |= uint64(lo) << (*innerLen * 8)
	}
	*foldHash = (*foldHash ^ uint64(lo)) * 1099511628211
	*innerLen++
}

func morphPeekASCIIOrFold(data []byte, n, pos int) (fd byte, w int, sc uint16, fb uint32, xf uint16) {
	if pos >= n {
		return 0, 0, 0, 0, 0
	}
	c := data[pos]
	if c < 0x80 {
		return c, 1, 1, 0, 0
	}
	cp, w := morphDecodeUTF8(data[:n], pos)
	if w == 0 {
		return 0, 0, 0, 0, 0
	}
	fd, fb, xf = morphFoldRune(cp)
	if fd == 0 || fd == 0xff {
		return 0, 0, 0, 0, 0
	}
	return fd, w, morphClassifyScript(cp), fb, xf
}

func morphObservePairAt(data []byte, n, idx int, seenOpenMask *uint8, eqCnt, dotCnt, pairFlags *uint32) {
	b := data[idx]
	switch b {
	case '=':
		*eqCnt++
		if idx+1 < n && data[idx+1] == '>' {
			*pairFlags |= MorphPairArrowOrAssign
		}
	case '.':
		*dotCnt++
		if idx+2 < n && data[idx+1] == '.' && (data[idx+2] == '/' || data[idx+2] == '\\') {
			*pairFlags |= MorphPairDoubleDotSlash
		}
	case ';':
		if idx+2 < n && data[idx+1] == '-' && data[idx+2] == '-' {
			*pairFlags |= MorphPairSemiDashComment
		} else if idx+3 < n && data[idx+1] == ' ' && data[idx+2] == '-' && data[idx+3] == '-' {
			*pairFlags |= MorphPairSemiDashComment
		}
	case '%':
		if idx+2 < n {
			if data[idx+1] == '2' && data[idx+2] == '5' {
				*pairFlags |= MorphPairPercent25
			} else if data[idx+1] == '0' && data[idx+2] == '0' {
				*pairFlags |= MorphPairPercent00
			}
		}
	case '$':
		if idx+1 < n && (data[idx+1] == '{' || data[idx+1] == '(') {
			*pairFlags |= MorphPairDollarBrace
		}
	case '{':
		*seenOpenMask |= 4
		if idx+1 < n && (data[idx+1] == '{' || data[idx+1] == '%') {
			*pairFlags |= MorphPairDoubleBrace
		}
	case '}':
		if *seenOpenMask&4 != 0 {
			*pairFlags |= MorphPairBracePair
		}
	case '[':
		*seenOpenMask |= 2
	case ']':
		if *seenOpenMask&2 != 0 {
			*pairFlags |= MorphPairBracketPair
		}
	case '(':
		*seenOpenMask |= 1
	case ')':
		if *seenOpenMask&1 != 0 {
			*pairFlags |= MorphPairParenPair
		}
	case '<':
		if idx+1 < n {
			nx := data[idx+1]
			if (nx|32)-'a' < 26 || nx == '/' || nx == '!' || nx == '?' {
				*pairFlags |= MorphPairTagOpen
			}
			if nx == '%' {
				*pairFlags |= MorphPairDoubleBrace
			}
			if nx == '!' && idx+3 < n && data[idx+2] == '-' && data[idx+3] == '-' {
				*pairFlags |= MorphPairCommentOpen
			}
		}
	case '/', '\\':
		if idx+1 < n && data[idx+1] == b {
			*pairFlags |= MorphPairProtoSlash
		}
		if b == '/' && idx+1 < n && data[idx+1] == '*' {
			*pairFlags |= MorphPairCommentOpen
		}
	case '_':
		if idx+1 < n && data[idx+1] == '_' {
			*pairFlags |= MorphPairDoubleUnderscore
		}
	case ':':
		if idx+1 < n && data[idx+1] == '=' {
			*pairFlags |= MorphPairArrowOrAssign
		}
	case '-':
		if idx+1 < n && data[idx+1] == '>' {
			*pairFlags |= MorphPairArrowOrAssign
		}
	}
}

func morphClampU16(v uint32) uint16 {
	if v > 0xffff {
		return 0xffff
	}
	return uint16(v)
}

func morphAtomBaseFlags(tokStart, prevEnd, pendBound, atomIdx uint32) uint8 {
	var f uint8
	if tokStart == 0 {
		f |= MorphAtomRawZero
	}
	if atomIdx > 0 && tokStart == prevEnd && pendBound == 0 {
		f |= MorphAtomAdjacent
	}
	return f
}

func (sum *MorphemeSummary) finishReactiveHits(view uint8, run *morphReactiveRunnerGo) {
	if view == 0 {
		sum.RawHits = run.hits
	} else {
		sum.NormHits = run.hits
	}
	sum.Hits[0] |= run.hits[0]
	sum.Hits[1] |= run.hits[1]
	sum.Hits[2] |= run.hits[2]
	sum.Hits[3] |= run.hits[3]
}

func (sum *MorphemeSummary) scanTrackGo(mp *compiledMorphemeProg, data []byte, view uint8) {
	origN := len(data)
	n := origN
	hasRules := mp != nil && mp.numRules > 0
	var run morphReactiveRunnerGo
	if hasRules {
		run.trackBit = uint8(1) << view
	}
	if n == 0 {
		sum.BoundMask |= MorphBoundEOF
		if sum.Status&(MorphemeStatusOverflowBytes|MorphemeStatusOverflowAtoms|
			MorphemeStatusOverflowComposites|MorphemeStatusOverflowDepth|MorphemeStatusTruncated) == 0 {
			sum.Status |= MorphemeStatusComplete
		}
		if hasRules {
			mp.pushEventGo(&run, morphAtomEvtGo{
				preBound: MorphBoundEOF,
				fam:      MorphFamEOF,
			})
			sum.finishReactiveHits(view, &run)
		}
		return
	}
	if n > morphMaxBytes {
		sum.Status |= MorphemeStatusOverflowBytes | MorphemeStatusPartial
		n = morphMaxBytes
		data = data[:n]
	}

	var stack [morphMaxStack]morphStackNode
	var depth, brDepth, seenOpenMask uint8
	prevFam := morphFamNone
	prevClause := false
	afterValOp := false
	var prevEnd, prevWlen, pendBound uint32
	var eqCnt, dotCnt uint32
	pairFlags := sum.PairFlags
	emitSimpleAtom := func(fam, op, ch byte, tokStart, tokLen uint32) {
		if sum.TotalAtoms >= morphMaxAtoms {
			sum.Status |= MorphemeStatusOverflowAtoms | MorphemeStatusPartial
			return
		}
		sum.TotalAtoms++
		sum.TotalBounds++
		if hasRules {
			mp.pushEventGo(&run, morphAtomEvtGo{
				preBound: pendBound,
				tokLen:   morphClampU16(tokLen),
				fam:      fam,
				op:       op,
				ch:       ch,
				flags:    morphAtomBaseFlags(tokStart, prevEnd, pendBound, run.atomIdx),
			})
		}
	}

	i := 0
	for i < n {
		b := data[i]
		morphObservePairAt(data, n, i, &seenOpenMask, &eqCnt, &dotCnt, &pairFlags)

		tokStart := uint32(i)
		stepW := 1
		isFolded := false
		if b >= 0x80 {
			cp, width := morphDecodeUTF8(data, i)
			if width == 0 {
				sum.Status |= MorphemeStatusInvalidEncoding
				sum.BoundMask |= MorphBoundUnparseable
				sum.AtomFamMask |= 1 << morphFamControlInvalid
				if i+3 >= n {
					sum.Status |= MorphemeStatusTruncated
					sum.BoundMask |= MorphBoundTruncation
				}
				i++
				continue
			}
			sum.ScriptMask |= morphClassifyScript(cp)
			folded, foldB, foldXf := morphFoldRune(cp)
			sum.BoundMask |= foldB
			sum.TransformMask |= foldXf
			if foldB&MorphBoundControlChar != 0 {
				sum.LowConfBounds++
				pendBound |= foldB
			}
			if folded == 0xff {
				i += width
				continue
			}
			if folded == 0 {
				i += width
				for i < n && data[i] >= 0x80 {
					lb := data[i]
					if lb == 0xEF || lb == 0xFE || lb == 0xF0 || lb == 0xC2 || lb == 0xE2 || lb == 0xE3 {
						break
					}
					i++
				}
				if sum.TotalAtoms < morphMaxAtoms {
					sum.TotalAtoms++
					sum.TotalBounds++
					sum.AtomFamMask |= 1 << morphFamIdentifier
					if prevFam != morphFamNone && prevFam != morphFamIdentifier {
						sum.BoundMask |= MorphBoundTypeChange
					}
					sh := uint64(0x9e3779b97f4a7c15) ^ uint64(tokStart)
					if hasRules {
						mp.pushEventGo(&run, morphAtomEvtGo{
							symHash:  sh,
							preBound: pendBound,
							tokLen:   morphClampU16(uint32(i) - tokStart),
							fam:      morphFamIdentifier,
							ch:       data[tokStart],
							flags:    morphAtomBaseFlags(tokStart, prevEnd, pendBound, run.atomIdx),
						})
					}
					prevFam = morphFamIdentifier
					sum.pushNode(&stack, &depth, morphStackNode{
						symHash:  sh,
						start:    tokStart,
						end:      uint32(i),
						itemKind: mnOperand,
						valKind:  mvIdent,
					})
				} else {
					sum.Status |= MorphemeStatusOverflowAtoms | MorphemeStatusPartial
				}
				pendBound = 0
				continue
			}
			b = folded
			stepW = width
			isFolded = true
		} else {
			sum.ScriptMask |= 1
		}

		nextI := i + stepW
		kind := morphASCIIKind[b]
		switch kind {
		case morphKindWhitespace:
			wsCnt := 1
			i = nextI
			for i < n && (data[i] == ' ' || data[i] == '\t' || data[i] == '\v' || data[i] == '\f') {
				i++
				wsCnt++
			}
			pendBound |= MorphBoundWhitespace
			if wsCnt >= 2 {
				pendBound |= MorphBoundWhitespaceRun
			}
			sum.BoundMask |= pendBound
			continue

		case morphKindLineBreak:
			i = nextI
			if !isFolded && b == '\r' && i < n && data[i] == '\n' {
				i++
			}
			pendBound |= MorphBoundLineBreak
			sum.BoundMask |= MorphBoundLineBreak
			continue

		case morphKindControl:
			i = nextI
			pendBound |= MorphBoundControlChar
			sum.BoundMask |= MorphBoundControlChar
			sum.LowConfBounds++
			sum.AtomFamMask |= 1 << morphFamControlInvalid
			continue

		case morphKindDigit:
			var lead14 uint64
			var sigDigits int32
			if d0 := uint64(b - '0'); d0 != 0 {
				lead14 = d0
				sigDigits = 1
			}
			i = nextI
			for i < n {
				dc := data[i]
				dw := 1
				if dc >= 0x80 {
					fcp, fw := morphDecodeUTF8(data, i)
					if fw == 0 {
						break
					}
					fd, fb, fxf := morphFoldRune(fcp)
					if fd == 0xff {
						sum.ScriptMask |= morphClassifyScript(fcp)
						sum.BoundMask |= fb
						sum.TransformMask |= fxf
						sum.LowConfBounds++
						i += fw
						continue
					}
					if fd < '0' || fd > '9' {
						break
					}
					sum.ScriptMask |= morphClassifyScript(fcp)
					sum.BoundMask |= fb
					sum.TransformMask |= fxf
					dc, dw = fd, fw
				} else if dc < '0' || dc > '9' {
					break
				}
				d := uint64(dc - '0')
				if d != 0 || sigDigits > 0 {
					if sigDigits < 14 {
						lead14 = lead14*10 + d
					}
					sigDigits++
				}
				i += dw
			}
			if i+1 < n && data[i] == '.' && data[i+1] >= '0' && data[i+1] <= '9' {
				dotCnt++
				i++
				for i < n && data[i] >= '0' && data[i] <= '9' {
					i++
				}
			}
			mkey := morphMakeMagKey(false, sigDigits, lead14)
			if i < n && (((data[i]|32)-'a' < 26) || data[i] == '_') {
				sum.BoundMask |= MorphBoundNumIdent | MorphBoundTypeChange
			}
			if sum.TotalAtoms >= morphMaxAtoms {
				sum.Status |= MorphemeStatusOverflowAtoms | MorphemeStatusPartial
				continue
			}
			sum.TotalAtoms++
			sum.TotalBounds++
			sum.AtomFamMask |= 1 << morphFamNumeric
			if hasRules {
				mp.pushEventGo(&run, morphAtomEvtGo{
					symHash:  mkey,
					preBound: pendBound,
					tokLen:   morphClampU16(uint32(i) - tokStart),
					fam:      morphFamNumeric,
					ch:       b,
					flags:    morphAtomBaseFlags(tokStart, prevEnd, pendBound, run.atomIdx),
				})
			}
			prevFam = morphFamNumeric
			prevEnd = uint32(i)
			prevWlen = uint32(i) - tokStart
			afterValOp = false
			if prevClause {
				prevClause = false
				sum.recordComp(view, MorphCompClause, 0, MorphTruthUnknown, depth, tokStart, uint32(i))
			}
			tr := MorphTruthFalse
			if sigDigits > 0 {
				tr = MorphTruthTrue
			}
			sum.pushNode(&stack, &depth, morphStackNode{
				magKey:   mkey,
				start:    tokStart,
				end:      uint32(i),
				itemKind: mnOperand,
				valKind:  mvNumber,
				truth:    tr,
			})
			pendBound = 0
			continue

		case morphKindAlpha, morphKindIdentJoiner:
			lo0 := b
			if lo0 >= 'A' && lo0 <= 'Z' {
				lo0 |= 32
			}
			symHash := (uint64(14695981039346656037) ^ uint64(lo0)) * 1099511628211
			pack8 := uint64(lo0)
			wlen := uint32(1)
			pureAlpha := lo0 >= 'a' && lo0 <= 'z'
			i = nextI
			for i < n {
				for i < n && data[i] < 0x80 {
					c := data[i]
					lo := c
					if lo >= 'A' && lo <= 'Z' {
						lo |= 32
					}
					if lo >= 'a' && lo <= 'z' {
						// pure ASCII letter
					} else if (c >= '0' && c <= '9') || c == '_' {
						pureAlpha = false
						if c == '_' && i+1 < n && data[i+1] == '_' {
							pairFlags |= MorphPairDoubleUnderscore
						}
					} else {
						break
					}
					if wlen < 8 {
						pack8 |= uint64(lo) << (wlen * 8)
					}
					symHash = (symHash ^ uint64(lo)) * 1099511628211
					wlen++
					i++
				}
				if i >= n || data[i] < 0x80 {
					break
				}
				fcp, fw := morphDecodeUTF8(data, i)
				if fw == 0 {
					break
				}
				fd, fb, fxf := morphFoldRune(fcp)
				if fd == 0xff {
					sum.ScriptMask |= morphClassifyScript(fcp)
					sum.BoundMask |= fb
					sum.TransformMask |= fxf
					sum.LowConfBounds++
					i += fw
					continue
				}
				if !(((fd|32)-'a' < 26) || (fd >= '0' && fd <= '9') || fd == '_') {
					break
				}
				sum.ScriptMask |= morphClassifyScript(fcp)
				sum.BoundMask |= fb
				sum.TransformMask |= fxf
				lo := fd
				if lo >= 'A' && lo <= 'Z' {
					lo |= 32
				}
				if !(lo >= 'a' && lo <= 'z') {
					pureAlpha = false
				}
				if wlen < 8 {
					pack8 |= uint64(lo) << (wlen * 8)
				}
				symHash = (symHash ^ uint64(lo)) * 1099511628211
				wlen++
				i += fw
			}
			if symHash == 0 {
				symHash = 1
			}
			if sum.TotalAtoms >= morphMaxAtoms {
				sum.Status |= MorphemeStatusOverflowAtoms | MorphemeStatusPartial
				continue
			}
			sum.TotalAtoms++
			sum.TotalBounds++
			sum.AtomFamMask |= 1 << morphFamIdentifier

			var kwOp, kwFlags uint8
			if pureAlpha {
				kwOp, kwFlags = morphLookupKeywordOpGo(symHash, pack8, wlen, lo0)
			}
			isClause := kwFlags&MorphKeywordClause != 0
			var callee uint8
			if i < n && (data[i] == '(' ||
				(i+2 < n && data[i] == 0xEF &&
					((data[i+1] == 0xBC && data[i+2] == 0x88) ||
						(data[i+1] == 0xB9 && data[i+2] == 0x99)))) {
				callee = 1
			}
			if hasRules {
				vid, cmask := mp.lookupVocab(symHash, pack8, wlen)
				aflags := morphAtomBaseFlags(tokStart, prevEnd, pendBound, run.atomIdx)
				if pureAlpha {
					aflags |= MorphAtomPureAlpha
				}
				if callee != 0 {
					aflags |= MorphAtomCallee
				}
				mp.pushEventGo(&run, morphAtomEvtGo{
					symHash:   symHash,
					classMask: cmask,
					preBound:  pendBound,
					vocabID:   vid,
					tokLen:    morphClampU16(wlen),
					fam:       morphFamIdentifier,
					op:        kwOp,
					ch:        lo0,
					flags:     aflags,
				})
			}
			prevFam = morphFamIdentifier
			prevEnd = uint32(i)
			prevWlen = wlen

			if isClause {
				prevClause = true
				afterValOp = false
				pendBound = 0
				continue
			}
			if kwOp != morphOpNone {
				prec := morphOpPrec[kwOp]
				sum.reduceAbove(view, &stack, &depth, prec)
				if kwOp != morphOpLogicNot {
					sum.pushNode(&stack, &depth, morphStackNode{
						start:    tokStart,
						end:      uint32(i),
						itemKind: mnOperator,
						op:       kwOp,
						prec:     prec,
					})
				}
				afterValOp = kwFlags&MorphKeywordAfterVal != 0
				pendBound = 0
				continue
			}
			afterValOp = false
			if prevClause {
				prevClause = false
				sum.recordComp(view, MorphCompClause, 0, MorphTruthUnknown, depth, tokStart, uint32(i))
			}
			sum.pushNode(&stack, &depth, morphStackNode{
				symHash:  symHash,
				start:    tokStart,
				end:      uint32(i),
				itemKind: mnOperand,
				valKind:  mvIdent,
				callee:   callee,
			})
			pendBound = 0
			continue

		case morphKindQuote:
			if !isFolded && b == '`' && i+2 < n && data[i+1] == '`' && data[i+2] == '`' {
				sum.FenceCount++
				sum.BoundMask |= MorphBoundDocRegion
				pendBound |= MorphBoundDocRegion
				i += 3
				afterValOp = false
				continue
			}
			if i > 0 && morphASCIIKind[data[i-1]&0x7f] >= morphKindBracketOpen {
				pairFlags |= MorphPairQuoteAdjOp
			}
			if !isFolded && tokStart == prevEnd &&
				(prevFam == morphFamNumeric || (prevFam == morphFamIdentifier && prevWlen >= 2)) {
				if nextI < n && morphASCIIKind[data[nextI]&0x7f] >= morphKindBracketOpen {
					pairFlags |= MorphPairQuoteAdjOp
				}
				sum.BoundMask |= MorphBoundQuote
				sum.AtomFamMask |= 1 << morphFamQuoteString
				if prevFam == morphFamNumeric || b == '"' {
					sum.OpenQuotes++
					sum.FragMask |= 1 << 9
				}
				emitSimpleAtom(morphFamQuoteString, 0, b, tokStart, uint32(nextI)-tokStart)
				i = nextI
				prevFam = morphFamQuoteString
				prevEnd = uint32(nextI)
				afterValOp = false
				pendBound = 0
				continue
			}
			q := b
			scanI := nextI
			scanLimit := n
			if !afterValOp && nextI+48 < n {
				scanLimit = nextI + 48
			}
			shash := uint64(14695981039346656037)
			innerFoldHash := uint64(14695981039346656037)
			var innerPack8 uint64
			var innerLen uint32
			closed := false
			var qBmask uint32
			var qXf, qScript uint16
			for scanI < scanLimit {
				c := data[scanI]
				scanI++
				if c == '\\' && scanI < n {
					qBmask |= MorphBoundEncEscape
					qXf |= morphXfJSONEscape
					morphFeedQuoteByte(data[scanI], true, &shash, &innerFoldHash, &innerPack8, &innerLen)
					scanI++
					continue
				}
				if c == 0xEF && scanI+1 < n && data[scanI] == 0xBC &&
					((q == '\'' && data[scanI+1] == 0x87) || (q == '"' && data[scanI+1] == 0x82)) {
					qScript |= 1 << 7
					qXf |= morphXfUnicodeCompat
					scanI += 2
					closed = true
					break
				}
				if c == q {
					if scanI < n && data[scanI] == q {
						morphFeedQuoteByte(q, false, &shash, &innerFoldHash, &innerPack8, &innerLen)
						scanI++
						continue
					}
					closed = true
					break
				}
				morphFeedQuoteByte(c, true, &shash, &innerFoldHash, &innerPack8, &innerLen)
			}
			if !closed && !afterValOp {
				if nextI < n && morphASCIIKind[data[nextI]&0x7f] >= morphKindBracketOpen {
					pairFlags |= MorphPairQuoteAdjOp
				}
				sum.BoundMask |= MorphBoundQuote
				sum.AtomFamMask |= 1 << morphFamQuoteString
				sum.OpenQuotes++
				sum.FragMask |= 1 << 9
				emitSimpleAtom(morphFamQuoteString, 0, b, tokStart, uint32(nextI)-tokStart)
				i = nextI
				prevFam = morphFamQuoteString
				prevEnd = uint32(nextI)
				afterValOp = false
				pendBound = 0
				continue
			}
			for pk := nextI; pk < scanI; pk++ {
				morphObservePairAt(data, n, pk, &seenOpenMask, &eqCnt, &dotCnt, &pairFlags)
			}
			sum.BoundMask |= MorphBoundQuote | MorphBoundString | qBmask
			sum.TransformMask |= qXf
			sum.ScriptMask |= qScript
			sum.AtomFamMask |= 1 << morphFamQuoteString
			i = scanI
			if !closed {
				sum.OpenQuotes++
				sum.FragMask |= 1 << 9
			} else if i < n && morphASCIIKind[data[i]&0x7f] >= morphKindBracketOpen {
				pairFlags |= MorphPairQuoteAdjOp
			}
			if shash == 0 {
				shash = 1
			}
			if innerFoldHash == 0 {
				innerFoldHash = 1
			}
			if sum.TotalAtoms < morphMaxAtoms {
				sum.TotalAtoms++
				sum.TotalBounds++
				if hasRules {
					var vid uint16
					var cmask uint64
					if closed && innerLen > 0 {
						vid, cmask = mp.lookupVocab(innerFoldHash, innerPack8, innerLen)
					}
					aflags := morphAtomBaseFlags(tokStart, prevEnd, pendBound, run.atomIdx)
					if closed {
						aflags |= MorphAtomClosedStr
					}
					if qXf != 0 {
						aflags |= MorphAtomHasEscape
					}
					mp.pushEventGo(&run, morphAtomEvtGo{
						symHash:   shash,
						classMask: cmask,
						preBound:  pendBound,
						vocabID:   vid,
						tokLen:    morphClampU16(innerLen),
						fam:       morphFamQuoteString,
						ch:        q,
						flags:     aflags,
					})
				}
				sum.pushNode(&stack, &depth, morphStackNode{
					symHash:  shash,
					start:    tokStart,
					end:      uint32(i),
					itemKind: mnOperand,
					valKind:  mvString,
				})
			} else {
				sum.Status |= MorphemeStatusOverflowAtoms | MorphemeStatusPartial
			}
			prevFam = morphFamQuoteString
			prevEnd = uint32(i)
			afterValOp = false
			pendBound = 0
			continue

		case morphKindBracketOpen:
			sum.BoundMask |= morphASCIIBound[b]
			sum.AtomFamMask |= 1 << morphFamDelimiter
			emitSimpleAtom(morphFamDelimiter, 0, b, tokStart, uint32(nextI)-tokStart)
			if brDepth < 255 {
				brDepth++
			}
			if brDepth > sum.MaxBracketDepth {
				sum.MaxBracketDepth = brDepth
			}
			var isCall uint8
			if b == '(' && depth > 0 && stack[depth-1].itemKind == mnOperand && stack[depth-1].callee != 0 {
				isCall = 1
			}
			sum.pushNode(&stack, &depth, morphStackNode{
				start:    tokStart,
				end:      uint32(nextI),
				itemKind: mnOpenDelim,
				delim:    b,
				callee:   isCall,
			})
			i = nextI
			prevFam = morphFamDelimiter
			prevEnd = uint32(nextI)
			afterValOp = true
			pendBound = 0
			continue

		case morphKindBracketClose:
			sum.BoundMask |= morphASCIIBound[b]
			sum.AtomFamMask |= 1 << morphFamDelimiter
			emitSimpleAtom(morphFamDelimiter, 0, b, tokStart, uint32(nextI)-tokStart)
			if brDepth > 0 {
				brDepth--
			}
			sum.reduceAbove(view, &stack, &depth, 1)
			want := byte('{')
			if b == ')' {
				want = '('
			} else if b == ']' {
				want = '['
			}
			matchedIdx := -1
			for k := int(depth) - 1; k >= 0; k-- {
				if stack[k].itemKind == mnOpenDelim {
					if stack[k].delim == want {
						matchedIdx = k
					}
					break
				}
			}
			if matchedIdx >= 0 {
				isCall := stack[matchedIdx].callee != 0
				gStart := stack[matchedIdx].start
				innerTruth := MorphTruthUnknown
				if matchedIdx+1 < int(depth) && stack[matchedIdx+1].itemKind == mnOperand {
					innerTruth = stack[matchedIdx+1].truth
				}
				if isCall && matchedIdx > 0 && stack[matchedIdx-1].itemKind == mnOperand {
					gStart = stack[matchedIdx-1].start
					depth = uint8(matchedIdx)
					stack[depth-1].compKind = MorphCompFuncCall
					stack[depth-1].end = uint32(nextI)
					stack[depth-1].callee = 0
					sum.recordComp(view, MorphCompFuncCall, 0, MorphTruthUnknown, depth, gStart, uint32(nextI))
				} else {
					depth = uint8(matchedIdx + 1)
					stack[matchedIdx] = morphStackNode{
						start:    gStart,
						end:      uint32(nextI),
						itemKind: mnOperand,
						valKind:  mvUnknown,
						compKind: MorphCompGroupExpr,
						truth:    innerTruth,
					}
					sum.recordComp(view, MorphCompGroupExpr, 0, innerTruth, depth, gStart, uint32(nextI))
				}
			} else {
				sum.FragMask |= 1 << 10
			}
			i = nextI
			prevFam = morphFamDelimiter
			prevEnd = uint32(nextI)
			afterValOp = false
			pendBound = 0
			continue

		case morphKindStmtBound, morphKindComma:
			sum.BoundMask |= morphASCIIBound[b]
			sum.AtomFamMask |= 1 << morphFamDelimiter
			emitSimpleAtom(morphFamDelimiter, morphASCIIOp[b], b, tokStart, uint32(nextI)-tokStart)
			sum.reduceAbove(view, &stack, &depth, 1)
			if kind == morphKindStmtBound {
				depth = 0
			}
			i = nextI
			prevFam = morphFamDelimiter
			prevEnd = uint32(nextI)
			afterValOp = kind == morphKindComma
			pendBound = 0
			continue

		default:
			if !isFolded {
				if b == '~' && i+2 < n && data[i+1] == '~' && data[i+2] == '~' {
					sum.FenceCount++
					sum.BoundMask |= MorphBoundDocRegion
					pendBound |= MorphBoundDocRegion
					i += 3
					continue
				}
				if b == '/' && i+1 < n && data[i+1] == '*' {
					sum.BoundMask |= MorphBoundCommentCand
					pendBound |= MorphBoundCommentCand
					sum.LowConfBounds++
					i += 2
					for i+1 < n && !(data[i] == '*' && data[i+1] == '/') {
						morphObservePairAt(data, n, i, &seenOpenMask, &eqCnt, &dotCnt, &pairFlags)
						i++
					}
					if i+1 < n {
						morphObservePairAt(data, n, i, &seenOpenMask, &eqCnt, &dotCnt, &pairFlags)
						morphObservePairAt(data, n, i+1, &seenOpenMask, &eqCnt, &dotCnt, &pairFlags)
						i += 2
					} else {
						if i < n {
							morphObservePairAt(data, n, i, &seenOpenMask, &eqCnt, &dotCnt, &pairFlags)
						}
						sum.FragMask |= 1 << 9
					}
					continue
				}
				if b == '-' && i+1 < n && data[i+1] == '-' {
					sum.BoundMask |= MorphBoundCommentCand
					pendBound |= MorphBoundCommentCand
					sum.LowConfBounds++
					morphObservePairAt(data, n, i+1, &seenOpenMask, &eqCnt, &dotCnt, &pairFlags)
					i += 2
					for i < n && data[i] != '\n' && data[i] != '\r' {
						morphObservePairAt(data, n, i, &seenOpenMask, &eqCnt, &dotCnt, &pairFlags)
						i++
					}
					continue
				}
			}
			sum.BoundMask |= morphASCIIBound[b]
			fam := morphKindFamily[kind]
			sum.AtomFamMask |= 1 << fam
			atomOK := sum.TotalAtoms < morphMaxAtoms
			if atomOK {
				sum.TotalAtoms++
				sum.TotalBounds++
			} else {
				sum.Status |= MorphemeStatusOverflowAtoms | MorphemeStatusPartial
			}

			op := morphASCIIOp[b]
			adv := stepW
			if nextI < n {
				nx, nxW, nxSc, nxFb, nxXf := morphPeekASCIIOrFold(data, n, nextI)
				if nxW > 0 {
					matched2 := true
					switch {
					case b == '=' && nx == '=':
						op = morphOpEq
						adv = stepW + nxW
						if nx2, nx2W, s2, b2, x2 := morphPeekASCIIOrFold(data, n, i+adv); nx2W > 0 && nx2 == '=' {
							adv += nx2W
							sum.ScriptMask |= s2
							sum.BoundMask |= b2
							sum.TransformMask |= x2
						}
					case b == '!' && nx == '=':
						op = morphOpNeq
						adv = stepW + nxW
						if nx2, nx2W, s2, b2, x2 := morphPeekASCIIOrFold(data, n, i+adv); nx2W > 0 && nx2 == '=' {
							adv += nx2W
							sum.ScriptMask |= s2
							sum.BoundMask |= b2
							sum.TransformMask |= x2
						}
					case b == '<' && nx == '>':
						op, adv = morphOpNeq, stepW+nxW
					case b == '<' && nx == '=':
						op, adv = morphOpLte, stepW+nxW
					case b == '>' && nx == '=':
						op, adv = morphOpGte, stepW+nxW
					case b == '<' && nx == '<':
						op, adv = morphOpBitShift, stepW+nxW
					case b == '>' && nx == '>':
						op, adv = morphOpBitShift, stepW+nxW
					case b == '&' && nx == '&':
						op, adv = morphOpLogicAnd, stepW+nxW
					case b == '|' && nx == '|':
						op, adv = morphOpLogicOr, stepW+nxW
					case b == ':' && nx == '=':
						op, adv = morphOpAssign, stepW+nxW
					case b == ':' && nx == ':':
						op, adv = morphOpNamespace, stepW+nxW
					case b == '-' && nx == '>':
						op, adv = morphOpArrow, stepW+nxW
					case b == '=' && nx == '>':
						op, adv = morphOpArrow, stepW+nxW
					default:
						matched2 = false
					}
					if matched2 {
						sum.ScriptMask |= nxSc
						sum.BoundMask |= nxFb
						sum.TransformMask |= nxXf
						for k := stepW; k < adv; k++ {
							morphObservePairAt(data, n, i+k, &seenOpenMask, &eqCnt, &dotCnt, &pairFlags)
						}
					}
				}
			}
			if atomOK && hasRules {
				mp.pushEventGo(&run, morphAtomEvtGo{
					preBound: pendBound,
					tokLen:   morphClampU16(uint32(adv)),
					fam:      fam,
					op:       op,
					ch:       b,
					flags:    morphAtomBaseFlags(tokStart, prevEnd, pendBound, run.atomIdx),
				})
			}
			if b == '<' && adv == stepW && nextI < n && (((data[nextI]|32)-'a' < 26) || data[nextI] == '/') {
				sum.recordComp(view, MorphCompElementStart, 0, MorphTruthUnknown, depth, tokStart, uint32(nextI+1))
			} else if op != morphOpNone {
				if op == morphOpEq && depth == 1 && stack[0].itemKind == mnOperand &&
					stack[0].valKind == mvIdent && stack[0].compKind == 0 && adv == stepW {
					sum.CompMask |= 1 << MorphCompAssignExpr
				}
				prec := morphOpPrec[op]
				if prec > 0 {
					sum.reduceAbove(view, &stack, &depth, prec)
					if op != morphOpLogicNot {
						sum.pushNode(&stack, &depth, morphStackNode{
							start:    tokStart,
							end:      uint32(i + adv),
							itemKind: mnOperator,
							op:       op,
							prec:     prec,
						})
					}
				}
			}
			i += adv
			prevFam = fam
			prevEnd = uint32(i)
			afterValOp = b == ':' || op == morphOpEq || op == morphOpNeq ||
				op == morphOpAssign || op == morphOpColonKV || op == morphOpAdd
			pendBound = 0
		}
	}

	sum.reduceAbove(view, &stack, &depth, 1)
	if eqCnt > 0xffff {
		sum.EqCount = 0xffff
	} else {
		sum.EqCount = uint16(eqCnt)
	}
	if dotCnt > 0xffff {
		sum.DotCount = 0xffff
	} else {
		sum.DotCount = uint16(dotCnt)
	}
	sum.PairFlags = pairFlags
	sum.BoundMask |= MorphBoundEOF
	if sum.Status&(MorphemeStatusOverflowBytes|MorphemeStatusOverflowAtoms|
		MorphemeStatusOverflowComposites|MorphemeStatusOverflowDepth|MorphemeStatusTruncated) == 0 {
		sum.Status |= MorphemeStatusComplete
	}
	if hasRules {
		mp.pushEventGo(&run, morphAtomEvtGo{
			preBound: pendBound | MorphBoundEOF,
			tokLen:   morphClampU16(uint32(origN)),
			fam:      MorphFamEOF,
		})
		sum.finishReactiveHits(view, &run)
	}
}

func scanMorphemeDualProgGo(mp *compiledMorphemeProg, sum *MorphemeSummary, raw, norm []byte, st *StreamStats) {
	*sum = MorphemeSummary{}
	sum.scanTrackGo(mp, raw, 0)
	if !st.HasDecoded || len(norm) == 0 {
		return
	}
	if st.URLEncBytes > 0 {
		sum.TransformMask |= morphXfURLPercent
	}
	if st.QueryPlusDecoded {
		sum.TransformMask |= morphXfFormPlus
	}
	if st.HTMLEntCount > 0 {
		sum.TransformMask |= morphXfHTMLEntity
	}
	if st.HexUniEsc > 0 {
		sum.TransformMask |= morphXfJSONEscape
	}
	rawBounds := sum.BoundMask
	savedAtoms, savedBounds, savedComps, savedFences := sum.TotalAtoms, sum.TotalBounds, sum.TotalComps, sum.FenceCount
	savedEq, savedDot, savedQuotes := sum.EqCount, sum.DotCount, sum.OpenQuotes
	sum.TotalAtoms, sum.TotalBounds, sum.TotalComps, sum.OpenQuotes = 0, 0, 0, 0
	sum.scanTrackGo(mp, norm, 1)
	sum.TotalAtoms = max(sum.TotalAtoms, savedAtoms)
	sum.TotalBounds = max(sum.TotalBounds, savedBounds)
	sum.TotalComps = max(sum.TotalComps, savedComps)
	sum.FenceCount = max(sum.FenceCount, savedFences)
	sum.EqCount = max(sum.EqCount, savedEq)
	sum.DotCount = max(sum.DotCount, savedDot)
	sum.OpenQuotes = max(sum.OpenQuotes, savedQuotes)
	if (sum.BoundMask^rawBounds)&^MorphBoundEOF != 0 {
		sum.BoundMask |= MorphBoundDecodeDelta | MorphBoundEncEscape
	}
}
