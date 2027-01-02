package ragel

import (
	"errors"
	"fmt"
	"math/bits"
	"regexp/syntax"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/yaklang/minirehs"
)

const maxGlushkovPos = 512

type slotDelta struct {
	slot  SlotID
	delta int32
}

type guardSpec struct {
	kind     guardKind
	argByte  byte
	argReg   RegID
	argLimit int32
	argMask  [4]uint64
}

// patBinding represents one logical trigger action bound to a physical pattern in a sub-machine.
// Multiple bindings can attach to the same pattern (e.g. a Chain step and a Guarded Action rule)
// so ActionCtx.Veto() suppresses only the binding that called Veto().
type patBinding struct {
	edge         bool
	edgeAdvOnly  bool
	guards       []guardSpec
	actions      []ActionFunc
	flags        []FlagID
	slots        []slotDelta
	gOp          gateOp
	gFlag        ContextFlag
	primaryCat   uint8 // 0 = none, else CategoryID + 1
	captureEnd   uint8 // destination register + 1, zero for an ordinary binding
	captureCount uint8 // count register + 1 for multi-slot capture, zero for single-slot
	captureCap   uint8 // max slots (1..16) when captureCount != 0
	restartDFA   uint8 // target DFA + 1, zero for an ordinary binding
	flagTest     bool  // sole action created by RuleFlagIf
	flagTestID   FlagID
	flagTestFn   func(data []byte, start, end int) bool

	entryStart   uint32
	entryEnd     uint32
	advanceStart uint32
	advanceEnd   uint32
}

// orderCheckpointBindings keeps the existing compact unguarded path.
// Only shared patterns with a conditional advance need extra scheduling.
// Run gates first, advance in descending step order, then enter chains.
// Standalone actions retain their registration order.
func orderCheckpointBindings(binds []patBinding, table []advanceEdge) []patBinding {
	if len(binds) < 2 {
		return binds
	}
	needsOrder := false
	for i := range binds {
		b := &binds[i]
		if (b.gOp != gateNone && i > 0) || (b.advanceEnd > b.advanceStart && (len(b.guards) != 0 || len(b.actions) != 0)) {
			needsOrder = true
			break
		}
	}
	if !needsOrder {
		return binds
	}
	// The default binding can route one physical match to many chains.
	// Split only its transitions, never its category, flag or slot effects.
	first := binds[0]
	if len(first.guards) == 0 && len(first.actions) == 0 {
		// A gate sharing this literal must run ahead of every step.
		binds[0].advanceStart, binds[0].advanceEnd = 0, 0
		if first.gOp != gateNone && first.entryStart != first.entryEnd {
			binds[0].entryStart, binds[0].entryEnd = 0, 0
			binds = append(binds, patBinding{entryStart: first.entryStart, entryEnd: first.entryEnd})
		}
		for i := first.advanceStart; i < first.advanceEnd; i++ {
			binds = append(binds, patBinding{advanceStart: i, advanceEnd: i + 1})
		}
	}
	order := func(b *patBinding) int {
		switch {
		case b.gOp != gateNone:
			return 32
		case b.advanceStart != b.advanceEnd:
			return int(table[b.advanceStart].stepIdx)
		case b.entryStart != b.entryEnd:
			return 0
		default:
			return -1
		}
	}
	sort.SliceStable(binds, func(i, j int) bool { return order(&binds[i]) > order(&binds[j]) })
	return binds
}

// acOutEntry describes a leaf match, a TrimSuffixFlag match, or a dormant Glushkov prefix wake-up stored in acDFA.outFlat.
type acOutEntry struct {
	scopedOnly, lineOnly bool
	eofOnly              bool
	viewOnly, viewFork   bool
	isGlushkov           bool
	isTrimSuffix         bool
	caseExact            bool
	hasPreClass          bool
	instantAccept        bool
	hasCondAccept        bool
	canContinue          bool
	leadZW               uint8
	nword                uint8
	suffixBit            uint8
	litLen               uint16
	targetIdx            uint16 // local pattern idx if !isGlushkov; glushkov idx if isGlushkov
	rawBytes             []byte // non-nil iff caseExact
	preClass             [4]uint64
	initWords            [8]uint64
}

// acDFA is a flat, case-folded, alphabet-compressed Aho-Corasick DFA.
// Upper bit of each transition entry (0x8000 for 16-bit, 0x80000000 for 32-bit)
// signals that outStart[nextState] < outEnd[nextState] has at least one match/trigger.
type acDFA struct {
	endings   []endingBinding
	final     []uint64
	viewBits  []uint64
	variants  []*variantOutput
	scopes    []*scopeSymbols
	envelopes [][]uint16
	alphaMap  [256]uint8
	stride    int
	numStates int
	use32     bool
	trans16   []uint16
	trans32   []uint32
	outStart  []uint32
	outEnd    []uint32
	outFlat   []acOutEntry
}

type trieOutEntry struct {
	enterDFA   uint8
	skipSub    uint8
	afterBreak bool
	exactTrim  bool
	exactBit   uint8
	hasFlag    bool
	trackMask  uint8
	flag       FlagID
	maxLen     int32
	fn         ActionFunc
	litLen     uint16
}

// pureTrieDFA is a deterministic compressed anchored trie DFA (0 = root, DeadDFAState = sink).
// Bit 31 (0x80000000) in trans marks accepting destinations; DeadDFAState (0x0000ffff) has bit 31 == 0.
type pureTrieDFA struct {
	afterBreakOnly bool
	enabled        bool
	trackMask      uint8
	soiTrackMask   uint8
	alphaMap       [256]uint8
	alphaShift     uint8
	numStates      int
	trans          []uint32
	outStart       []uint32
	outEnd         []uint32
	outFlat        []trieOutEntry
}

type compiledDFAEffect struct {
	op  dfaEffectOp
	id  uint16
	val int32
	fn  ActionFunc
}

type dfaTransWithEff struct {
	nextState uint16
	effStart  uint32
	effEnd    uint32
}

type compiledParallelDFA struct {
	id         DFAID
	name       string
	autoStart  bool
	numStates  int
	alphaMap   [256]uint8
	alphaShift uint8
	trans      []uint32
	effTable   []dfaTransWithEff
	effects    []compiledDFAEffect
	eofStart   []uint32
	eofEnd     []uint32
}

type compiledProductDFA struct {
	compIDs          []DFAID
	numStates        int
	deadState        uint16
	killable         bool
	killAllMask      [4]uint64
	noEffectPrunable bool
	entryMask        [4]uint64
	effectMask       [4]uint64
	alphaMap         [256]uint8
	alphaShift       uint8
	trans            []uint32
	effTable         []dfaTransWithEff
	effects          []compiledDFAEffect
	stateTuple       []DFAState
	eofStart         []uint32
	eofEnd           []uint32
	hasEOF           bool
}

type glushkovZW struct {
	reqMask uint8
	bits    [8]uint64
}

// glushkovProg is a compiled byte-level UTF-8 Glushkov NFA (<= 512 byte positions).
type glushkovProg struct {
	localPat uint16
	npos     int
	nword    int
	single   bool
	hasZW    bool

	// Dense reach table indexed as reachFlat[byteVal*nword + w], or reach1[byteVal] when single==true.
	reach1    [256]uint64
	reachFlat []uint64

	// Unconditional (hasZW == false) sets and LimEx decomposition for single-word fast path.
	first1       uint64
	lastAny1     uint64
	follow1      []uint64
	chainTarget1 uint64
	excMask1     uint64
	excFollow1   []uint64

	first    [8]uint64
	lastAny  [8]uint64
	follow   [][8]uint64
	chainTgt [8]uint64
	excMask  [8]uint64
	excFlw   [][8]uint64

	// Optional zero-width guard transitions (only when hasZW == true).
	condFirst  []glushkovZW
	condFollow [][]glushkovZW
	condAccept []glushkovZW

	// Trigger wiring: if acTriggered==false, dormant starter bits in compiledMachine.starterStarters[b] wake this NFA.
	acTriggered bool
	runePrefix  *runePrefix
}

type starterTrigger struct {
	gIdx       uint16
	initBits   [8]uint64
	hasZW      bool
	canAccept1 bool
	nextValid  [4]uint64
}

// A pair is possible iff the two byte classes intersect, except that
// rows beyond the seventh share the last bit. In that case the filter
// is conservative: each live trigger still checks its exact nextValid
// before starting a runner. An accepting one-byte trigger permits any
// following byte, including NUL. EOF uses starterAccept1Mask separately.
type pairFilter struct {
	first, second [256]byte
}

// A begin-text assertion is relative to the track, not to a new
// invocation of the native loop. Keep these starts out of the eight
// shared pair classes. Begin-line and mixed alternatives still need
// the normal per-byte filter.
func (gp *glushkovProg) textStartOnly() bool {
	if len(gp.condFirst) == 0 || gp.first != [8]uint64{} {
		return false
	}
	for _, edge := range gp.condFirst {
		if edge.reqMask&zwBeginText == 0 {
			return false
		}
	}
	return true
}

func (cm *compiledMachine) compileStarterPairs() {
	var rows [8][4]uint64
	var count int
	for b, triggers := range cm.starters {
		var row [4]uint64
		for i := range triggers {
			t := &triggers[i]
			if t.hasZW && cm.glushkovs[t.gIdx].textStartOnly() {
				cm.soiStarters[b] = true
				continue
			}
			if t.canAccept1 {
				for j := range row {
					row[j] = ^uint64(0)
				}
				break
			}
			for j := range row {
				row[j] |= t.nextValid[j]
			}
		}
		if row == [4]uint64{} {
			continue
		}
		k := 0
		for k < count && rows[k] != row {
			k++
		}
		if k == len(rows) {
			k--
			for j := range row {
				rows[k][j] |= row[j]
			}
		} else if k == count {
			rows[k] = row
			count++
		}
		cm.starterPairs.first[b] = 1 << k
	}
	for k, row := range rows[:count] {
		for b := range cm.starterPairs.second {
			if row[b>>6]&(uint64(1)<<(b&63)) != 0 {
				cm.starterPairs.second[b] |= 1 << k
			}
		}
	}
	cm.starterProbes, cm.starterRoots, cm.starterLimits = starterProbes(cm)
	cm.starterShared, cm.starterUnion = unionStarterProbes(cm, cm.starterProbes, cm.starterRoots)
}

// Probe rows never commit a match. A dead path is the only reason
// to suppress a starter. Any accepting path or exhausted budget sends
// the byte through the normal dispatcher.
const (
	probeFallback       = 1
	probeFirst          = 2
	probeMaxRows        = 256 - probeFirst // one byte per transition, <64 KiB per program
	probeRowsPerPattern = 16
	probeExtended       = 40 // rows and bytes of lookahead for low-overlap paths
)

func (gp *glushkovProg) probeReach(b int) []uint64 {
	if gp.single {
		return gp.reach1[b : b+1]
	}
	return gp.reachFlat[b*gp.nword:][:gp.nword]
}

// Compute the union of the successors of every matching position.
// This is valid only for expressions without zero-width assertions.
func (gp *glushkovProg) probeNext(state *[8]uint64, b int) (next [8]uint64, accept bool) {
	for w, reach := range gp.probeReach(b) {
		live := state[w] & reach
		if live&gp.lastAny[w] != 0 {
			return next, true
		}
		for ; live != 0; live &= live - 1 {
			pos := 64*w + bits.TrailingZeros64(live)
			orBits(&next, &gp.follow[pos], gp.nword)
		}
	}
	return next, false
}

func (gp *glushkovProg) boundedRestarts() bool {
	var starts [8]uint64
	for b := 0; b < 256; b++ {
		reach := gp.probeReach(b)
		for w, r := range reach {
			if gp.first[w]&r != 0 {
				for i, m := range reach {
					starts[i] |= m
				}
				break
			}
		}
	}
	count, last := 0, -1
	for w, m := range starts {
		if m != 0 {
			count += bits.OnesCount64(m)
			last = 64*w + bits.Len64(m) - 1
		}
	}
	if count > maxSameRunners {
		return false
	}
	for i, row := range gp.follow {
		for w, m := range row {
			if 64*w > min(i, last) {
				break
			}
			if m != 0 && 64*w+bits.TrailingZeros64(m) <= min(i, last) {
				return false
			}
		}
	}
	return true
}

func starterProbes(cm *compiledMachine) (rows [][256]byte, roots, limits []byte) {
	roots = make([]byte, len(cm.glushkovs))
	limits = make([]byte, len(cm.glushkovs))
	for gi := range cm.glushkovs {
		gp := &cm.glushkovs[gi]
		if gp.acTriggered || gp.hasZW || len(rows) >= probeMaxRows {
			continue
		}
		base := len(rows)
		budget := probeRowsPerPattern
		if gp.boundedRestarts() {
			budget = probeExtended
		}
		limits[gi] = byte(budget)
		roots[gi] = byte(base + probeFirst)
		states := [][8]uint64{gp.first}
		index := map[[8]uint64]byte{gp.first: roots[gi]}
		for j := 0; j < len(states); j++ {
			var row [256]byte
			for b := range row {
				next, accept := gp.probeNext(&states[j], b)
				switch {
				case accept:
					row[b] = probeFallback
				case next == [8]uint64{}:
					continue
				case index[next] != 0:
					row[b] = index[next]
				case b >= 128 && budget == probeExtended:
					row[b] = probeFallback
				case len(states) >= budget || base+len(states) >= probeMaxRows:
					row[b] = probeFallback
				default:
					row[b] = byte(base + len(states) + probeFirst)
					index[next] = row[b]
					states = append(states, next)
				}
			}
			rows = append(rows, row)
		}
	}
	return rows, roots, limits
}

func unionStarterProbes(cm *compiledMachine, probes [][256]byte, roots []byte) ([][256]byte, [256]byte) {
	type subset [4]uint64
	var front [256]byte
	var rows [][256]byte
	var queue []subset
	add := func(part subset) byte {
		if len(rows) >= probeMaxRows {
			return probeFallback
		}
		id := byte(len(rows) + probeFirst)
		rows = append(rows, [256]byte{})
		queue = append(queue, part)
		return id
	}
	index := make(map[subset]byte)
	edge := func(next subset) byte {
		next[0] &^= 1
		if next == (subset{}) {
			return 0
		}
		if next[0]&(1<<probeFallback) != 0 {
			return probeFallback
		}
		if id := index[next]; id != 0 {
			return id
		}
		id := add(next)
		if id >= probeFirst {
			index[next] = id
		}
		return id
	}
leads:
	for b, starters := range cm.starters {
		front[b] = probeFallback
		if len(starters) == 0 || cm.starterPairs.first[b] == 0 || len(probes) == 0 || len(queue) >= probeMaxRows {
			continue
		}
		var byByte [256]subset
		for i := range starters {
			t := &starters[i]
			if t.canAccept1 {
				continue leads
			}
			id := byte(probeFallback)
			if root := roots[t.gIdx]; root >= probeFirst {
				id = probes[root-probeFirst][b]
			}
			for c := range byByte {
				if t.nextValid[c>>6]&(uint64(1)<<(c&63)) == 0 {
					continue
				}
				s := id
				if s >= probeFirst {
					s = probes[s-probeFirst][c]
				}
				byByte[c][s>>6] |= uint64(1) << (s & 63)
			}
		}
		front[b] = add(subset{})
		var row [256]byte
		for c, next := range byByte {
			row[c] = edge(next)
		}
		rows[front[b]-probeFirst] = row
	}
	for r := 0; r < len(queue); r++ {
		if queue[r] == (subset{}) {
			continue
		}
		var row [256]byte
		for b := range row {
			var next subset
			for i, word := range queue[r] {
				for ; word != 0; word &= word - 1 {
					s := probes[i*64+bits.TrailingZeros64(word)-probeFirst][b]
					next[s>>6] |= uint64(1) << (s & 63)
				}
			}
			row[b] = edge(next)
		}
		rows[r] = row
	}
	return rows, front
}

type compiledMachine struct {
	id        MachineID
	name      string
	onAnyByte ActionFunc
	onEOF     ActionFunc

	ac                 acDFA
	rawSOITrie         pureTrieDFA
	trimSOITrie        pureTrieDFA
	solStrictTrie      pureTrieDFA
	solIndentTrie      pureTrieDFA
	exactFlagMap       []FlagID
	suffixFlagMap      []FlagID
	hasTrimSuffixes    bool
	glushkovs          []glushkovProg
	starterMask        [4]uint64
	starterAccept1Mask [4]uint64
	starterPairs       pairFilter
	soiStarters        [256]bool
	starters           [256][]starterTrigger
	starterUnion       [256]byte
	starterProbes      [][256]byte
	starterShared      [][256]byte
	starterRoots       []byte
	starterLimits      []byte
	localPatBinds      [][]patBinding       // indexed by machine-local pattern index
	localPatGlobal     []minirehs.PatternID // maps local pat idx -> global PatternID
}

// ==================== Byte-AST -> Glushkov NFA Compiler ====================

const (
	zwBeginLine uint8 = 1 << 0
	zwEndLine   uint8 = 1 << 1
	zwBeginText uint8 = 1 << 2
	zwEndText   uint8 = 1 << 3
	zwWordBound uint8 = 1 << 4
	zwNoWordBnd uint8 = 1 << 5
)

type gbOp uint8

const (
	gbEmpty gbOp = iota
	gbByteClass
	gbConcat
	gbAlt
	gbStar
	gbPlus
	gbQuest
)

type gbNode struct {
	op         gbOp
	zw         uint8
	bset       [4]uint64
	pos        int
	subs       []*gbNode
	runePrefix *runePrefix
}

func (n *gbNode) setByte(b byte) {
	n.bset[b>>6] |= uint64(1) << (b & 63)
}

func (n *gbNode) setByteRange(lo, hi byte) {
	for b := int(lo); b <= int(hi); b++ {
		n.bset[b>>6] |= uint64(1) << (b & 63)
	}
}

type byteRangeSeg struct {
	lo, hi byte
}

type utf8Box [4]byteRangeSeg

func emitUTF8Aligned(lo, hi []byte, k int, out *[][4]byteRangeSeg) {
	// lo and hi have length k (2..4) and identical prefix on bytes where lo[idx]==hi[idx],
	// except recursive split handles general prefixes cleanly.
	var box [4]byteRangeSeg
	allSamePrefix := true
	diffIdx := k
	for idx := 0; idx < k; idx++ {
		if lo[idx] != hi[idx] {
			allSamePrefix = false
			diffIdx = idx
			break
		}
		box[idx] = byteRangeSeg{lo[idx], lo[idx]}
	}
	if allSamePrefix {
		*out = append(*out, box)
		return
	}
	if diffIdx == k-1 {
		box[k-1] = byteRangeSeg{lo[k-1], hi[k-1]}
		*out = append(*out, box)
		return
	}
	// If remaining tail spans full [0x80..0xBF], emit single merged box!
	fullTailLo := true
	fullTailHi := true
	for idx := diffIdx + 1; idx < k; idx++ {
		if lo[idx] != 0x80 {
			fullTailLo = false
		}
		if hi[idx] != 0xBF {
			fullTailHi = false
		}
	}
	if fullTailLo && fullTailHi {
		box[diffIdx] = byteRangeSeg{lo[diffIdx], hi[diffIdx]}
		for idx := diffIdx + 1; idx < k; idx++ {
			box[idx] = byteRangeSeg{0x80, 0xBF}
		}
		*out = append(*out, box)
		return
	}

	// Recursively align lo -> first full boundary, middle full blocks, and hi tail!
	// 1. Align next byte slice: take lo[diffIdx] fixed from lo[diffIdx+1..] to 0xBF..0xBF
	var tmpHi [4]byte
	copy(tmpHi[:], lo[:k])
	for idx := diffIdx + 1; idx < k; idx++ {
		tmpHi[idx] = 0xBF
	}
	if !fullTailLo {
		emitUTF8Aligned(lo, tmpHi[:k], k, out)
		loNext := byte(lo[diffIdx] + 1)
		if loNext <= hi[diffIdx] {
			var newLo [4]byte
			copy(newLo[:], lo[:diffIdx])
			newLo[diffIdx] = loNext
			for idx := diffIdx + 1; idx < k; idx++ {
				newLo[idx] = 0x80
			}
			emitUTF8Aligned(newLo[:k], hi, k, out)
		}
		return
	}
	// Here lo tail is all 0x80, so hi tail isn't all 0xBF:
	// First emit middle [lo[diffIdx] .. hi[diffIdx]-1] if hi[diffIdx] > lo[diffIdx]
	if hi[diffIdx] > lo[diffIdx] {
		box[diffIdx] = byteRangeSeg{lo[diffIdx], hi[diffIdx] - 1}
		for idx := diffIdx + 1; idx < k; idx++ {
			box[idx] = byteRangeSeg{0x80, 0xBF}
		}
		*out = append(*out, box)
	}
	var tailLo [4]byte
	copy(tailLo[:], hi[:diffIdx+1])
	for idx := diffIdx + 1; idx < k; idx++ {
		tailLo[idx] = 0x80
	}
	emitUTF8Aligned(tailLo[:k], hi, k, out)
}

func appendUTF8BoxesForRuneRange(lo, hi rune, asciiMask *[4]uint64, multiBoxes *[]utf8Box, multiLens *[]int) {
	if lo < 0 {
		lo = 0
	}
	if hi > utf8.MaxRune {
		hi = utf8.MaxRune
	}
	if lo > hi {
		return
	}
	// 1-byte ASCII
	if lo < 0x80 {
		aHi := hi
		if aHi > 0x7F {
			aHi = 0x7F
		}
		for r := lo; r <= aHi; r++ {
			b := byte(r)
			asciiMask[b>>6] |= uint64(1) << (b & 63)
		}
		lo = 0x80
	}
	if lo > hi {
		return
	}
	bounds := [][2]rune{
		{0x80, 0x7FF},
		{0x800, 0xD7FF},
		// Surrogates skipped; RE2 UTF-8 doesn't decode valid UTF-8 surrogates
		{0xE000, 0xFFFF},
		{0x10000, 0x10FFFF},
	}
	var loBuf, hiBuf [4]byte
	var rawBoxes [][4]byteRangeSeg
	for _, bnd := range bounds {
		sLo, sHi := lo, hi
		if sLo < bnd[0] {
			sLo = bnd[0]
		}
		if sHi > bnd[1] {
			sHi = bnd[1]
		}
		if sLo > sHi {
			continue
		}
		k := utf8.EncodeRune(loBuf[:], sLo)
		_ = utf8.EncodeRune(hiBuf[:], sHi)
		rawBoxes = rawBoxes[:0]
		emitUTF8Aligned(loBuf[:k], hiBuf[:k], k, &rawBoxes)
		for _, bx := range rawBoxes {
			*multiBoxes = append(*multiBoxes, utf8Box(bx))
			*multiLens = append(*multiLens, k)
		}
	}
}

func buildCharClassGBNode(pairs []rune, fold bool) *gbNode {
	var asciiMask [4]uint64
	var boxes []utf8Box
	var boxLens []int
	for i := 0; i+1 < len(pairs); i += 2 {
		lo, hi := pairs[i], pairs[i+1]
		if !fold {
			appendUTF8BoxesForRuneRange(lo, hi, &asciiMask, &boxes, &boxLens)
			continue
		}
		// Fold ASCII portion fast; fold non-ASCII via unicode.SimpleFold
		if hi <= 0x7F {
			appendUTF8BoxesForRuneRange(lo, hi, &asciiMask, &boxes, &boxLens)
			// Fold A-Z <-> a-z
			for r := lo; r <= hi; r++ {
				if r >= 'A' && r <= 'Z' {
					b := byte(r + ('a' - 'A'))
					asciiMask[b>>6] |= uint64(1) << (b & 63)
				} else if r >= 'a' && r <= 'z' {
					b := byte(r - ('a' - 'A'))
					asciiMask[b>>6] |= uint64(1) << (b & 63)
				}
			}
			continue
		}
		// Large Unicode class: expand range directly and fold ASCII + small ranges
		appendUTF8BoxesForRuneRange(lo, hi, &asciiMask, &boxes, &boxLens)
		if hi-lo <= 512 {
			for r := lo; r <= hi; r++ {
				for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
					// regexp/syntax supplies sorted disjoint [lo,hi] pairs.
					// A boundary or an insertion point between lo and hi is
					// already covered. Expanding it again can turn a small
					// class into hundreds of redundant UTF-8 positions.
					if at, exact := slices.BinarySearch(pairs, f); exact || at&1 != 0 {
						continue
					}
					appendUTF8BoxesForRuneRange(f, f, &asciiMask, &boxes, &boxLens)
				}
			}
		}
	}

	var alts []*gbNode
	if asciiMask[0]|asciiMask[1]|asciiMask[2]|asciiMask[3] != 0 {
		alts = append(alts, &gbNode{op: gbByteClass, bset: asciiMask})
	}
	for idx, bx := range boxes {
		k := boxLens[idx]
		seq := make([]*gbNode, k)
		for p := 0; p < k; p++ {
			nd := &gbNode{op: gbByteClass}
			nd.setByteRange(bx[p].lo, bx[p].hi)
			seq[p] = nd
		}
		alts = append(alts, &gbNode{op: gbConcat, subs: seq})
	}
	if len(alts) == 0 {
		return &gbNode{op: gbEmpty}
	}
	if len(alts) == 1 {
		return alts[0]
	}
	node := &gbNode{op: gbAlt, subs: alts}
	// Keep the compiler's exact UTF-8 expansion available as a bounded
	// lookbehind. The ASCII alternative already fits in one class mask.
	if len(boxes) > 0 && len(boxes) <= 32 && alts[0].op == gbByteClass {
		node.runePrefix = &runePrefix{boxes: boxes, widths: boxLens}
	}
	return node
}

func foldASCIIOrUnicodeRuneNode(r rune, fold bool) *gbNode {
	if r <= 0x7F {
		nd := &gbNode{op: gbByteClass}
		b := byte(r)
		nd.setByte(b)
		if fold {
			if b >= 'A' && b <= 'Z' {
				nd.setByte(b + ('a' - 'A'))
			} else if b >= 'a' && b <= 'z' {
				nd.setByte(b - ('a' - 'A'))
			}
		}
		return nd
	}
	var alts []*gbNode
	emitRune := func(x rune) {
		var buf [4]byte
		k := utf8.EncodeRune(buf[:], x)
		seq := make([]*gbNode, k)
		for i := 0; i < k; i++ {
			c := &gbNode{op: gbByteClass}
			c.setByte(buf[i])
			seq[i] = c
		}
		if k == 1 {
			alts = append(alts, seq[0])
		} else {
			alts = append(alts, &gbNode{op: gbConcat, subs: seq})
		}
	}
	emitRune(r)
	if fold {
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			emitRune(f)
		}
	}
	if len(alts) == 1 {
		return alts[0]
	}
	return &gbNode{op: gbAlt, subs: alts}
}

func syntaxToGB(re *syntax.Regexp) (*gbNode, bool) {
	if re == nil {
		return &gbNode{op: gbEmpty}, true
	}
	fold := (re.Flags & syntax.FoldCase) != 0
	switch re.Op {
	case syntax.OpNoMatch:
		return nil, false
	case syntax.OpEmptyMatch:
		return &gbNode{op: gbEmpty}, true
	case syntax.OpLiteral:
		if len(re.Rune) == 0 {
			return &gbNode{op: gbEmpty}, true
		}
		seq := make([]*gbNode, 0, len(re.Rune))
		for _, r := range re.Rune {
			nd := foldASCIIOrUnicodeRuneNode(r, fold)
			if nd.op == gbConcat {
				seq = append(seq, nd.subs...)
			} else {
				seq = append(seq, nd)
			}
		}
		if len(seq) == 1 {
			return seq[0], true
		}
		return &gbNode{op: gbConcat, subs: seq}, true
	case syntax.OpCharClass:
		return buildCharClassGBNode(re.Rune, fold), true
	case syntax.OpAnyCharNotNL:
		return buildCharClassGBNode([]rune{0, '\n' - 1, '\n' + 1, utf8.MaxRune}, false), true
	case syntax.OpAnyChar:
		return buildCharClassGBNode([]rune{0, utf8.MaxRune}, false), true
	case syntax.OpBeginLine:
		return &gbNode{op: gbEmpty, zw: zwBeginLine}, true
	case syntax.OpEndLine:
		return &gbNode{op: gbEmpty, zw: zwEndLine}, true
	case syntax.OpBeginText:
		return &gbNode{op: gbEmpty, zw: zwBeginText}, true
	case syntax.OpEndText:
		return &gbNode{op: gbEmpty, zw: zwEndText}, true
	case syntax.OpWordBoundary:
		return &gbNode{op: gbEmpty, zw: zwWordBound}, true
	case syntax.OpNoWordBoundary:
		return &gbNode{op: gbEmpty, zw: zwNoWordBnd}, true
	case syntax.OpCapture:
		if len(re.Sub) == 0 {
			return &gbNode{op: gbEmpty}, true
		}
		return syntaxToGB(re.Sub[0])
	case syntax.OpConcat:
		seq := make([]*gbNode, 0, len(re.Sub))
		for _, sub := range re.Sub {
			g, ok := syntaxToGB(sub)
			if !ok {
				return nil, false
			}
			if g.op == gbEmpty && g.zw == 0 {
				continue
			}
			if g.op == gbConcat {
				seq = append(seq, g.subs...)
			} else {
				seq = append(seq, g)
			}
		}
		if len(seq) == 0 {
			return &gbNode{op: gbEmpty}, true
		}
		if len(seq) == 1 {
			return seq[0], true
		}
		return &gbNode{op: gbConcat, subs: seq}, true
	case syntax.OpAlternate:
		alts := make([]*gbNode, 0, len(re.Sub))
		for _, sub := range re.Sub {
			g, ok := syntaxToGB(sub)
			if !ok {
				return nil, false
			}
			alts = append(alts, g)
		}
		if len(alts) == 1 {
			return alts[0], true
		}
		return &gbNode{op: gbAlt, subs: alts}, true
	case syntax.OpStar:
		sub, ok := syntaxToGB(re.Sub[0])
		if !ok {
			return nil, false
		}
		return &gbNode{op: gbStar, subs: []*gbNode{sub}}, true
	case syntax.OpPlus:
		sub, ok := syntaxToGB(re.Sub[0])
		if !ok {
			return nil, false
		}
		return &gbNode{op: gbPlus, subs: []*gbNode{sub}}, true
	case syntax.OpQuest:
		sub, ok := syntaxToGB(re.Sub[0])
		if !ok {
			return nil, false
		}
		return &gbNode{op: gbQuest, subs: []*gbNode{sub}}, true
	case syntax.OpRepeat:
		if re.Min > 128 || re.Max > 128 {
			return nil, false
		}
		var parts []*gbNode
		for k := 0; k < re.Min; k++ {
			g, ok := syntaxToGB(re.Sub[0])
			if !ok {
				return nil, false
			}
			parts = append(parts, g)
		}
		if re.Max < 0 {
			g, ok := syntaxToGB(re.Sub[0])
			if !ok {
				return nil, false
			}
			parts = append(parts, &gbNode{op: gbStar, subs: []*gbNode{g}})
		} else {
			for k := re.Min; k < re.Max; k++ {
				g, ok := syntaxToGB(re.Sub[0])
				if !ok {
					return nil, false
				}
				parts = append(parts, &gbNode{op: gbQuest, subs: []*gbNode{g}})
			}
		}
		if len(parts) == 0 {
			return &gbNode{op: gbEmpty}, true
		}
		if len(parts) == 1 {
			return parts[0], true
		}
		return &gbNode{op: gbConcat, subs: parts}, true
	default:
		return nil, false
	}
}

func assignGBPositions(n *gbNode, classes *[][4]uint64, hasZW *bool) {
	if n == nil {
		return
	}
	if n.zw != 0 {
		*hasZW = true
	}
	if n.op == gbByteClass {
		n.pos = len(*classes)
		*classes = append(*classes, n.bset)
		return
	}
	for _, s := range n.subs {
		assignGBPositions(s, classes, hasZW)
	}
}

type glushkovEval struct {
	nullable bool
	first    [8]uint64
	last     [8]uint64
}

func orBits(dst, src *[8]uint64, nw int) {
	for w := 0; w < nw; w++ {
		dst[w] |= src[w]
	}
}

func computeGlushkovFast(n *gbNode, nw int, follow [][8]uint64) glushkovEval {
	var res glushkovEval
	switch n.op {
	case gbEmpty:
		res.nullable = true
	case gbByteClass:
		res.nullable = false
		res.first[n.pos>>6] |= uint64(1) << (n.pos & 63)
		res.last = res.first
	case gbQuest:
		sub := computeGlushkovFast(n.subs[0], nw, follow)
		res.nullable = true
		res.first = sub.first
		res.last = sub.last
	case gbStar:
		sub := computeGlushkovFast(n.subs[0], nw, follow)
		res.nullable = true
		res.first = sub.first
		res.last = sub.last
		for w := 0; w < nw; w++ {
			mask := sub.last[w]
			for mask != 0 {
				bit := bits.TrailingZeros64(mask)
				mask &= mask - 1
				p := w*64 + bit
				orBits(&follow[p], &sub.first, nw)
			}
		}
	case gbPlus:
		sub := computeGlushkovFast(n.subs[0], nw, follow)
		res.nullable = sub.nullable
		res.first = sub.first
		res.last = sub.last
		for w := 0; w < nw; w++ {
			mask := sub.last[w]
			for mask != 0 {
				bit := bits.TrailingZeros64(mask)
				mask &= mask - 1
				p := w*64 + bit
				orBits(&follow[p], &sub.first, nw)
			}
		}
	case gbAlt:
		for _, s := range n.subs {
			ev := computeGlushkovFast(s, nw, follow)
			if ev.nullable {
				res.nullable = true
			}
			orBits(&res.first, &ev.first, nw)
			orBits(&res.last, &ev.last, nw)
		}
	case gbConcat:
		allNull := true
		for _, s := range n.subs {
			ev := computeGlushkovFast(s, nw, follow)
			if allNull {
				orBits(&res.first, &ev.first, nw)
			}
			// Connect current last -> ev.first
			for w := 0; w < nw; w++ {
				mask := res.last[w]
				for mask != 0 {
					bit := bits.TrailingZeros64(mask)
					mask &= mask - 1
					p := w*64 + bit
					orBits(&follow[p], &ev.first, nw)
				}
			}
			if ev.nullable {
				orBits(&res.last, &ev.last, nw)
			} else {
				res.last = ev.last
				allNull = false
			}
		}
		res.nullable = allNull
	}
	return res
}

// Guarded (zero-width assert) Glushkov computation:
type zwBitsEntry struct {
	req  uint8
	bits [8]uint64
}

type glushkovZWEval struct {
	nullSet []uint8 // slice of reqMasks that allow empty match
	first   []zwBitsEntry
	last    []zwBitsEntry
}

func mergeZWEntry(list []zwBitsEntry, req uint8, bits [8]uint64, nw int) []zwBitsEntry {
	for idx := range list {
		if list[idx].req == req {
			orBits(&list[idx].bits, &bits, nw)
			return list
		}
	}
	var cp [8]uint64
	copy(cp[:nw], bits[:nw])
	return append(list, zwBitsEntry{req: req, bits: cp})
}

func mergeZWPos(list []zwBitsEntry, req uint8, pos int, nw int) []zwBitsEntry {
	for idx := range list {
		if list[idx].req == req {
			list[idx].bits[pos>>6] |= uint64(1) << (pos & 63)
			return list
		}
	}
	var cp [8]uint64
	cp[pos>>6] = uint64(1) << (pos & 63)
	return append(list, zwBitsEntry{req: req, bits: cp})
}

func mergeZWNull(list []uint8, req uint8) []uint8 {
	for _, r := range list {
		if r == req {
			return list
		}
	}
	return append(list, req)
}

func computeGlushkovZW(n *gbNode, nw int, follow [][8]uint64, condFollow [][]glushkovZW) glushkovZWEval {
	var res glushkovZWEval
	switch n.op {
	case gbEmpty:
		res.nullSet = []uint8{n.zw}
	case gbByteClass:
		res.first = mergeZWPos(nil, 0, n.pos, nw)
		res.last = mergeZWPos(nil, 0, n.pos, nw)
	case gbQuest:
		sub := computeGlushkovZW(n.subs[0], nw, follow, condFollow)
		res.nullSet = mergeZWNull(sub.nullSet, 0)
		res.first = sub.first
		res.last = sub.last
	case gbStar, gbPlus:
		sub := computeGlushkovZW(n.subs[0], nw, follow, condFollow)
		if n.op == gbStar {
			res.nullSet = mergeZWNull(sub.nullSet, 0)
		} else {
			res.nullSet = sub.nullSet
		}
		res.first = sub.first
		res.last = sub.last
		for _, le := range sub.last {
			for w := 0; w < nw; w++ {
				mask := le.bits[w]
				for mask != 0 {
					bit := bits.TrailingZeros64(mask)
					mask &= mask - 1
					p := w*64 + bit
					for _, fe := range sub.first {
						req := le.req | fe.req
						if req == 0 {
							orBits(&follow[p], &fe.bits, nw)
						} else {
							condFollow[p] = addCondEdge(condFollow[p], req, fe.bits, nw)
						}
					}
				}
			}
		}
	case gbAlt:
		for _, s := range n.subs {
			ev := computeGlushkovZW(s, nw, follow, condFollow)
			for _, rn := range ev.nullSet {
				res.nullSet = mergeZWNull(res.nullSet, rn)
			}
			for _, fe := range ev.first {
				res.first = mergeZWEntry(res.first, fe.req, fe.bits, nw)
			}
			for _, le := range ev.last {
				res.last = mergeZWEntry(res.last, le.req, le.bits, nw)
			}
		}
	case gbConcat:
		curNull := []uint8{0}
		for _, s := range n.subs {
			ev := computeGlushkovZW(s, nw, follow, condFollow)
			if len(curNull) > 0 {
				for _, rPre := range curNull {
					for _, fe := range ev.first {
						res.first = mergeZWEntry(res.first, rPre|fe.req, fe.bits, nw)
					}
				}
			}
			for _, le := range res.last {
				for w := 0; w < nw; w++ {
					mask := le.bits[w]
					for mask != 0 {
						bit := bits.TrailingZeros64(mask)
						mask &= mask - 1
						p := w*64 + bit
						for _, fe := range ev.first {
							req := le.req | fe.req
							if req == 0 {
								orBits(&follow[p], &fe.bits, nw)
							} else {
								condFollow[p] = addCondEdge(condFollow[p], req, fe.bits, nw)
							}
						}
					}
				}
			}
			// New last: either ev.last OR (if ev nullable) res.last extended by ev.nullSet
			var nextLast []zwBitsEntry
			for _, le := range ev.last {
				nextLast = mergeZWEntry(nextLast, le.req, le.bits, nw)
			}
			if len(ev.nullSet) > 0 {
				for _, prevLE := range res.last {
					for _, rSuff := range ev.nullSet {
						nextLast = mergeZWEntry(nextLast, prevLE.req|rSuff, prevLE.bits, nw)
					}
				}
			}
			res.last = nextLast
			// New curNull = curNull X ev.nullSet
			var nextNull []uint8
			for _, r1 := range curNull {
				for _, r2 := range ev.nullSet {
					nextNull = mergeZWNull(nextNull, r1|r2)
				}
			}
			curNull = nextNull
		}
		res.nullSet = curNull
	}
	return res
}

func addCondEdge(list []glushkovZW, req uint8, bits [8]uint64, nw int) []glushkovZW {
	for i := range list {
		if list[i].reqMask == req {
			orBits(&list[i].bits, &bits, nw)
			return list
		}
	}
	var e glushkovZW
	e.reqMask = req
	copy(e.bits[:nw], bits[:nw])
	return append(list, e)
}

func compileGlushkovPattern(expr string, flags minirehs.Flag, localPat uint16) (glushkovProg, *gbNode, bool) {
	var gp glushkovProg
	pFlags := syntax.Perl
	if flags&minirehs.FlagCaseless != 0 {
		pFlags |= syntax.FoldCase
	}
	re, err := syntax.Parse(expr, pFlags)
	if err != nil {
		return gp, nil, false
	}
	re = re.Simplify()
	root, ok := syntaxToGB(re)
	if !ok {
		return gp, nil, false
	}
	var classes [][4]uint64
	hasZW := false
	assignGBPositions(root, &classes, &hasZW)
	npos := len(classes)
	if npos == 0 || npos > maxGlushkovPos {
		return gp, nil, false
	}
	nw := (npos + 63) / 64
	gp.localPat = localPat
	gp.npos = npos
	gp.nword = nw
	gp.single = nw == 1
	gp.hasZW = hasZW
	gp.follow = make([][8]uint64, npos)

	if gp.single {
		for b := 0; b < 256; b++ {
			var mask uint64
			wIdx := b >> 6
			bit := uint64(1) << (b & 63)
			for p := 0; p < npos; p++ {
				if (classes[p][wIdx] & bit) != 0 {
					mask |= uint64(1) << p
				}
			}
			gp.reach1[b] = mask
		}
	} else {
		gp.reachFlat = make([]uint64, 256*nw)
		for b := 0; b < 256; b++ {
			base := b * nw
			wIdx := b >> 6
			bit := uint64(1) << (b & 63)
			for p := 0; p < npos; p++ {
				if (classes[p][wIdx] & bit) != 0 {
					gp.reachFlat[base+(p>>6)] |= uint64(1) << (p & 63)
				}
			}
		}
	}

	if !hasZW {
		ev := computeGlushkovFast(root, nw, gp.follow)
		if ev.nullable {
			return gp, nil, false // forbid nullable root regexes
		}
		gp.first = ev.first
		gp.lastAny = ev.last
	} else {
		condFlw := make([][]glushkovZW, npos)
		ev := computeGlushkovZW(root, nw, gp.follow, condFlw)
		if len(ev.nullSet) > 0 {
			return gp, nil, false
		}
		gp.condFollow = condFlw
		for _, fe := range ev.first {
			if fe.req == 0 {
				orBits(&gp.first, &fe.bits, nw)
			} else {
				gp.condFirst = addCondEdge(gp.condFirst, fe.req, fe.bits, nw)
			}
		}
		for _, le := range ev.last {
			if le.req == 0 {
				orBits(&gp.lastAny, &le.bits, nw)
			} else {
				gp.condAccept = addCondEdge(gp.condAccept, le.req, le.bits, nw)
			}
		}
	}

	// Precompute Hyperscan-style LimEx chain/exception split for O(1) bit-parallel stepping
	if gp.single {
		gp.first1 = gp.first[0]
		gp.lastAny1 = gp.lastAny[0]
		gp.follow1 = make([]uint64, npos)
		gp.excFollow1 = make([]uint64, npos)
		if gp.hasZW {
			gp.excFlw = make([][8]uint64, npos)
		}
		for p := 0; p < npos; p++ {
			flw := gp.follow[p][0]
			gp.follow1[p] = flw
			var chainBit uint64
			if p+1 < npos {
				chainBit = uint64(1) << (p + 1)
			}
			if (flw & chainBit) != 0 {
				gp.chainTarget1 |= chainBit
				flw &^= chainBit
			}
			if flw != 0 {
				gp.excMask1 |= uint64(1) << p
				gp.excFollow1[p] = flw
				if gp.hasZW {
					gp.excFlw[p][0] = flw
				}
			}
		}
		gp.chainTgt[0] = gp.chainTarget1
		gp.excMask[0] = gp.excMask1
	} else {
		gp.excFlw = make([][8]uint64, npos)
		for p := 0; p < npos; p++ {
			pw, pb := p>>6, p&63
			for w := 0; w < nw; w++ {
				gp.excFlw[p][w] = gp.follow[p][w]
			}
			if p+1 < npos {
				nwW, nwB := (p+1)>>6, (p+1)&63
				cb := uint64(1) << nwB
				if (gp.excFlw[p][nwW] & cb) != 0 {
					gp.chainTgt[nwW] |= cb
					gp.excFlw[p][nwW] &^= cb
				}
			}
			nonZero := false
			for w := 0; w < nw; w++ {
				if gp.excFlw[p][w] != 0 {
					nonZero = true
					break
				}
			}
			if nonZero {
				gp.excMask[pw] |= uint64(1) << pb
			}
		}
	}
	return gp, root, true
}

// ==================== Trigger Extraction & Exact Pure-Literal Check ====================

type litCandidate struct {
	bytes     []byte
	caseExact bool
}

func hasASCIIAlphaBytes(b []byte) bool {
	for _, c := range b {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

// extractPureLiterals returns pure literal byte slices if expr compiles to pure unanchored
// string literals (a single literal or flat alternation of literals).
// unescapeQuoteMetaLiteral decodes a single literal pattern produced by regexp.QuoteMeta
// (including raw non-UTF-8 binary magic sequences such as "\xac\xed\x00\x05") without
// requiring valid UTF-8 for regexp/syntax.Parse. Returns (_, false) if expr contains any
// unescaped regex metacharacter or non-QuoteMeta escape sequence (like \s, \d, \x, \b).
func unescapeQuoteMetaLiteral(expr string) ([]byte, bool) {
	if len(expr) == 0 {
		return nil, false
	}
	out := make([]byte, 0, len(expr))
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		switch c {
		case '.', '+', '*', '?', '(', ')', '|', '[', ']', '{', '}', '^', '$':
			return nil, false
		case '\\':
			if i+1 >= len(expr) {
				return nil, false
			}
			next := expr[i+1]
			switch next {
			case '\\', '.', '+', '*', '?', '(', ')', '|', '[', ']', '{', '}', '^', '$':
				out = append(out, next)
				i++
			default:
				return nil, false
			}
		default:
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

func canCompileStreamingPattern(expr string, flags minirehs.Flag) bool {
	if _, ok := extractPureLiterals(expr, flags); ok {
		return true
	}
	_, _, ok := compileGlushkovPattern(expr, flags, 0)
	return ok
}

func extractPureLiterals(expr string, flags minirehs.Flag) ([]litCandidate, bool) {
	caseless := (flags & minirehs.FlagCaseless) != 0
	if raw, ok := unescapeQuoteMetaLiteral(expr); ok {
		if !caseless {
			return []litCandidate{{bytes: raw, caseExact: hasASCIIAlphaBytes(raw)}}, true
		}
		if !utf8.Valid(raw) {
			return []litCandidate{{bytes: raw, caseExact: false}}, true
		}
		hasUnicodeFold := false
		for _, rn := range string(raw) {
			if rn > 0x7F && unicode.SimpleFold(rn) != rn {
				hasUnicodeFold = true
				break
			}
		}
		if !hasUnicodeFold {
			return []litCandidate{{bytes: raw, caseExact: false}}, true
		}
	}
	pFlags := syntax.Perl
	if caseless {
		pFlags |= syntax.FoldCase
	}
	re, err := syntax.Parse(expr, pFlags)
	if err != nil {
		return nil, false
	}
	re = re.Simplify()

	const maxPureLitExpansion = 256
	var collect func(r *syntax.Regexp) ([]litCandidate, bool)
	collect = func(r *syntax.Regexp) ([]litCandidate, bool) {
		switch r.Op {
		case syntax.OpLiteral:
			s := string(r.Rune)
			if s == "" {
				return nil, false
			}
			raw := []byte(s)
			isFold := (r.Flags&syntax.FoldCase) != 0 || caseless
			if isFold {
				// If contains non-ASCII letters under FoldCase, delegate to Glushkov for exact Unicode folding
				for _, rn := range r.Rune {
					if rn > 0x7F && unicode.SimpleFold(rn) != rn {
						return nil, false
					}
				}
				return []litCandidate{{bytes: raw, caseExact: false}}, true
			}
			exact := hasASCIIAlphaBytes(raw)
			return []litCandidate{{bytes: raw, caseExact: exact}}, true
		case syntax.OpCharClass:
			if len(r.Rune) == 0 || len(r.Rune)%2 != 0 {
				return nil, false
			}
			isFold := (r.Flags&syntax.FoldCase) != 0 || caseless
			var out []litCandidate
			var seenFold map[rune]bool
			if isFold {
				seenFold = make(map[rune]bool, 32)
			}
			for j := 0; j+1 < len(r.Rune); j += 2 {
				lo, hi := r.Rune[j], r.Rune[j+1]
				if hi < lo {
					continue
				}
				if int64(hi)-int64(lo)+1 > 64 {
					return nil, false
				}
				for rn := lo; rn <= hi; rn++ {
					if isFold {
						if rn > 0x7F && unicode.SimpleFold(rn) != rn {
							return nil, false
						}
						folded := rn
						if folded >= 'A' && folded <= 'Z' {
							folded += 'a' - 'A'
						}
						if seenFold[folded] {
							continue
						}
						seenFold[folded] = true
						raw := []byte(string(folded))
						out = append(out, litCandidate{bytes: raw, caseExact: false})
					} else {
						raw := []byte(string(rn))
						out = append(out, litCandidate{bytes: raw, caseExact: hasASCIIAlphaBytes(raw)})
					}
					if len(out) > 32 {
						return nil, false
					}
				}
			}
			if len(out) == 0 {
				return nil, false
			}
			return out, true
		case syntax.OpAlternate:
			if len(r.Sub) == 0 {
				return nil, false
			}
			var out []litCandidate
			for _, sub := range r.Sub {
				cands, ok := collect(sub)
				if !ok {
					return nil, false
				}
				if len(out)+len(cands) > maxPureLitExpansion {
					return nil, false
				}
				out = append(out, cands...)
			}
			return out, true
		case syntax.OpCapture:
			if len(r.Sub) == 1 {
				return collect(r.Sub[0])
			}
		case syntax.OpConcat:
			type partialLit struct {
				bytes         []byte
				hasExactAlpha bool
				hasFoldAlpha  bool
			}
			cur := []partialLit{{}}
			for _, sub := range r.Sub {
				cands, ok := collect(sub)
				if !ok || len(cands) == 0 || len(cur)*len(cands) > maxPureLitExpansion {
					return nil, false
				}
				next := make([]partialLit, 0, len(cur)*len(cands))
				for _, p := range cur {
					for _, c := range cands {
						cAlpha := hasASCIIAlphaBytes(c.bytes)
						he := p.hasExactAlpha || (cAlpha && c.caseExact)
						hf := p.hasFoldAlpha || (cAlpha && !c.caseExact)
						if he && hf {
							return nil, false
						}
						nb := make([]byte, len(p.bytes)+len(c.bytes))
						copy(nb, p.bytes)
						copy(nb[len(p.bytes):], c.bytes)
						next = append(next, partialLit{
							bytes:         nb,
							hasExactAlpha: he,
							hasFoldAlpha:  hf,
						})
					}
				}
				cur = next
			}
			out := make([]litCandidate, 0, len(cur))
			for _, p := range cur {
				if len(p.bytes) == 0 {
					return nil, false
				}
				out = append(out, litCandidate{
					bytes:     p.bytes,
					caseExact: p.hasExactAlpha,
				})
			}
			return out, len(out) > 0
		}
		return nil, false
	}

	cands, ok := collect(re)
	if !ok || len(cands) == 0 {
		return nil, false
	}
	return cands, true
}

type glushkovPrefTrigger struct {
	litBytes      []byte
	caseExact     bool
	hasPreClass   bool
	preClass      [4]uint64
	initWords     [8]uint64
	instantAccept bool
	leadZW        uint8
	hasCondAccept bool
	canContinue   bool
}

// singleTriggerByte reports the literal byte, whether it needs an exact case
// check and whether the byte set represents one literal.
func singleTriggerByte(bset [4]uint64) (byte, bool, bool) {
	cnt := bits.OnesCount64(bset[0]) + bits.OnesCount64(bset[1]) + bits.OnesCount64(bset[2]) + bits.OnesCount64(bset[3])
	if cnt == 1 {
		for w := 0; w < 4; w++ {
			if bset[w] != 0 {
				b := byte(w*64 + bits.TrailingZeros64(bset[w]))
				exact := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
				return b, exact, true
			}
		}
	}
	if cnt == 2 {
		// Check if exact ASCII case pair ('a' and 'A')
		var bs [2]byte
		idx := 0
		for w := 0; w < 4; w++ {
			m := bset[w]
			for m != 0 {
				bit := bits.TrailingZeros64(m)
				m &= m - 1
				bs[idx] = byte(w*64 + bit)
				idx++
			}
		}
		if (bs[0] >= 'A' && bs[0] <= 'Z' && bs[0]+('a'-'A') == bs[1]) ||
			(bs[1] >= 'A' && bs[1] <= 'Z' && bs[1]+('a'-'A') == bs[0]) {
			b := bs[0]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			return b, false, true
		}
	}
	return 0, false, false
}

// extractGlushkovPrefTriggers tries to extract >=2B literal prefixes (or 1-byte preClass + >=2B literal,
// with optional leading zero-width assertions) covering all entry paths of root so Glushkov can sleep
// in acDFA until triggered.
func extractGlushkovPrefTriggers(root *gbNode, gp *glushkovProg, runePrefixes bool) ([]glushkovPrefTrigger, bool) {
	if root == nil {
		return nil, false
	}
	type branchPref struct {
		leadZW     uint8
		hasPre     bool
		pre        [4]uint64
		lit        []byte
		hasExact   bool
		hasFolded  bool
		stopConcat bool
	}
	const maxBranches = 256
	var extract func(n *gbNode, depth int) ([]branchPref, bool)
	extract = func(n *gbNode, depth int) ([]branchPref, bool) {
		if depth > 12 {
			return nil, false
		}
		switch n.op {
		case gbEmpty:
			if n.zw != 0 {
				return []branchPref{{leadZW: n.zw}}, true
			}
			return nil, false
		case gbStar, gbQuest:
			return nil, false
		case gbByteClass:
			if b, exact, ok := singleTriggerByte(n.bset); ok {
				var bp branchPref
				bp.lit = []byte{b}
				if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') {
					if exact {
						bp.hasExact = true
					} else {
						bp.hasFolded = true
					}
				}
				return []branchPref{bp}, true
			}
			return []branchPref{{hasPre: true, pre: n.bset}}, true
		case gbPlus:
			subPrefs, ok := extract(n.subs[0], depth+1)
			if !ok {
				return nil, false
			}
			for k := range subPrefs {
				if len(subPrefs[k].lit) < 2 {
					return nil, false
				}
				subPrefs[k].stopConcat = true
			}
			return subPrefs, true
		case gbAlt:
			if len(n.subs) == 0 || len(n.subs) > maxBranches {
				return nil, false
			}
			var out []branchPref
			for _, sub := range n.subs {
				subPrefs, ok := extract(sub, depth+1)
				if !ok {
					return nil, false
				}
				out = append(out, subPrefs...)
				if len(out) > maxBranches {
					return nil, false
				}
			}
			return out, true
		case gbConcat:
			if len(n.subs) == 0 {
				return nil, false
			}
			cur := []branchPref{{}}
			for i := 0; i < len(n.subs); i++ {
				stopped := false
				for _, c := range cur {
					if c.stopConcat {
						stopped = true
						break
					}
				}
				if stopped {
					break
				}
				subPrefs, ok := extract(n.subs[i], depth+1)
				if !ok {
					break
				}
				if len(cur)*len(subPrefs) > maxBranches {
					break
				}
				next := make([]branchPref, 0, len(cur)*len(subPrefs))
				incompatible := false
				for _, c := range cur {
					for _, sp := range subPrefs {
						if !c.hasPre && len(c.lit) == 0 {
							m := sp
							m.leadZW = c.leadZW | sp.leadZW
							next = append(next, m)
							continue
						}
						if sp.leadZW != 0 || sp.hasPre || len(sp.lit) == 0 {
							incompatible = true
							break
						}
						he := c.hasExact || sp.hasExact
						hf := c.hasFolded || sp.hasFolded
						if he && hf {
							incompatible = true
							break
						}
						nb := make([]byte, len(c.lit)+len(sp.lit))
						copy(nb, c.lit)
						copy(nb[len(c.lit):], sp.lit)
						next = append(next, branchPref{
							leadZW:     c.leadZW,
							hasPre:     c.hasPre,
							pre:        c.pre,
							lit:        nb,
							hasExact:   he,
							hasFolded:  hf,
							stopConcat: sp.stopConcat,
						})
					}
					if incompatible {
						break
					}
				}
				if incompatible {
					break
				}
				cur = next
				minL := len(cur[0].lit)
				for _, c := range cur[1:] {
					if len(c.lit) < minL {
						minL = len(c.lit)
					}
				}
				if minL >= 4 {
					break
				}
			}
			for _, c := range cur {
				if len(c.lit) < 2 || (c.hasExact && c.hasFolded) {
					return nil, false
				}
			}
			return cur, true
		}
		return nil, false
	}

	if runePrefixes {
		if trigger, ok := runeLiteralPrefix(root, gp); ok {
			return []glushkovPrefTrigger{trigger}, true
		}
	}
	prefs, ok := extract(root, 0)
	if !ok || len(prefs) == 0 {
		return nil, false
	}

	nw := gp.nword
	stepFollow := func(active [8]uint64) [8]uint64 {
		var nxt [8]uint64
		for w := 0; w < nw; w++ {
			m := active[w]
			for m != 0 {
				bit := bits.TrailingZeros64(m)
				m &= m - 1
				p := w*64 + bit
				orBits(&nxt, &gp.follow[p], nw)
			}
		}
		return nxt
	}
	reachUnionByte := func(b byte, caseExact bool) [8]uint64 {
		var r [8]uint64
		if gp.single {
			r[0] = gp.reach1[b]
			if !caseExact && ((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')) {
				r[0] |= gp.reach1[b^0x20]
			}
			return r
		}
		base := int(b) * nw
		for w := 0; w < nw; w++ {
			r[w] = gp.reachFlat[base+w]
		}
		if !caseExact && ((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')) {
			altBase := int(b^0x20) * nw
			for w := 0; w < nw; w++ {
				r[w] |= gp.reachFlat[altBase+w]
			}
		}
		return r
	}
	hasAny := func(st *[8]uint64) bool {
		for w := 0; w < nw; w++ {
			if st[w] != 0 {
				return true
			}
		}
		return false
	}

	out := make([]glushkovPrefTrigger, len(prefs))
	for i, p := range prefs {
		if len(p.lit) < 2 {
			return nil, false
		}
		firstInit := gp.first
		if gp.hasZW {
			for _, cf := range gp.condFirst {
				if (p.leadZW & cf.reqMask) == cf.reqMask {
					orBits(&firstInit, &cf.bits, nw)
				}
			}
		}
		var cur [8]uint64
		if p.hasPre {
			for b := 0; b < 256; b++ {
				if (p.pre[b>>6] & (uint64(1) << (b & 63))) != 0 {
					rb := reachUnionByte(byte(b), true)
					for w := 0; w < nw; w++ {
						cur[w] |= firstInit[w] & rb[w]
					}
				}
			}
			if !hasAny(&cur) {
				return nil, false
			}
		}
		for li, b := range p.lit {
			var cand [8]uint64
			if li == 0 && !p.hasPre {
				cand = firstInit
			} else {
				cand = stepFollow(cur)
			}
			rb := reachUnionByte(b, p.hasExact)
			for w := 0; w < nw; w++ {
				cur[w] = cand[w] & rb[w]
			}
			if !hasAny(&cur) {
				return nil, false
			}
		}
		instantAcc := false
		for w := 0; w < nw; w++ {
			if (cur[w] & gp.lastAny[w]) != 0 {
				instantAcc = true
				break
			}
		}
		hasCondAcc := false
		if gp.hasZW && len(gp.condAccept) > 0 {
			for _, ca := range gp.condAccept {
				for w := 0; w < nw; w++ {
					if (cur[w] & ca.bits[w]) != 0 {
						hasCondAcc = true
						break
					}
				}
				if hasCondAcc {
					break
				}
			}
		}
		nx := stepFollow(cur)
		canCont := hasAny(&nx)
		if !canCont && gp.hasZW && len(gp.condFollow) > 0 {
			for w := 0; w < nw && !canCont; w++ {
				m := cur[w]
				for m != 0 {
					bit := bits.TrailingZeros64(m)
					m &= m - 1
					pos := w*64 + bit
					if pos < len(gp.condFollow) && len(gp.condFollow[pos]) > 0 {
						canCont = true
						break
					}
				}
			}
		}
		out[i] = glushkovPrefTrigger{
			litBytes:      p.lit,
			caseExact:     p.hasExact,
			hasPreClass:   p.hasPre,
			preClass:      p.pre,
			initWords:     cur,
			instantAccept: instantAcc,
			leadZW:        p.leadZW,
			hasCondAccept: hasCondAcc,
			canContinue:   canCont,
		}
	}
	return out, true
}

// minRequiredLiteralBytes computes minimum unavoidable fixed literal length along every accepting path.
func minRequiredLiteralBytes(re *syntax.Regexp) int {
	if re == nil {
		return 0
	}
	switch re.Op {
	case syntax.OpLiteral:
		n := 0
		for _, r := range re.Rune {
			n += utf8.RuneLen(r)
		}
		return n
	case syntax.OpCharClass:
		if len(re.Rune) == 2 && re.Rune[0] == re.Rune[1] {
			return utf8.RuneLen(re.Rune[0])
		}
		return 0
	case syntax.OpCapture:
		if len(re.Sub) > 0 {
			return minRequiredLiteralBytes(re.Sub[0])
		}
		return 0
	case syntax.OpPlus:
		if len(re.Sub) > 0 {
			return minRequiredLiteralBytes(re.Sub[0])
		}
		return 0
	case syntax.OpRepeat:
		if re.Min >= 1 && len(re.Sub) > 0 {
			sub := minRequiredLiteralBytes(re.Sub[0])
			if re.Min > 1 && sub > 0 {
				return sub * re.Min
			}
			return sub
		}
		return 0
	case syntax.OpAlternate:
		if len(re.Sub) == 0 {
			return 0
		}
		best := 1 << 30
		for _, s := range re.Sub {
			v := minRequiredLiteralBytes(s)
			if v < best {
				best = v
			}
		}
		if best == 1<<30 {
			return 0
		}
		return best
	case syntax.OpConcat:
		bestRun := 0
		curRun := 0
		maxSub := 0
		for _, s := range re.Sub {
			if s.Op == syntax.OpLiteral {
				curRun += minRequiredLiteralBytes(s)
				if curRun > bestRun {
					bestRun = curRun
				}
			} else if s.Op == syntax.OpCharClass && len(s.Rune) == 2 && s.Rune[0] == s.Rune[1] {
				curRun += utf8.RuneLen(s.Rune[0])
				if curRun > bestRun {
					bestRun = curRun
				}
			} else {
				curRun = 0
				v := minRequiredLiteralBytes(s)
				if v > maxSub {
					maxSub = v
				}
			}
		}
		if maxSub > bestRun {
			return maxSub
		}
		return bestRun
	}
	return 0
}

// ==================== Aho-Corasick Flat Alphabet-Compressed DFA Builder ====================

type acItem struct {
	keyBytes []byte
	entry    acOutEntry
}

// The high bit tells the executor whether to visit the output list.
// Keep the same suffix state if a mandatory lookbehind rules out all
// entries. On fallback to a trigger's own prefix the predecessor would
// be lost. A second row of that prefix carries a failed lookbehind.
const (
	acLeftLimit = 4 // four alphabet classes fit in a uint32
	acExtraRows = 32
)

func (e *acOutEntry) acLeftCandidate() bool {
	return e.isGlushkov && e.hasPreClass && !e.isTrimSuffix && 2 <= e.litLen && e.litLen <= acLeftLimit
}

func (a *acDFA) compileACBoundary(items []acItem) {
	var allowed [256]*[256]bool
	var columns []byte
	type prefix struct {
		duplicate  uint16
		length     byte
		outputLens uint8
	}
	var prefixes []prefix
	var originals []int
	width := a.stride
	n := a.numStates
	for i := range items {
		it := &items[i]
		e := &it.entry
		if !e.acLeftCandidate() {
			continue
		}
		first := a.alphaMap[it.keyBytes[0]]
		if allowed[first] == nil {
			allowed[first] = new([256]bool)
		}
		// Folded input classes can include both cases. Always leave
		// non-ASCII predecessors to the full UTF-8 prefix classifier.
		for b, c := range a.alphaMap {
			if b >= 128 || e.preClass[b>>6]&(1<<uint(b&63)) != 0 {
				allowed[first][c] = true
			}
		}
		if prefixes == nil {
			prefixes = make([]prefix, n)
		}
		state := 0
		for j, b := range it.keyBytes {
			k := a.alphaMap[b]
			if !slices.Contains(columns, k) {
				if len(columns) == acExtraRows {
					return
				}
				columns = append(columns, k)
			}
			if j == len(it.keyBytes)-1 {
				break
			}
			state = int(a.trans16[state*width+int(k)] & 0x7fff)
			if prefixes[state].duplicate != 0 {
				continue
			}
			if n+len(originals) == cap(a.outStart) {
				return
			}
			prefixes[state] = prefix{duplicate: uint16(n + len(originals)), length: byte(j + 1)}
			originals = append(originals, state)
		}
	}
	if len(originals) == 0 {
		return
	}
	// Recover the suffix of every original trie state. Class 0
	// denotes an unknown predecessor or the start of input.
	tail := make([]uint32, n+len(originals))
	for i := range items {
		state := 0
		for _, b := range items[i].keyBytes {
			k := a.alphaMap[b]
			dst := int(a.trans16[state*width+int(k)] & 0x7fff)
			tail[dst] = tail[state]<<8 | uint32(k)
			state = dst
		}
	}
	for _, u := range originals {
		tail[a.numStates] = tail[u]
		a.numStates++
		if len(a.final) != 0 {
			a.final = append(a.final, a.final[u])
		}
		if len(a.viewBits) != 0 {
			a.viewBits = append(a.viewBits, a.viewBits[u])
		}
		if len(a.variants) != 0 {
			a.variants = append(a.variants, a.variants[u])
		}
		if a.scopes != nil {
			a.scopes = append(a.scopes, a.scopes[u])
		}
		if a.envelopes != nil {
			a.envelopes = append(a.envelopes, a.envelopes[u])
		}
		a.outStart = append(a.outStart, a.outStart[u])
		a.outEnd = append(a.outEnd, a.outEnd[u])
		a.trans16 = append(a.trans16, a.trans16[u*width:(u+1)*width]...)
	}
	// Collapse repeated tests in shared output lists before processing
	// incoming edges. A mixed list must always run in its original order.
	for v := range prefixes {
		for j := a.outStart[v]; j < a.outEnd[v]; j++ {
			e := &a.outFlat[j]
			if !e.acLeftCandidate() {
				prefixes[v].outputLens = 0
				break
			}
			prefixes[v].outputLens |= 1 << e.litLen
		}
	}
	for u, h := range tail {
		row := a.trans16[u*width : (u+1)*width]
		for _, k := range columns {
			v := row[k] & 0x7fff
			if v == 0 {
				continue
			}
			// Include k when checking suffix matches reached by a failure
			// link. Only inherit a failed boundary from a copy if this
			// transition extends that prefix from the very same start.
			history := uint64(h)<<8 | uint64(k)
			blocked := func(length int) bool {
				pre := byte(history >> (8 * length))
				if pre == 0 {
					return u >= n && int(prefixes[originals[u-n]].length)+1 == length
				}
				first := byte(history >> (8 * (length - 1)))
				return allowed[first] != nil && !allowed[first][pre]
			}
			if next := prefixes[v]; next.duplicate != 0 && blocked(int(next.length)) {
				row[k] = row[k]&0x8000 | next.duplicate
			}
			checks := prefixes[v].outputLens
			if checks == 0 {
				continue
			}
			for checks != 0 && blocked(bits.TrailingZeros8(checks)) {
				checks &= checks - 1
			}
			if checks == 0 {
				row[k] &= 0x7fff
			}
		}
	}
}

// The trie is sparse until the final failure rows are known. Keep siblings
// ordered by class so breadth-first row IDs do not depend on insertion order.
type acBuildNode struct {
	final, viewBits uint64
	variant         *variantOutput
	scopes          *scopeSymbols
	envelopes       []uint16
	first, sibling  int
	class           byte
	outs            []acOutEntry
}

func acBuildTrie(items []acItem, classes *[256]byte, estimate int) []acBuildNode {
	nodes := make([]acBuildNode, 1, estimate)
	for _, it := range items {
		u := 0
		for _, b := range it.keyBytes {
			c := classes[b]
			link := &nodes[u].first
			for *link != 0 && nodes[*link].class < c {
				link = &nodes[*link].sibling
			}
			if *link != 0 && nodes[*link].class == c {
				u = *link
				continue
			}
			u = len(nodes)
			next := *link
			*link = u // Assign before append can move the slice.
			nodes = append(nodes, acBuildNode{class: c, sibling: next})
		}
		if it.entry.scopedOnly {
			if nodes[u].scopes == nil {
				nodes[u].scopes = new(scopeSymbols)
			}
			if it.entry.lineOnly {
				nodes[u].scopes.lines = append(nodes[u].scopes.lines, it.entry.targetIdx)
			} else {
				nodes[u].scopes.add(int(it.entry.targetIdx), uint8(len(it.keyBytes)))
			}
		} else if it.entry.viewOnly && it.entry.targetIdx >= envelopeBase {
			nodes[u].envelopes = append(nodes[u].envelopes, it.entry.targetIdx-envelopeBase)
		} else if it.entry.viewOnly && it.entry.targetIdx >= 64 {
			bit := int(it.entry.targetIdx - 64)
			if nodes[u].variant == nil {
				nodes[u].variant = new(variantOutput)
			}
			nodes[u].variant.accept(bit, len(it.keyBytes))
		} else if it.entry.viewOnly {
			nodes[u].viewBits |= uint64(1) << it.entry.targetIdx
		} else if it.entry.eofOnly {
			nodes[u].final |= uint64(1) << it.entry.targetIdx
		} else {
			nodes[u].outs = append(nodes[u].outs, it.entry)
		}
	}
	return nodes
}

// Fill each final row once. A child's failure state is the transition it
// overrides in the parent's inherited row. All states at smaller depths
// already have their complete output lists, including suffix matches.
func acFillRows[T uint16 | uint32](nodes []acBuildNode, table []T, width int, emit T) []int {
	return acFillRowsWithOutput(nodes, table, width, emit, nil)
}

// A mask-only consumer can merge outputs directly in BFS order. This
// avoids materializing a list of matching suffixes at every trie node.
func acFillRowsWithOutput[T uint16 | uint32](nodes []acBuildNode, table []T, width int, emit T, merge func(id, node, failure int) bool) []int {
	order := make([]int, len(nodes))
	failure := make([]int, len(nodes))
	next := 1
	for id, u := range order {
		row := table[id*width : (id+1)*width]
		if id != 0 {
			base := failure[id] * width
			copy(row, table[base:base+width])
		} else if len(nodes[0].outs) != 0 {
			for c := range row {
				row[c] = emit
			}
		}
		for v := nodes[u].first; v != 0; v = nodes[v].sibling {
			c := nodes[v].class
			f := int(row[c] &^ emit)
			order[next], failure[next] = v, f
			var hasOutput bool
			if merge == nil {
				nodes[v].viewBits |= nodes[order[f]].viewBits
				if src := nodes[order[f]].scopes; src != nil {
					if nodes[v].scopes == nil {
						nodes[v].scopes = src
					} else {
						nodes[v].scopes.inherit(src)
					}
				}
				nodes[v].envelopes = append(nodes[v].envelopes, nodes[order[f]].envelopes...)
				if src := nodes[order[f]].variant; src != nil {
					if nodes[v].variant == nil {
						nodes[v].variant = src
					} else {
						nodes[v].variant.inherit(src)
					}
				}
				nodes[v].final |= nodes[order[f]].final
				nodes[v].outs = append(nodes[v].outs, nodes[order[f]].outs...)
				hasOutput = len(nodes[v].outs) > 0
			} else {
				hasOutput = merge(next, v, f)
			}
			row[c] = T(next)
			if hasOutput {
				row[c] |= emit
			}
			next++
		}
	}
	return order
}

func acAlphabet(items []acItem) (alphaMap [256]uint8, numClasses, totalKeyBytes int) {
	// Build alphabet compression table folding 'A'..'Z' onto 'a'..'z'
	var used [256]bool

	for _, it := range items {
		totalKeyBytes += len(it.keyBytes)
		for _, b := range it.keyBytes {
			used[asciiLowerLUT[b]] = true
		}
	}
	numClasses = 1 // 0 reserved for unused/catch-all
	for b := 0; b < 256; b++ {
		lb := asciiLowerLUT[b]
		if lb != byte(b) {
			continue // folded onto lowercase below
		}
		if used[b] {
			alphaMap[b] = uint8(numClasses)
			numClasses++
		}
	}
	for b := 'A'; b <= 'Z'; b++ {
		alphaMap[b] = alphaMap[asciiLowerLUT[b]]
	}
	return
}

func buildACDFA(items []acItem, contiguous bool) acDFA {
	var dfa acDFA
	if len(items) == 0 {
		// Trivial 1-state empty DFA (class 0 for all bytes -> state 0)
		dfa.stride = 1
		dfa.numStates = 1
		dfa.trans16 = []uint16{0}
		dfa.outStart = []uint32{0}
		dfa.outEnd = []uint32{0}
		return dfa
	}

	alpha, numClasses, totalKeyBytes := acAlphabet(items)
	dfa.alphaMap = alpha
	// AC rows use the exact alphabet width, including the fallback
	// column. Both dispatchers use the same packed row layout.
	dfa.stride = numClasses

	nodes := acBuildTrie(items, &dfa.alphaMap, max(64, totalKeyBytes/2+16))
	numStates := len(nodes)
	dfa.numStates = numStates
	rows := numStates
	if contiguous && numStates < 32767 {
		// Bound the cost of duplicated proper prefixes. Fall back to
		// ordinary AC for oversized programs or inconsistent metadata.
		for i := range items {
			it := &items[i]
			if !it.entry.acLeftCandidate() {
				continue
			}
			if int(it.entry.litLen) != len(it.keyBytes) {
				rows = numStates
				break
			}
			rows = min(rows+len(it.keyBytes)-1, numStates+acExtraRows, 32767)
		}
	}
	var newToOld []int
	if numStates <= 32767 {
		dfa.trans16 = make([]uint16, numStates*numClasses, rows*numClasses)
		newToOld = acFillRows(nodes, dfa.trans16, numClasses, 0x8000)
	} else {
		dfa.use32 = true
		dfa.trans32 = make([]uint32, numStates*numClasses)
		newToOld = acFillRows(nodes, dfa.trans32, numClasses, 0x80000000)
	}

	// Sort after propagating suffix outputs, preserving the original tie order.
	dfa.outStart = make([]uint32, numStates, rows)
	dfa.outEnd = make([]uint32, numStates, rows)
	for newSt := 0; newSt < numStates; newSt++ {
		node := &nodes[newToOld[newSt]]
		if node.scopes != nil {
			if dfa.scopes == nil {
				dfa.scopes = make([]*scopeSymbols, numStates, rows)
			}
			dfa.scopes[newSt] = node.scopes
		}
		if len(node.envelopes) > 0 {
			if dfa.envelopes == nil {
				dfa.envelopes = make([][]uint16, numStates, rows)
			}
			dfa.envelopes[newSt] = node.envelopes
		}
		if node.variant != nil {
			if dfa.variants == nil {
				dfa.variants = make([]*variantOutput, numStates, rows)
			}
			dfa.variants[newSt] = node.variant
		}
		if node.viewBits != 0 {
			if dfa.viewBits == nil {
				dfa.viewBits = make([]uint64, numStates, rows)
			}
			dfa.viewBits[newSt] = node.viewBits
		}
		if node.final != 0 {
			if dfa.final == nil {
				dfa.final = make([]uint64, numStates, rows)
			}
			dfa.final[newSt] = node.final
		}
		outs := node.outs
		if len(outs) > 1 {
			sort.Slice(outs, func(i, j int) bool {
				if outs[i].isGlushkov != outs[j].isGlushkov {
					return !outs[i].isGlushkov
				}
				if outs[i].isTrimSuffix != outs[j].isTrimSuffix {
					return outs[i].isTrimSuffix
				}
				if outs[i].litLen != outs[j].litLen {
					return outs[i].litLen > outs[j].litLen
				}
				return outs[i].targetIdx < outs[j].targetIdx
			})
		}
		dfa.outStart[newSt] = uint32(len(dfa.outFlat))
		dfa.outFlat = append(dfa.outFlat, outs...)
		dfa.outEnd[newSt] = uint32(len(dfa.outFlat))
	}

	if rows > numStates {
		dfa.compileACBoundary(items)
		dfa.compactBFS()
	}
	return dfa
}

// compactBFS reorders reachable AC states by BFS depth from state 0 after
// boundary duplication so all depth-0/1/2 hot rows stay contiguous at the
// front of trans16 instead of straddling the tail of the transition matrix.
func (a *acDFA) compactBFS() {
	n := a.numStates
	if a.use32 || n <= 1 || len(a.trans16) < n*a.stride {
		return
	}
	width := a.stride
	oldToNew := make([]int32, n)
	for i := range oldToNew {
		oldToNew[i] = -1
	}
	order := make([]int, 0, n)
	oldToNew[0] = 0
	order = append(order, 0)
	for head := 0; head < len(order); head++ {
		u := order[head]
		row := a.trans16[u*width : (u+1)*width]
		for c := 0; c < width; c++ {
			v := int(row[c] & 0x7fff)
			if oldToNew[v] < 0 {
				oldToNew[v] = int32(len(order))
				order = append(order, v)
			}
		}
	}
	m := len(order)
	newTrans := make([]uint16, m*width)
	newOutStart := make([]uint32, m)
	newOutEnd := make([]uint32, m)
	var newFinal []uint64
	if len(a.final) != 0 {
		newFinal = make([]uint64, m)
	}
	var newViewBits []uint64
	if len(a.viewBits) != 0 {
		newViewBits = make([]uint64, m)
	}
	var newVariants []*variantOutput
	if len(a.variants) != 0 {
		newVariants = make([]*variantOutput, m)
	}
	var newScopes []*scopeSymbols
	if a.scopes != nil {
		newScopes = make([]*scopeSymbols, m)
	}
	var newEnvelopes [][]uint16
	if a.envelopes != nil {
		newEnvelopes = make([][]uint16, m)
	}
	for newSt, oldSt := range order {
		src := a.trans16[oldSt*width : (oldSt+1)*width]
		dst := newTrans[newSt*width : (newSt+1)*width]
		for c := 0; c < width; c++ {
			raw := src[c]
			dst[c] = (raw & 0x8000) | uint16(oldToNew[raw&0x7fff])
		}
		newOutStart[newSt] = a.outStart[oldSt]
		newOutEnd[newSt] = a.outEnd[oldSt]
		if newFinal != nil {
			newFinal[newSt] = a.final[oldSt]
		}
		if newViewBits != nil {
			newViewBits[newSt] = a.viewBits[oldSt]
		}
		if newVariants != nil {
			newVariants[newSt] = a.variants[oldSt]
		}
		if newScopes != nil {
			newScopes[newSt] = a.scopes[oldSt]
		}
		if newEnvelopes != nil {
			newEnvelopes[newSt] = a.envelopes[oldSt]
		}
	}
	a.numStates = m
	a.trans16 = newTrans
	a.outStart = newOutStart
	a.outEnd = newOutEnd
	a.final = newFinal
	a.viewBits = newViewBits
	a.variants = newVariants
	a.scopes = newScopes
	a.envelopes = newEnvelopes
}

type trieBuildItem struct {
	lit      string
	caseless bool
	out      trieOutEntry
}

type trieNFAState struct {
	edges map[byte][]int
	outs  []trieOutEntry
}

func appendUniqueSortedInt(dst []int, v int) []int {
	for _, x := range dst {
		if x == v {
			return dst
		}
	}
	return append(dst, v)
}

func encodeIntSubsetKey(states []int, scratch []byte) (string, []byte) {
	need := len(states) * 4
	if cap(scratch) < need {
		scratch = make([]byte, need)
	}
	buf := scratch[:need]
	for i, s := range states {
		buf[i*4+0] = byte(s)
		buf[i*4+1] = byte(s >> 8)
		buf[i*4+2] = byte(s >> 16)
		buf[i*4+3] = byte(s >> 24)
	}
	return string(buf), scratch
}

func buildPureTrieDFA(items []trieBuildItem) (pureTrieDFA, error) {
	var dfa pureTrieDFA
	nfa := []trieNFAState{{edges: make(map[byte][]int, 8)}}
	activeCount := 0
	for _, it := range items {
		if len(it.lit) == 0 {
			continue
		}
		m := it.out.trackMask
		if m == 0 {
			m = uint8(TrackMaskAll)
		}
		dfa.trackMask |= m
		if !it.out.afterBreak {
			dfa.soiTrackMask |= m
		}
		activeCount++
		cur := 0
		for i := 0; i < len(it.lit); i++ {
			b := it.lit[i]
			nxt := len(nfa)
			nfa = append(nfa, trieNFAState{edges: make(map[byte][]int, 2)})
			if nfa[cur].edges == nil {
				nfa[cur].edges = make(map[byte][]int, 2)
			}
			nfa[cur].edges[b] = appendUniqueSortedInt(nfa[cur].edges[b], nxt)
			if it.caseless {
				if b >= 'a' && b <= 'z' {
					ub := b - ('a' - 'A')
					nfa[cur].edges[ub] = appendUniqueSortedInt(nfa[cur].edges[ub], nxt)
				} else if b >= 'A' && b <= 'Z' {
					lb := b + ('a' - 'A')
					nfa[cur].edges[lb] = appendUniqueSortedInt(nfa[cur].edges[lb], nxt)
				}
			}
			cur = nxt
		}
		out := it.out
		if out.trackMask == 0 {
			out.trackMask = uint8(TrackMaskAll)
		}
		out.litLen = uint16(len(it.lit))
		nfa[cur].outs = append(nfa[cur].outs, out)
	}
	if activeCount == 0 {
		return dfa, nil
	}

	// Column equivalence across [0..255]: unused bytes collapse to class 0.
	sigMap := make(map[string]uint8, 64)
	sigMap[""] = 0
	clsRep := make([]byte, 1, 64)
	var colSigBuf []byte
	for b := 0; b < 256; b++ {
		colSigBuf = colSigBuf[:0]
		for sid := 0; sid < len(nfa); sid++ {
			tgs := nfa[sid].edges[byte(b)]
			if len(tgs) == 0 {
				continue
			}
			colSigBuf = append(colSigBuf, byte(sid), byte(sid>>8), byte(sid>>16), byte(len(tgs)))
			for _, t := range tgs {
				colSigBuf = append(colSigBuf, byte(t), byte(t>>8), byte(t>>16))
			}
		}
		sig := string(colSigBuf)
		if cls, ok := sigMap[sig]; ok {
			dfa.alphaMap[b] = cls
		} else {
			cls := uint8(len(clsRep))
			sigMap[sig] = cls
			clsRep = append(clsRep, byte(b))
			dfa.alphaMap[b] = cls
		}
	}
	numClasses := len(clsRep)
	shift := uint8(1)
	for (1 << shift) < numClasses {
		shift++
	}
	dfa.alphaShift = shift
	stride := 1 << shift

	// Subset construction BFS.
	subsets := make([][]int, 1, 64)
	subsets[0] = []int{0}
	subsetIDs := make(map[string]int, 64)
	var keyScratch []byte
	k0, keyScratch := encodeIntSubsetKey(subsets[0], keyScratch)
	subsetIDs[k0] = 0

	stateOuts := make([][]trieOutEntry, 1, 64)
	flatTrans := make([]int, 0, 64*stride)

	for u := 0; u < len(subsets); u++ {
		sub := subsets[u]
		var uOuts []trieOutEntry
		for _, sid := range sub {
			if len(nfa[sid].outs) > 0 {
				uOuts = append(uOuts, nfa[sid].outs...)
			}
		}
		if u < len(stateOuts) {
			stateOuts[u] = uOuts
		}

		rowStart := len(flatTrans)
		flatTrans = append(flatTrans, make([]int, stride)...)
		for c := 0; c < stride; c++ {
			flatTrans[rowStart+c] = int(DeadDFAState)
		}

		for c := 1; c < numClasses; c++ {
			rep := clsRep[c]
			var nxtSub []int
			for _, sid := range sub {
				if tgs := nfa[sid].edges[rep]; len(tgs) > 0 {
					for _, t := range tgs {
						nxtSub = appendUniqueSortedInt(nxtSub, t)
					}
				}
			}
			if len(nxtSub) == 0 {
				flatTrans[rowStart+c] = int(DeadDFAState)
				continue
			}
			sort.Ints(nxtSub)
			var k string
			k, keyScratch = encodeIntSubsetKey(nxtSub, keyScratch)
			dst, ok := subsetIDs[k]
			if !ok {
				dst = len(subsets)
				if dst >= int(DeadDFAState) {
					return pureTrieDFA{}, errors.New("ragel: prefix trie DFA exceeds 65534 states")
				}
				subsets = append(subsets, nxtSub)
				stateOuts = append(stateOuts, nil)
				subsetIDs[k] = dst
			}
			flatTrans[rowStart+c] = dst
		}
	}

	numStates := len(subsets)
	dfa.enabled = true
	dfa.numStates = numStates
	dfa.outStart = make([]uint32, numStates)
	dfa.outEnd = make([]uint32, numStates)
	for st := 0; st < numStates; st++ {
		dfa.outStart[st] = uint32(len(dfa.outFlat))
		dfa.outFlat = append(dfa.outFlat, stateOuts[st]...)
		dfa.outEnd[st] = uint32(len(dfa.outFlat))
	}
	dfa.trans = make([]uint32, len(flatTrans))
	for i, dst := range flatTrans {
		if dst == int(DeadDFAState) {
			dfa.trans[i] = uint32(DeadDFAState)
		} else {
			v := uint32(dst)
			if dfa.outEnd[dst] > dfa.outStart[dst] {
				v |= 0x80000000
			}
			dfa.trans[i] = v
		}
	}
	return dfa, nil
}

type normalizedDFA struct {
	spec          parallelDFASpec
	numStates     int
	targets       []DFAState
	effIDs        []int
	effSlices     [][]compiledDFAEffect
	eofMap        map[DFAState][]compiledDFAEffect
	eligibleMerge bool
}

func convertDFAEffects(effs []DFAEffect) []compiledDFAEffect {
	if len(effs) == 0 {
		return nil
	}
	out := make([]compiledDFAEffect, len(effs))
	for i, e := range effs {
		out[i] = compiledDFAEffect{
			op:  e.op,
			id:  e.id,
			val: e.val,
			fn:  e.fn,
		}
	}
	return out
}

func compileDenseParallelDFA(nd *normalizedDFA) compiledParallelDFA {
	spec := nd.spec
	n := nd.numStates
	// Column compression for standalone DFA.
	sigMap := make(map[string]uint8, 64)
	var clsRep []byte
	var alphaMap [256]uint8
	sigBuf := make([]byte, 0, n*4)
	for b := 0; b < 256; b++ {
		sigBuf = sigBuf[:0]
		for s := 0; s < n; s++ {
			idx := s*256 + b
			t := nd.targets[idx]
			eid := nd.effIDs[idx]
			sigBuf = append(sigBuf, byte(t), byte(t>>8), byte(eid), byte(eid>>8))
		}
		sig := string(sigBuf)
		if cls, ok := sigMap[sig]; ok {
			alphaMap[b] = cls
		} else {
			cls := uint8(len(clsRep))
			sigMap[sig] = cls
			clsRep = append(clsRep, byte(b))
			alphaMap[b] = cls
		}
	}
	numClasses := len(clsRep)
	shift := uint8(0)
	for (1 << shift) < numClasses {
		shift++
	}
	stride := 1 << shift

	out := compiledParallelDFA{
		id:         spec.id,
		name:       spec.name,
		autoStart:  spec.autoStart,
		numStates:  n,
		alphaMap:   alphaMap,
		alphaShift: shift,
		trans:      make([]uint32, n*stride),
	}
	for i := range out.trans {
		out.trans[i] = uint32(DeadDFAState)
	}
	for s := 0; s < n; s++ {
		row := s * stride
		for c := 0; c < numClasses; c++ {
			rep := int(clsRep[c])
			idx := s*256 + rep
			nxt := nd.targets[idx]
			eid := nd.effIDs[idx]
			if eid == 0 {
				out.trans[row+c] = uint32(nxt)
			} else {
				es := uint32(len(out.effects))
				out.effects = append(out.effects, nd.effSlices[eid]...)
				ee := uint32(len(out.effects))
				eIdx := uint32(len(out.effTable))
				out.effTable = append(out.effTable, dfaTransWithEff{
					nextState: uint16(nxt),
					effStart:  es,
					effEnd:    ee,
				})
				out.trans[row+c] = 0x80000000 | eIdx
			}
		}
	}
	if len(nd.eofMap) > 0 {
		out.eofStart = make([]uint32, n)
		out.eofEnd = make([]uint32, n)
		for s := 0; s < n; s++ {
			if eofs := nd.eofMap[DFAState(s)]; len(eofs) > 0 {
				out.eofStart[s] = uint32(len(out.effects))
				out.effects = append(out.effects, eofs...)
				out.eofEnd[s] = uint32(len(out.effects))
			}
		}
	}
	return out
}

func encodeStateTupleKey(tup []DFAState, scratch []byte) (string, []byte) {
	need := len(tup) * 2
	if cap(scratch) < need {
		scratch = make([]byte, need)
	}
	buf := scratch[:need]
	for i, st := range tup {
		buf[i*2] = byte(st)
		buf[i*2+1] = byte(st >> 8)
	}
	return string(buf), scratch
}

func tryBuildProductDFA(bucket []normalizedDFA, maxStates int) (compiledProductDFA, bool) {
	k := len(bucket)
	if k == 0 {
		return compiledProductDFA{}, false
	}

	// Column equivalence across all components in bucket.
	sigMap := make(map[string]uint8, 64)
	var clsRep []byte
	var alphaMap [256]uint8
	sigBuf := make([]byte, 0, 128)
	for b := 0; b < 256; b++ {
		sigBuf = sigBuf[:0]
		for ci := 0; ci < k; ci++ {
			nd := &bucket[ci]
			for s := 0; s < nd.numStates; s++ {
				idx := s*256 + b
				t := nd.targets[idx]
				eid := nd.effIDs[idx]
				if t != DeadDFAState || eid != 0 {
					sigBuf = append(sigBuf, byte(ci), byte(s), byte(s>>8), byte(t), byte(t>>8), byte(eid), byte(eid>>8))
				}
			}
		}
		sig := string(sigBuf)
		if cls, ok := sigMap[sig]; ok {
			alphaMap[b] = cls
		} else {
			cls := uint8(len(clsRep))
			sigMap[sig] = cls
			clsRep = append(clsRep, byte(b))
			alphaMap[b] = cls
		}
	}
	numClasses := len(clsRep)
	shift := uint8(0)
	for (1 << shift) < numClasses {
		shift++
	}
	stride := 1 << shift

	// Reachable product state BFS.
	tuples := make([][]DFAState, 1, 64)
	tuples[0] = make([]DFAState, k) // all DFAStart (0)
	visited := make(map[string]int, 64)
	var keyScratch []byte
	k0, keyScratch := encodeStateTupleKey(tuples[0], keyScratch)
	visited[k0] = 0

	deadTuple := make([]DFAState, k)
	for i := 0; i < k; i++ {
		deadTuple[i] = DeadDFAState
	}
	deadKey, keyScratch := encodeStateTupleKey(deadTuple, keyScratch)

	var prod compiledProductDFA
	prod.compIDs = make([]DFAID, k)
	for i := 0; i < k; i++ {
		prod.compIDs[i] = bucket[i].spec.id
	}
	prod.alphaMap = alphaMap
	prod.alphaShift = shift
	prod.deadState = uint16(DeadDFAState)

	var transTmp []uint32
	nxtTuple := make([]DFAState, k)
	var edgeEff []compiledDFAEffect

	for u := 0; u < len(tuples); u++ {
		tup := tuples[u]
		rowStart := len(transTmp)
		transTmp = append(transTmp, make([]uint32, stride)...)
		for c := 0; c < stride; c++ {
			transTmp[rowStart+c] = uint32(u)
		}

		for c := 0; c < numClasses; c++ {
			rep := int(clsRep[c])
			edgeEff = edgeEff[:0]
			for ci := 0; ci < k; ci++ {
				sj := tup[ci]
				if sj == DeadDFAState {
					nxtTuple[ci] = DeadDFAState
					continue
				}
				nd := &bucket[ci]
				idx := int(sj)*256 + rep
				nxtTuple[ci] = nd.targets[idx]
				eid := nd.effIDs[idx]
				if eid != 0 {
					edgeEff = append(edgeEff, nd.effSlices[eid]...)
				}
			}
			var nk string
			nk, keyScratch = encodeStateTupleKey(nxtTuple, keyScratch)
			dst, ok := visited[nk]
			if !ok {
				dst = len(tuples)
				if dst >= maxStates {
					return compiledProductDFA{}, false
				}
				cp := make([]DFAState, k)
				copy(cp, nxtTuple)
				tuples = append(tuples, cp)
				visited[nk] = dst
				if nk == deadKey {
					prod.deadState = uint16(dst)
				}
			}
			if len(edgeEff) == 0 {
				transTmp[rowStart+c] = uint32(dst)
			} else {
				es := uint32(len(prod.effects))
				prod.effects = append(prod.effects, edgeEff...)
				ee := uint32(len(prod.effects))
				eIdx := uint32(len(prod.effTable))
				prod.effTable = append(prod.effTable, dfaTransWithEff{
					nextState: uint16(dst),
					effStart:  es,
					effEnd:    ee,
				})
				transTmp[rowStart+c] = 0x80000000 | eIdx
			}
		}
	}

	numStates := len(tuples)
	prod.numStates = numStates
	prod.trans = transTmp
	prod.stateTuple = make([]DFAState, numStates*k)
	hasAnyEOF := false
	for ci := 0; ci < k; ci++ {
		if len(bucket[ci].eofMap) > 0 {
			hasAnyEOF = true
			break
		}
	}
	prod.hasEOF = hasAnyEOF
	if hasAnyEOF {
		prod.eofStart = make([]uint32, numStates)
		prod.eofEnd = make([]uint32, numStates)
	}
	for st := 0; st < numStates; st++ {
		copy(prod.stateTuple[st*k:(st+1)*k], tuples[st])
		if hasAnyEOF {
			prod.eofStart[st] = uint32(len(prod.effects))
			for ci := 0; ci < k; ci++ {
				if tuples[st][ci] != DeadDFAState && len(bucket[ci].eofMap) > 0 {
					if eofs := bucket[ci].eofMap[tuples[st][ci]]; len(eofs) > 0 {
						prod.effects = append(prod.effects, eofs...)
					}
				}
			}
			prod.eofEnd[st] = uint32(len(prod.effects))
		}
	}
	if len(prod.effTable) == 0 && prod.deadState != uint16(DeadDFAState) &&
		(!prod.hasEOF || prod.eofStart[prod.deadState] == prod.eofEnd[prod.deadState]) {
		deadU32 := uint32(prod.deadState)
		var killMask [4]uint64
		for b := 0; b < 256; b++ {
			cls := int(prod.alphaMap[b])
			killsAll := true
			for s := 0; s < numStates; s++ {
				if prod.trans[(s<<shift)|cls] != deadU32 {
					killsAll = false
					break
				}
			}
			if killsAll {
				killMask[b>>6] |= uint64(1) << (b & 63)
			}
		}
		if killMask != [4]uint64{} {
			prod.killAllMask = killMask
			prod.killable = true
		}
	}
	if !prod.hasEOF {
		var entryMask, effectMask [4]uint64
		for b := 0; b < 256; b++ {
			cls := int(prod.alphaMap[b])
			v0 := prod.trans[cls]
			if v0&0x80000000 != 0 || (uint16(v0) != 0 && uint16(v0) != prod.deadState) {
				entryMask[b>>6] |= uint64(1) << (b & 63)
			}
			for s := 0; s < numStates; s++ {
				if prod.trans[(s<<shift)|cls]&0x80000000 != 0 {
					effectMask[b>>6] |= uint64(1) << (b & 63)
					break
				}
			}
		}
		all := [4]uint64{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}
		if entryMask != all || effectMask != all {
			prod.entryMask = entryMask
			prod.effectMask = effectMask
			prod.noEffectPrunable = true
		}
	}
	return prod, true
}

func compileParallelAndProductDFAs(specs []parallelDFASpec) (
	prodDFAs []compiledProductDFA,
	standaloneDFAs []compiledParallelDFA,
	dfaAutoStartMask uint64,
	standaloneAutoMask uint64,
	dfaToStandalone [MaxParallelDFAs]int8,
	prodOfDFA [MaxParallelDFAs]int8,
	prodSlotOfDFA [MaxParallelDFAs]int8,
) {
	for i := range dfaToStandalone {
		dfaToStandalone[i] = -1
		prodOfDFA[i] = -1
		prodSlotOfDFA[i] = -1
	}
	if len(specs) == 0 {
		return
	}

	targeted := make([]bool, len(specs))
	for _, sp := range specs {
		for _, effs := range sp.transEff {
			for _, e := range effs {
				if e.op == dfaEffEnterDFA || e.op == dfaEffRestartDFA {
					if int(e.id) < len(targeted) {
						targeted[e.id] = true
					}
				}
			}
		}
		for _, eof := range sp.eofEntries {
			for _, e := range eof.effects {
				if e.op == dfaEffEnterDFA || e.op == dfaEffRestartDFA {
					if int(e.id) < len(targeted) {
						targeted[e.id] = true
					}
				}
			}
		}
	}

	norms := make([]normalizedDFA, len(specs))
	var effSigBuf []byte
	for i, sp := range specs {
		n := int(sp.numStates)
		if n <= 0 {
			n = 1
		}
		targets := make([]DFAState, n*256)
		for idx := range targets {
			targets[idx] = DeadDFAState
		}
		effIDs := make([]int, n*256)
		effIntern := make(map[string]int, 16)
		effSlices := make([][]compiledDFAEffect, 1, 16) // 0 = empty

		canMerge := sp.autoStart && !targeted[i]
		for k, to := range sp.transTarget {
			if int(k.from) < n {
				targets[int(k.from)*256+int(k.b)] = to
			}
		}
		for k, effs := range sp.transEff {
			if int(k.from) >= n || len(effs) == 0 {
				continue
			}
			effSigBuf = effSigBuf[:0]
			for _, e := range effs {
				if e.op == dfaEffAction || e.op == dfaEffPark || e.op == dfaEffEnterDFA || e.op == dfaEffRestartDFA || e.op == dfaEffEnterSub {
					canMerge = false
				}
				if e.op == dfaEffAction {
					// Func pointers cannot be compared bytewise into canonical IDs cleanly; assign unique key per edge.
					effSigBuf = append(effSigBuf, 0xff, byte(k.from), byte(k.from>>8), k.b)
					break
				}
				effSigBuf = append(effSigBuf, byte(e.op), byte(e.id), byte(e.id>>8), byte(e.val), byte(e.val>>8), byte(e.val>>16), byte(e.val>>24))
			}
			var eid int
			if len(effSigBuf) > 0 && effSigBuf[0] == 0xff {
				eid = len(effSlices)
				effSlices = append(effSlices, convertDFAEffects(effs))
			} else {
				sig := string(effSigBuf)
				if existing, ok := effIntern[sig]; ok {
					eid = existing
				} else {
					eid = len(effSlices)
					effIntern[sig] = eid
					effSlices = append(effSlices, convertDFAEffects(effs))
				}
			}
			effIDs[int(k.from)*256+int(k.b)] = eid
		}

		var eofMap map[DFAState][]compiledDFAEffect
		if len(sp.eofEntries) > 0 {
			eofMap = make(map[DFAState][]compiledDFAEffect, len(sp.eofEntries))
			for _, ent := range sp.eofEntries {
				if int(ent.state) >= n || len(ent.effects) == 0 {
					continue
				}
				for _, e := range ent.effects {
					if e.op == dfaEffAction || e.op == dfaEffPark || e.op == dfaEffEnterDFA || e.op == dfaEffRestartDFA || e.op == dfaEffEnterSub {
						canMerge = false
					}
				}
				eofMap[ent.state] = append(eofMap[ent.state], convertDFAEffects(ent.effects)...)
			}
		}

		norms[i] = normalizedDFA{
			spec:          sp,
			numStates:     n,
			targets:       targets,
			effIDs:        effIDs,
			effSlices:     effSlices,
			eofMap:        eofMap,
			eligibleMerge: canMerge,
		}
		if sp.autoStart {
			dfaAutoStartMask |= uint64(1) << sp.id
		}
	}

	const maxProductStates = 512
	var curBucket []normalizedDFA
	var curProd compiledProductDFA
	hasCurProd := false

	flushProduct := func() {
		if !hasCurProd {
			return
		}
		prodDFAs = append(prodDFAs, curProd)
		curBucket = curBucket[:0]
		hasCurProd = false
	}

	addStandalone := func(nd *normalizedDFA) {
		sIdx := len(standaloneDFAs)
		standaloneDFAs = append(standaloneDFAs, compileDenseParallelDFA(nd))
		dfaToStandalone[nd.spec.id] = int8(sIdx)
		if nd.spec.autoStart {
			standaloneAutoMask |= uint64(1) << nd.spec.id
		}
	}

	for i := range norms {
		nd := norms[i]
		if !nd.eligibleMerge {
			addStandalone(&nd)
			continue
		}
		candBucket := append(curBucket, nd)
		if candProd, ok := tryBuildProductDFA(candBucket, maxProductStates); ok {
			curBucket = candBucket
			curProd = candProd
			hasCurProd = true
			continue
		}
		flushProduct()
		soloBucket := []normalizedDFA{nd}
		if soloProd, ok := tryBuildProductDFA(soloBucket, maxProductStates); ok {
			curBucket = soloBucket
			curProd = soloProd
			hasCurProd = true
		} else {
			addStandalone(&nd)
		}
	}
	flushProduct()
	prodDFAs = packTwoProducts(norms, prodDFAs, maxProductStates)
	for ix, p := range prodDFAs {
		for slot, id := range p.compIDs {
			prodOfDFA[id] = int8(ix)
			prodSlotOfDFA[id] = int8(slot)
		}
	}
	return
}

// ==================== Unified Stream Compiler Integration ====================

type unwrappedRuleProps struct {
	guards  []guardSpec
	actions []ActionFunc
	flags   []FlagID
	slots   []slotDelta
	cat     int
}

func unwrapRuleModifiers(e Expr) (Expr, unwrappedRuleProps) {
	props := unwrappedRuleProps{cat: -1}
	for e != nil {
		switch x := e.(type) {
		case *flagWrapExpr:
			props.flags = append(props.flags, x.flag)
			e = x.inner
		case *countWrapExpr:
			props.slots = append(props.slots, slotDelta{slot: x.slot, delta: x.delta})
			e = x.inner
		case *actionWrapExpr:
			if x.fn != nil {
				props.actions = append(props.actions, x.fn)
			}
			e = x.inner
		case *guardWrapExpr:
			if x.kind != guardNone {
				props.guards = append(props.guards, guardSpec{
					kind:     x.kind,
					argByte:  x.argByte,
					argReg:   x.argReg,
					argLimit: x.argLimit,
					argMask:  x.argMask,
				})
			}
			e = x.inner
		case *catWrapExpr:
			if props.cat < 0 {
				props.cat = int(x.cat)
			}
			e = x.inner
		case *stepCombExpr:
			e = x.inner
		default:
			return e, props
		}
	}
	return nil, props
}

func (b *Builder) hasMachineRules() bool {
	if len(b.parallelDFAs) > 0 || len(b.trackStateSpecs) > 0 || len(b.windows) > 0 || b.prefixTally != nil {
		return true
	}
	for _, ms := range b.machines {
		if len(ms.rules) > 0 || len(ms.prefixes) > 0 || len(ms.lineStarts) > 0 || len(ms.suffixes) > 0 || ms.onAnyByte != nil || ms.onEOF != nil {
			return true
		}
	}
	return false
}

func (b *Builder) compileStreaming(opts ...minirehs.Option) (*Program, error) {
	b.ensureMachine(MachineMain)

	cs := &compilerState{
		internMap: make(map[patternKey]minirehs.PatternID, 128),
	}

	type rawBindTask struct {
		mid     MachineID
		pid     minirehs.PatternID
		binding patBinding
	}
	var bindTasks []rawBindTask
	var entryTable []entryEdge
	var advanceTable []advanceEdge

	// Recursively compile a checkpoint/gate/standalone rule expression into physical patterns + bindings
	var compileExprInto func(mid MachineID, e Expr, inheritedCat int, gOp gateOp, gFlag ContextFlag, accProps unwrappedRuleProps) ([]minirehs.PatternID, error)
	compileExprInto = func(mid MachineID, e Expr, inheritedCat int, gOp gateOp, gFlag ContextFlag, accProps unwrappedRuleProps) ([]minirehs.PatternID, error) {
		if e == nil {
			return nil, nil
		}
		core, localProps := unwrapRuleModifiers(e)
		if core == nil {
			return nil, nil
		}
		cat := inheritedCat
		if localProps.cat >= 0 {
			cat = localProps.cat
		}
		var merged unwrappedRuleProps
		merged.cat = cat
		merged.guards = append(append([]guardSpec(nil), accProps.guards...), localProps.guards...)
		merged.actions = append(append([]ActionFunc(nil), localProps.actions...), accProps.actions...)
		merged.flags = append(append([]FlagID(nil), accProps.flags...), localProps.flags...)
		merged.slots = append(append([]slotDelta(nil), accProps.slots...), localProps.slots...)

		// If core is Alt(...), distribute wrappers across branches
		if alt, ok := core.(*altCombExpr); ok {
			var out []minirehs.PatternID
			seen := make(map[minirehs.PatternID]bool, len(alt.branches))
			for _, br := range alt.branches {
				sub, err := compileExprInto(mid, br, cat, gOp, gFlag, merged)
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
		}

		// Compile leaf node (Lit, Re, or fusible Seq)
		var pid minirehs.PatternID
		var err error
		// The same physical match can serve independent guarded and
		// unguarded rules. Only unconditional effects belong to its default
		// binding. A vetoable action has the same ownership as a guard.
		conditional := len(merged.guards) > 0 || len(merged.actions) > 0
		intern := func(expr string, flags minirehs.Flag, category int) (minirehs.PatternID, error) {
			if conditional {
				return cs.intern(expr, flags, -1, gateNone, 0)
			}
			return cs.intern(expr, flags, category, gOp, gFlag)
		}
		switch x := core.(type) {
		case *litAtomExpr:
			expr, err2 := buildFactoredLiteralRegex(x.lits)
			if err2 != nil {
				return nil, err2
			}
			var fl minirehs.Flag
			if x.caseless {
				fl |= minirehs.FlagCaseless
			}
			pid, err = intern(expr, fl, cat)
		case *regexAtomExpr:
			pid, err = intern(x.expr, x.flags, cat)
		case *seqCombExpr:
			fused, fl, fusedCat, ok := fuseSubgraphRegex(x, cat)
			if !ok || !canCompileStreamingPattern(fused, fl) {
				if leftSeq, rightSeq, splitOK := splitSeqBranch(x); splitOK {
					subL, errL := compileExprInto(mid, leftSeq, cat, gOp, gFlag, merged)
					if errL != nil {
						return nil, errL
					}
					subR, errR := compileExprInto(mid, rightSeq, cat, gOp, gFlag, merged)
					if errR != nil {
						return nil, errR
					}
					out := make([]minirehs.PatternID, 0, len(subL)+len(subR))
					seen := make(map[minirehs.PatternID]bool, len(subL)+len(subR))
					for _, p := range subL {
						if !seen[p] {
							seen[p] = true
							out = append(out, p)
						}
					}
					for _, p := range subR {
						if !seen[p] {
							seen[p] = true
							out = append(out, p)
						}
					}
					return out, nil
				}
			}
			if !ok {
				return nil, errors.New("ragel: unfusible Seq inside single step (wrap inner items with Step or keep Gap <= 48)")
			}
			cat = fusedCat
			pid, err = cs.intern(fused, fl, cat, gOp, gFlag)
		default:
			return nil, fmt.Errorf("ragel: unsupported checkpoint expression %T", core)
		}
		if err != nil {
			return nil, err
		}

		if mid != MachineMain || conditional || len(merged.flags) > 0 || len(merged.slots) > 0 {
			var pb patBinding
			pb.guards = merged.guards
			pb.actions = merged.actions
			pb.flags = merged.flags
			pb.slots = merged.slots
			pb.gOp = gOp
			pb.gFlag = gFlag
			if cat >= 0 && cat < MaxCategories {
				pb.primaryCat = uint8(cat) + 1
			}
			bindTasks = append(bindTasks, rawBindTask{mid: mid, pid: pid, binding: pb})
		}
		if conditional {
			// Do not also install an unconditional edge for this branch.
			return nil, nil
		}
		return []minirehs.PatternID{pid}, nil
	}

	// 1. Gates (in MachineMain)
	for _, g := range b.gates {
		first := len(bindTasks)
		pids, err := compileExprInto(MachineMain, g.expr, -1, g.op, g.flag, unwrappedRuleProps{cat: -1})
		if err != nil {
			return nil, fmt.Errorf("ragel.Compile gate(flag=0x%x): %w", g.flag, err)
		}
		if len(pids) == 0 && first == len(bindTasks) {
			return nil, fmt.Errorf("ragel.Compile gate(flag=0x%x): produced 0 patterns", g.flag)
		}
	}

	// 2. Chains (in MachineMain)
	numChains := len(b.chains)
	allSteps := make([][]compiledStep, numChains)
	chainNames := make([]string, numChains)
	chainGroups := make([]CategoryID, numChains)
	totalSteps := make([]uint8, numChains)
	invTotalSteps := make([]float32, numChains)
	chainStepBase := make([]uint32, numChains)
	chainOptMask := make([]uint32, numChains)
	totalSlots := 0

	for ci, ch := range b.chains {
		chainNames[ci] = ch.name
		chainGroups[ci] = ch.group

		var rawItems []Expr
		flattenTopSeq(ch.steps, &rawItems)

		var steps []compiledStep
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
			first := len(bindTasks)
			pids, err := compileExprInto(MachineMain, target, -1, gateNone, 0, unwrappedRuleProps{cat: -1})
			if err != nil {
				return nil, fmt.Errorf("ragel.Compile chain %q: %w", ch.name, err)
			}
			if len(pids) == 0 && first == len(bindTasks) {
				continue
			}
			gap := pendingGap
			if len(steps) == 0 && !hasExplicitGap {
				gap = 0
			}
			// A guarded alternative owns its own slice of the transition
			// table. Other alternatives can still use the shared fast path.
			for j := first; j < len(bindTasks); j++ {
				binding := &bindTasks[j].binding
				if len(binding.guards) == 0 && len(binding.actions) == 0 {
					continue
				}
				if len(steps) == 0 {
					binding.entryStart = uint32(len(entryTable))
					entryTable = append(entryTable, entryEdge{chainID: ChainID(ci)})
					binding.entryEnd = uint32(len(entryTable))
				} else {
					binding.advanceStart = uint32(len(advanceTable))
					advanceTable = append(advanceTable, advanceEdge{chainID: ChainID(ci), stepIdx: uint8(len(steps)), maxGap: gap})
					binding.advanceEnd = uint32(len(advanceTable))
				}
			}
			steps = append(steps, compiledStep{pids: pids, maxGap: gap, optional: isOpt})
			pendingGap = DefaultMaxGap
			hasExplicitGap = false
		}
		if len(steps) == 0 {
			return nil, fmt.Errorf("ragel.Compile chain %q has 0 executable steps", ch.name)
		}
		if len(steps) > 31 {
			return nil, fmt.Errorf("ragel.Compile chain %q exceeds 31 steps (%d)", ch.name, len(steps))
		}
		allSteps[ci] = steps
		L := len(steps)
		totalSteps[ci] = uint8(L)
		invTotalSteps[ci] = 1.0 / float32(L)
		chainStepBase[ci] = uint32(totalSlots)
		totalSlots += L

		var optMask uint32
		for si, st := range steps {
			if st.optional {
				optMask |= 1 << uint(si)
			}
		}
		chainOptMask[ci] = optMask
	}

	// 3. Machine-scoped standalone rules (Flag / Count / Action)
	for _, ms := range b.machines {
		for _, r := range ms.rules {
			first := len(bindTasks)
			if _, err := compileExprInto(ms.id, r.expr, -1, gateNone, 0, unwrappedRuleProps{cat: -1}); err != nil {
				return nil, fmt.Errorf("ragel.Compile machine %q: %w", ms.name, err)
			}
			// Only lower the builder's own action. A decorated expression
			// with other effects retains the ordinary Go callback.
			if r.captureEnd != 0 || r.restartDFA != 0 || r.flagTest {
				for k := first; k < len(bindTasks); k++ {
					pb := &bindTasks[k].binding
					if len(pb.actions) == 1 && len(pb.slots) == 0 && len(pb.flags) == 0 && pb.gOp == gateNone && pb.primaryCat == 0 {
						pb.captureEnd = r.captureEnd
						pb.captureCount = r.captureCount
						pb.captureCap = r.captureCap
						pb.restartDFA = r.restartDFA
						pb.flagTest = r.flagTest
						pb.flagTestID = r.flagTestID
						pb.flagTestFn = r.flagTestFn
					}
				}
			}
		}
	}

	// Build flat CSR entryTable / advanceTable for MachineMain chains
	numPats := len(cs.patterns)
	perPatEntries := make([][]entryEdge, numPats)
	perPatAdvances := make([][]advanceEdge, numPats)
	for ci, steps := range allSteps {
		cid := ChainID(ci)
		for si := 0; si < len(steps); si++ {
			if si == 0 {
				for _, pid := range steps[0].pids {
					perPatEntries[pid] = appendUniqueEntry(perPatEntries[pid], entryEdge{chainID: cid})
				}
			} else {
				for _, pid := range steps[si].pids {
					perPatAdvances[pid] = append(perPatAdvances[pid], advanceEdge{
						chainID: cid,
						stepIdx: uint8(si),
						maxGap:  steps[si].maxGap,
					})
				}
			}
		}
	}
	appendRanges := func(pid int) {
		ents := perPatEntries[pid]
		advs := perPatAdvances[pid]
		sort.Slice(advs, func(i, j int) bool {
			if advs[i].chainID != advs[j].chainID {
				return advs[i].chainID < advs[j].chainID
			}
			return advs[i].stepIdx > advs[j].stepIdx
		})
		cs.metas[pid].entryStart = uint32(len(entryTable))
		entryTable = append(entryTable, ents...)
		cs.metas[pid].entryEnd = uint32(len(entryTable))
		cs.metas[pid].advanceStart = uint32(len(advanceTable))
		advanceTable = append(advanceTable, advs...)
		cs.metas[pid].advanceEnd = uint32(len(advanceTable))
	}

	for pid := range cs.metas {
		appendRanges(pid)
	}

	// Attempt to compile ALL machines natively via pure-Go AC DFA + Glushkov NFAs!
	numMachines := len(b.machines)
	if numMachines > 1 && (len(b.endings) != 0 || b.viewTerms.scopes != nil || b.viewTerms.envelope != nil || len(b.viewTerms.bindings) != 0) {
		return nil, fmt.Errorf("ragel: terminal observations require an uninterrupted track")
	}
	hasExtraStreamFeatures := b.viewTerms.scopes != nil || b.viewTerms.envelope != nil || len(b.endings) != 0 || numMachines > 1 || b.numFlags > 0 || b.numSlots > 0 || b.numRegs > 0 || len(bindTasks) > 0 || len(b.parallelDFAs) > 0 || len(b.trackStateSpecs) > 0
	for _, ms := range b.machines {
		if ms.onAnyByte != nil || ms.onEOF != nil || len(ms.prefixes) > 0 || len(ms.lineStarts) > 0 || len(ms.suffixes) > 0 {
			hasExtraStreamFeatures = true
		}
	}

	machines := make([]compiledMachine, numMachines)
	maxGlushkov := 0
	canStreamNatively := true
	var failedPatID minirehs.PatternID
	var failedExpr string

	// Group bindings by machine
	perMachinePats := make([]map[minirehs.PatternID]uint16, numMachines)
	perMachinePatOrder := make([][]minirehs.PatternID, numMachines)
	perMachineBinds := make([][][]patBinding, numMachines)
	for mid := 0; mid < numMachines; mid++ {
		perMachinePats[mid] = make(map[minirehs.PatternID]uint16)
	}
	getLocalPat := func(mid MachineID, pid minirehs.PatternID) uint16 {
		m := perMachinePats[mid]
		if lidx, ok := m[pid]; ok {
			return lidx
		}
		lidx := uint16(len(perMachinePatOrder[mid]))
		m[pid] = lidx
		perMachinePatOrder[mid] = append(perMachinePatOrder[mid], pid)
		perMachineBinds[mid] = append(perMachineBinds[mid], nil)
		return lidx
	}

	// Unconditional effects share a single default binding.
	for pid := 0; pid < numPats; pid++ {
		pm := cs.metas[pid]
		hasMainChainOrGate := pm.gOp != gateNone || pm.primaryCat != 0 || pm.entryEnd > pm.entryStart || pm.advanceEnd > pm.advanceStart
		if hasMainChainOrGate {
			lidx := getLocalPat(MachineMain, minirehs.PatternID(pid))
			perMachineBinds[MachineMain][lidx] = append(perMachineBinds[MachineMain][lidx], patBinding{
				gOp:          pm.gOp,
				gFlag:        pm.gFlag,
				primaryCat:   pm.primaryCat,
				entryStart:   pm.entryStart,
				entryEnd:     pm.entryEnd,
				advanceStart: pm.advanceStart,
				advanceEnd:   pm.advanceEnd,
			})
		}
	}

	// Attach explicit Flag/Count/Action/Guard rule bindings to their machine
	for _, bt := range bindTasks {
		lidx := getLocalPat(bt.mid, bt.pid)
		if bt.mid == MachineMain && len(bt.binding.guards) == 0 && len(bt.binding.actions) == 0 && len(perMachineBinds[bt.mid][lidx]) > 0 {
			dst := &perMachineBinds[bt.mid][lidx][0]
			if len(dst.guards) == 0 && len(dst.actions) == 0 {
				dst.flags = append(dst.flags, bt.binding.flags...)
				dst.slots = append(dst.slots, bt.binding.slots...)
				if dst.primaryCat == 0 {
					dst.primaryCat = bt.binding.primaryCat
				}
				continue
			}
		}
		perMachineBinds[bt.mid][lidx] = append(perMachineBinds[bt.mid][lidx], bt.binding)
	}

	// When a literal occurs at several checkpoints the old frontier
	// must be advanced before an earlier step can overwrite it.
	for i, binds := range perMachineBinds[MachineMain] {
		perMachineBinds[MachineMain][i] = orderCheckpointBindings(binds, advanceTable)
	}

	// ScanAllMatches and EvalSegmentMatches intentionally expose raw
	// physical matches. Preserve their original unfiltered transition
	// ranges separately from the guarded streaming bindings above.
	rawEdges := make([]bool, numPats)
	for _, bt := range bindTasks {
		pb := bt.binding
		if bt.mid != MachineMain || (len(pb.guards) == 0 && len(pb.actions) == 0) {
			continue
		}
		pm := &cs.metas[bt.pid]
		if pb.primaryCat != 0 {
			pm.catMask |= 1 << (pb.primaryCat - 1)
			if pm.primaryCat == 0 {
				pm.primaryCat = pb.primaryCat
			}
		}
		if pb.gOp != gateNone {
			pm.gOp = pb.gOp
			pm.gFlag |= pb.gFlag
		}
		if pb.entryStart == pb.entryEnd && pb.advanceStart == pb.advanceEnd {
			continue
		}
		pid := int(bt.pid)
		rawEdges[pid] = true
		if pb.entryStart != pb.entryEnd {
			perPatEntries[pid] = appendUniqueEntry(perPatEntries[pid], entryTable[pb.entryStart])
		} else if adv := advanceTable[pb.advanceStart]; !slices.Contains(perPatAdvances[pid], adv) {
			perPatAdvances[pid] = append(perPatAdvances[pid], adv)
		}
	}
	for pid, changed := range rawEdges {
		if changed {
			appendRanges(pid)
		}
	}

	// Build AC DFA + Glushkov NFA table for each machine
	for mid, ms := range b.machines {
		cm := &machines[mid]
		cm.id = ms.id
		cm.name = ms.name
		cm.onAnyByte = ms.onAnyByte
		cm.onEOF = ms.onEOF
		cm.localPatBinds = perMachineBinds[mid]
		cm.localPatGlobal = perMachinePatOrder[mid]

		var acItems []acItem

		for lidx, pid := range perMachinePatOrder[mid] {
			pat := cs.patterns[pid]
			// 1. Check pure literal decomposition
			if lits, ok := extractPureLiterals(pat.Expr, pat.Flags); ok {
				for _, lc := range lits {
					acItems = append(acItems, acItem{
						keyBytes: lc.bytes,
						entry: acOutEntry{
							isGlushkov: false,
							caseExact:  lc.caseExact,
							litLen:     uint16(len(lc.bytes)),
							targetIdx:  uint16(lidx),
							rawBytes: func() []byte {
								if lc.caseExact {
									return lc.bytes
								}
								return nil
							}(),
						},
					})
				}
				continue
			}

			// 2. Compile byte-level Glushkov NFA
			gp, root, ok := compileGlushkovPattern(pat.Expr, pat.Flags, uint16(lidx))
			if !ok {
				canStreamNatively = false
				failedPatID = pid
				failedExpr = pat.Expr
				break
			}
			gIdx := uint16(len(cm.glushkovs))
			if prefs, prefOK := extractGlushkovPrefTriggers(root, &gp, b.runePrefixes); prefOK {
				gp.acTriggered = true
				for _, pr := range prefs {
					acItems = append(acItems, acItem{
						keyBytes: pr.litBytes,
						entry: acOutEntry{
							isGlushkov:    true,
							caseExact:     pr.caseExact,
							hasPreClass:   pr.hasPreClass,
							instantAccept: pr.instantAccept,
							hasCondAccept: pr.hasCondAccept,
							canContinue:   pr.canContinue,
							leadZW:        pr.leadZW,
							nword:         uint8(gp.nword),
							litLen:        uint16(len(pr.litBytes)),
							targetIdx:     gIdx,
							rawBytes: func() []byte {
								if pr.caseExact {
									return pr.litBytes
								}
								return nil
							}(),
							preClass:  pr.preClass,
							initWords: pr.initWords,
						},
					})
				}
			} else {
				// Dormant starter-byte wake-up (e.g. <\s*script or ['")`]...)
				gp.acTriggered = false
				var firstB [256]bool
				if gp.single {
					for b := 0; b < 256; b++ {
						if (gp.reach1[b] & gp.first1) != 0 {
							firstB[b] = true
						}
					}
					for _, cf := range gp.condFirst {
						cfBits := cf.bits[0]
						for b := 0; b < 256; b++ {
							if (gp.reach1[b] & cfBits) != 0 {
								firstB[b] = true
							}
						}
					}
				} else {
					for b := 0; b < 256; b++ {
						base := b * gp.nword
						hit := false
						for w := 0; w < gp.nword; w++ {
							if (gp.reachFlat[base+w] & gp.first[w]) != 0 {
								hit = true
								break
							}
						}
						if !hit {
							for _, cf := range gp.condFirst {
								for w := 0; w < gp.nword; w++ {
									if (gp.reachFlat[base+w] & cf.bits[w]) != 0 {
										hit = true
										break
									}
								}
								if hit {
									break
								}
							}
						}
						if hit {
							firstB[b] = true
						}
					}
				}
				var emptyInit [8]uint64
				if !gp.hasZW {
					emptyInit = gp.first
				}
				nw := gp.nword
				maxAllFirst := gp.first
				for _, cf := range gp.condFirst {
					orBits(&maxAllFirst, &cf.bits, nw)
				}
				for b := 0; b < 256; b++ {
					if firstB[b] {
						var maxInit [8]uint64
						if gp.single {
							maxInit[0] = maxAllFirst[0] & gp.reach1[b]
						} else {
							base := b * nw
							for w := 0; w < nw; w++ {
								maxInit[w] = maxAllFirst[w] & gp.reachFlat[base+w]
							}
						}
						canAcc1 := false
						for w := 0; w < nw; w++ {
							if (maxInit[w] & gp.lastAny[w]) != 0 {
								canAcc1 = true
								break
							}
						}
						if !canAcc1 && gp.hasZW {
							for _, ca := range gp.condAccept {
								for w := 0; w < nw; w++ {
									if (maxInit[w] & ca.bits[w]) != 0 {
										canAcc1 = true
										break
									}
								}
								if canAcc1 {
									break
								}
							}
						}
						var nextValid [4]uint64
						if !canAcc1 {
							var maxNextPos [8]uint64
							for w := 0; w < nw; w++ {
								m := maxInit[w]
								for m != 0 {
									bit := bits.TrailingZeros64(m)
									m &= m - 1
									pos := w*64 + bit
									orBits(&maxNextPos, &gp.follow[pos], nw)
									if gp.hasZW && pos < len(gp.condFollow) {
										for _, cf := range gp.condFollow[pos] {
											orBits(&maxNextPos, &cf.bits, nw)
										}
									}
								}
							}
							for b2 := 0; b2 < 256; b2++ {
								if gp.single {
									if (maxNextPos[0] & gp.reach1[b2]) != 0 {
										nextValid[b2>>6] |= uint64(1) << (b2 & 63)
									}
								} else {
									base2 := b2 * nw
									for w := 0; w < nw; w++ {
										if (maxNextPos[w] & gp.reachFlat[base2+w]) != 0 {
											nextValid[b2>>6] |= uint64(1) << (b2 & 63)
											break
										}
									}
								}
							}
						}
						cm.starterMask[b>>6] |= uint64(1) << (b & 63)
						if canAcc1 {
							cm.starterAccept1Mask[b>>6] |= uint64(1) << (b & 63)
						}
						cm.starters[b] = append(cm.starters[b], starterTrigger{
							gIdx:       gIdx,
							initBits:   emptyInit,
							hasZW:      gp.hasZW,
							canAccept1: canAcc1,
							nextValid:  nextValid,
						})
					}
				}
			}
			cm.glushkovs = append(cm.glushkovs, gp)
		}
		cm.compileStarterPairs()
		if !canStreamNatively {
			break
		}

		// Build per-machine SOI / TrimSOI / ExactTrim / SOL prefix-tree DFAs and TrimSuffixFlag AC entries.
		if len(ms.prefixes) > 0 {
			var rawSOIItems, trimSOIItems []trieBuildItem
			exactMap := make(map[FlagID]uint8)
			for _, pr := range ms.prefixes {
				tm := pr.tracks
				if tm == 0 {
					tm = TrackMaskAll
				}
				out := trieOutEntry{
					enterDFA:  pr.enterDFA,
					skipSub:   pr.skipSub,
					exactTrim: pr.exactTrim,
					hasFlag:   pr.hasFlag && !pr.exactTrim,
					trackMask: uint8(tm),
					flag:      pr.flag,
					maxLen:    pr.maxLen,
					fn:        pr.fn,
				}
				if pr.exactTrim {
					eb, ok := exactMap[pr.flag]
					if !ok {
						if len(cm.exactFlagMap) >= MaxPendingFlags {
							return nil, fmt.Errorf("ragel.Compile: machine %q exceeds MaxPendingFlags (%d) exactTrim rules", ms.name, MaxPendingFlags)
						}
						eb = uint8(len(cm.exactFlagMap))
						cm.exactFlagMap = append(cm.exactFlagMap, pr.flag)
						exactMap[pr.flag] = eb
					}
					out.exactBit = eb
				}
				for _, lit := range pr.lits {
					if lit == "" {
						continue
					}
					item := trieBuildItem{lit: lit, caseless: pr.caseless, out: out}
					if pr.mode == PrefixTrimSOI || pr.exactTrim {
						trimSOIItems = append(trimSOIItems, item)
					} else {
						rawSOIItems = append(rawSOIItems, item)
					}
				}
			}
			var errTrie error
			if len(rawSOIItems) > 0 {
				cm.rawSOITrie, errTrie = buildPureTrieDFA(rawSOIItems)
				if errTrie != nil {
					return nil, errTrie
				}
			}
			if len(trimSOIItems) > 0 {
				cm.trimSOITrie, errTrie = buildPureTrieDFA(trimSOIItems)
				if errTrie != nil {
					return nil, errTrie
				}
			}
		}

		if len(ms.lineStarts) > 0 {
			var solStrictItems, solIndentItems []trieBuildItem
			afterBreakOnly := true
			for _, ls := range ms.lineStarts {
				tm := ls.tracks
				if tm == 0 {
					tm = TrackMaskAll
				}
				out := trieOutEntry{
					afterBreak: ls.afterBreak,
					enterDFA:   ls.enterDFA,
					hasFlag:    ls.hasFlag,
					trackMask:  uint8(tm),
					flag:       ls.flag,
					fn:         ls.fn,
				}
				for _, lit := range ls.lits {
					if lit == "" {
						continue
					}
					item := trieBuildItem{lit: lit, caseless: ls.caseless, out: out}
					if ls.allowLeadingWS {
						solIndentItems = append(solIndentItems, item)
					} else {
						solStrictItems = append(solStrictItems, item)
						afterBreakOnly = afterBreakOnly && ls.afterBreak
					}
				}
			}
			var errTrie error
			if len(solStrictItems) > 0 {
				cm.solStrictTrie, errTrie = buildPureTrieDFA(solStrictItems)
				cm.solStrictTrie.afterBreakOnly = afterBreakOnly
				if errTrie != nil {
					return nil, errTrie
				}
			}
			if len(solIndentItems) > 0 {
				cm.solIndentTrie, errTrie = buildPureTrieDFA(solIndentItems)
				if errTrie != nil {
					return nil, errTrie
				}
			}
		}

		if len(ms.suffixes) > 0 {
			suffixMap := make(map[FlagID]uint8)
			for _, sr := range ms.suffixes {
				sb, ok := suffixMap[sr.flag]
				if !ok {
					if len(cm.suffixFlagMap) >= MaxPendingFlags {
						return nil, fmt.Errorf("ragel.Compile: machine %q exceeds MaxPendingFlags (%d) trimSuffix rules", ms.name, MaxPendingFlags)
					}
					sb = uint8(len(cm.suffixFlagMap))
					cm.suffixFlagMap = append(cm.suffixFlagMap, sr.flag)
					suffixMap[sr.flag] = sb
				}
				for _, lit := range sr.lits {
					if lit == "" {
						continue
					}
					kb := []byte(lit)
					var rawB []byte
					if !sr.caseless {
						rawB = kb
					}
					cm.hasTrimSuffixes = true
					acItems = append(acItems, acItem{
						keyBytes: kb,
						entry: acOutEntry{
							isTrimSuffix: true,
							caseExact:    !sr.caseless,
							suffixBit:    sb,
							litLen:       uint16(len(kb)),
							rawBytes:     rawB,
						},
					})
				}
			}
		}

		acItems = b.addEndings(acItems)
		acItems = b.viewTerms.augment(acItems)
		cm.ac = buildACDFA(acItems, b.acLookbehind && numMachines == 1 && cm.onAnyByte == nil)
		if (b.viewTerms.pctLimit != 0 || b.viewTerms.jsonLimit != 0 || b.viewTerms.envelope != nil && b.viewTerms.envelope.escaped) && cm.ac.viewBits == nil {
			cm.ac.viewBits = make([]uint64, cm.ac.numStates)
		}
		cm.ac.endings = append([]endingBinding(nil), b.endings...)
		if len(cm.glushkovs) > maxGlushkov {
			maxGlushkov = len(cm.glushkovs)
		}
	}

	if !canStreamNatively {
		if hasExtraStreamFeatures {
			return nil, fmt.Errorf("ragel.Compile: pattern %d (%q) exceeds streaming Glushkov bounds while sub-machines/actions are active", failedPatID, failedExpr)
		}
		// Fallback to legacy minirehs.Compile (e.g. PCRE2 lookaround/backref or >512 byte positions)
		compileOpts := make([]minirehs.Option, 0, len(opts)+2)
		compileOpts = append(compileOpts, minirehs.WithBackend(minirehs.BackendMVS))
		compileOpts = append(compileOpts, opts...)
		compileOpts = append(compileOpts, minirehs.WithReportLocation(true))

		db, err := minirehs.Compile(cs.patterns, compileOpts...)
		if err != nil {
			return nil, err
		}
		return &Program{
			db:             db,
			numPatterns:    numPats,
			numChains:      numChains,
			chainNames:     chainNames,
			chainGroups:    chainGroups,
			totalSteps:     totalSteps,
			invTotalSteps:  invTotalSteps,
			chainStepBase:  chainStepBase,
			totalStepSlots: totalSlots,
			chainOptMask:   chainOptMask,
			patMeta:        cs.metas,
			entryTable:     entryTable,
			advanceTable:   advanceTable,
		}, nil
	}

	prodDFAs, standaloneDFAs, dfaAutoStartMask, standaloneAutoMask, dfaToStandalone, prodOfDFA, prodSlotOfDFA := compileParallelAndProductDFAs(b.parallelDFAs)

	var eofProds []uint16
	var killableProds []uint16
	for pi := range prodDFAs {
		if prodDFAs[pi].hasEOF {
			eofProds = append(eofProds, uint16(pi))
		}
		if prodDFAs[pi].killable || prodDFAs[pi].noEffectPrunable {
			killableProds = append(killableProds, uint16(pi))
		}
	}

	// Only registered DFA state tables with terminal actions need
	// an EOF pass. Parked machines still participate after entry.
	var standaloneEOFMask uint64
	for i := range standaloneDFAs {
		dfa := &standaloneDFAs[i]
		if len(dfa.eofStart) != 0 {
			standaloneEOFMask |= uint64(1) << dfa.id
		}
	}

	subFactories := make([]func() TrackState, len(b.trackStateSpecs))
	var subAutoStartMask, subEOFOnlyMask, subNoEOFMask, subEOFGuardMask, subPostDecodeEOFMask, subEOFFlagOnlyMask, deferredSketchMask uint64
	var subEOFFlagWordsUnion uint32
	var subEOFGuardIdx [64]int8
	for i := range subEOFGuardIdx {
		subEOFGuardIdx[i] = -1
	}
	var subEOFGuards []compiledSubEOFGuard
	var subEOFClauses []compiledSubEOFClause
	var subEOFClauseBPs []subClauseBPTable
	for i, spec := range b.trackStateSpecs {
		subFactories[i] = spec.factory
		if spec.autoStart {
			subAutoStartMask |= uint64(1) << i
		}
		if spec.factory != nil {
			inst := spec.factory()
			if eo, ok := inst.(EOFOnlyTrackState); ok && eo.EOFOnly() {
				subEOFOnlyMask |= uint64(1) << i
				if _, ok := inst.(regionSketchReceiver); ok && spec.autoStart {
					deferredSketchMask |= uint64(1) << i
					if _, isBuf := inst.(*SketchBuffer12); isBuf {
						subNoEOFMask |= uint64(1) << i
					}
				}
			}
		}
		if g, ok := b.subEOFGuards[SubMachineID(i)]; ok && (subEOFOnlyMask&(uint64(1)<<i)) != 0 {
			if g.NeverEOF {
				subNoEOFMask |= uint64(1) << i
				continue
			}
			cg := compiledSubEOFGuard{
				id:                    uint8(i),
				bpIdx:                 -1,
				hasReg:                g.HasRequireReg,
				regID:                 g.RequireReg,
				hasByteMask:           g.HasByteMask,
				hasRejectByteMask:     g.HasRejectByteMask,
				hasRejectByteMask2:    g.HasRejectByteMask2,
				rejectFirstByte:       g.RejectFirstByte,
				allowOnDecodedEscape:  g.AllowOnDecodedEscape,
				allowOnDecodedComment: g.AllowOnDecodedComment,
				allowWrapByte:         g.AllowWrapByte,
				allowWrapMinLen:       g.AllowWrapMinLen,
				byteMask:              g.RequireByteMask,
				rejectByteMask:        g.RejectByteMask,
				rejectByteMask2:       g.RejectByteMask2,
				minLen:                g.RequireMinLen,
				maxLen:                g.RequireMaxLen,
				skipTracks:            g.SkipTracks,
				orAccessed:            g.OrAccessed,
				orActiveChain:         g.OrActiveChain,
				orMinNest:             g.OrMinNest,
				orMinWSRun:            g.OrMinWSRun,
				orMinLen:              g.OrMinLen,
				hasOrSubset:           g.OrSubsets[0].Enabled || g.OrSubsets[1].Enabled,
			}
			for _, fid := range g.OrFlags {
				if fw := fid >> 6; int(fw) < FlagWords {
					cg.hasOrFlags = true
					cg.orFlagMask[fw] |= uint64(1) << (fid & 63)
					cg.orFlagWordsMask |= uint32(1) << fw
				}
			}
			if len(g.Clauses) > 0 {
				cg.clauseStart = uint16(len(subEOFClauses))
				for ci := range g.Clauses {
					cl := &g.Clauses[ci]
					cc := compiledSubEOFClause{
						minLen:      cl.MinLen,
						maxLen:      cl.MaxLen,
						reqNoLeadWS: cl.RequireNoLeadWS,
						reqLeadWS:   cl.RequireLeadWS,
						numPos:      cl.NumPosChecks,
						tracks:      cl.Tracks,
						allowAllWS:  cl.AllowAllWS,
						reqAll:      cl.ReqAllASCII,
						firstMask:   cl.FirstByteMask,
						lastMask:    [2]uint64{cl.LastByteMask[0], cl.LastByteMask[1]},
					}
					if cc.numPos > 4 {
						cc.numPos = 4
					}
					for pi := uint8(0); pi < cc.numPos; pi++ {
						cc.posOff[pi] = cl.PosChecks[pi].Offset
						cc.posByte[pi] = cl.PosChecks[pi].Byte
					}
					cc.hasFirst = (cl.FirstByteMask[0] | cl.FirstByteMask[1] | cl.FirstByteMask[2] | cl.FirstByteMask[3]) != 0
					cc.hasLast = (cl.LastByteMask[0] | cl.LastByteMask[1]) != 0
					for k := 0; k < 3; k++ {
						rm := cl.ReqAny[k]
						if (rm[0] | rm[1] | rm[2] | rm[3]) != 0 {
							cc.reqAny[cc.numReqAny] = rm
							cc.numReqAny++
						}
					}
					subEOFClauses = append(subEOFClauses, cc)
				}
				cg.clauseCount = uint16(len(subEOFClauses)) - cg.clauseStart
				if cg.clauseCount >= 2 && cg.clauseCount <= 64 && len(subEOFClauseBPs) < 127 {
					var bp subClauseBPTable
					const alnum0 = uint64(0x3ff) << '0'
					const alnum1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64))
					for ci := uint16(0); ci < cg.clauseCount; ci++ {
						cl := &subEOFClauses[cg.clauseStart+ci]
						cbit := uint64(1) << ci
						for tk := uint8(0); tk < 3; tk++ {
							if cl.tracks == 0 || cl.tracks&(uint8(1)<<tk) != 0 {
								bp.trackMask[tk] |= cbit
							}
						}
						if cl.allowAllWS {
							bp.allWSMask |= cbit
							continue
						}
						if !cl.reqNoLeadWS && !cl.hasFirst && !cl.hasLast && cl.numPos == 0 {
							bp.noFNWOK |= cbit
						}
						if !cl.reqLeadWS {
							bp.leadWS0OK |= cbit
						}
						if !cl.reqNoLeadWS {
							bp.leadWSGt0OK |= cbit
						}
						if !cl.hasFirst {
							for b := 0; b < 256; b++ {
								bp.firstOK[b] |= cbit
							}
						} else {
							for w := 0; w < 4; w++ {
								for fm := cl.firstMask[w]; fm != 0; fm &= fm - 1 {
									bp.firstOK[(w<<6)+bits.TrailingZeros64(fm)] |= cbit
								}
							}
						}
						if !cl.hasLast {
							bp.noLastMask |= cbit
							for b := 0; b < 128; b++ {
								bp.lastOK[b] |= cbit
							}
						} else {
							for w := 0; w < 2; w++ {
								for lm := cl.lastMask[w]; lm != 0; lm &= lm - 1 {
									bp.lastOK[(w<<6)+bits.TrailingZeros64(lm)] |= cbit
								}
							}
						}
						r0, r1 := cl.reqAll[0], cl.reqAll[1]
						if r0|r1 != 0 {
							na1 := r1 &^ alnum1
							na0 := r0 &^ alnum0
							var bStar int
							switch {
							case na1 != 0:
								bStar = 64 + 63 - bits.LeadingZeros64(na1)
							case na0 != 0:
								bStar = 63 - bits.LeadingZeros64(na0)
							case r1 != 0:
								bStar = 64 + 63 - bits.LeadingZeros64(r1)
							default:
								bStar = 63 - bits.LeadingZeros64(r0)
							}
							bp.byteEnables[bStar] |= cbit
							bp.trigUnion[bStar>>6] |= uint64(1) << (bStar & 63)
						} else if cl.numReqAny > 0 {
							bestK := 0
							bestPop := 257
							for k := uint8(0); k < cl.numReqAny; k++ {
								rm := &cl.reqAny[k]
								pop := bits.OnesCount64(rm[0]) + bits.OnesCount64(rm[1]) +
									bits.OnesCount64(rm[2]) + bits.OnesCount64(rm[3])
								if pop < bestPop {
									bestPop = pop
									bestK = int(k)
								}
							}
							rm := &cl.reqAny[bestK]
							for w := 0; w < 4; w++ {
								mw := rm[w]
								bp.trigUnion[w] |= mw
								for mw != 0 {
									b := (w << 6) + bits.TrailingZeros64(mw)
									mw &= mw - 1
									bp.byteEnables[b] |= cbit
								}
							}
						} else {
							bp.alwaysCand |= cbit
						}
					}
					cg.bpIdx = int8(len(subEOFClauseBPs))
					subEOFClauseBPs = append(subEOFClauseBPs, bp)
				}
			}
			for si := 0; si < 2; si++ {
				ss := &g.OrSubsets[si]
				cg.orSubsets[si] = compiledSubEOFSubset{
					enabled:              ss.Enabled,
					tracks:               ss.Tracks,
					lenModMask:           ss.LenModMask,
					stepStride:           ss.StepStride,
					decodedKind:          ss.DecodedKind,
					magicPrefix2Count:    ss.MagicPrefix2Count,
					allowNulPrefix2Count: ss.AllowNulPrefix2Count,
					minLen:               ss.MinLen,
					maxLen:               ss.MaxLen,
					byteMask:             ss.ByteMask,
					reqMasks:             ss.ReqMasks,
					stepMask:             ss.StepMask,
					decodedMask:          ss.DecodedMask,
					magicPrefix2:         ss.MagicPrefix2,
					allowNulPrefix2:      ss.AllowNulPrefix2,
				}
			}
			for _, fid := range g.RequireAnyFlags {
				if fw := fid >> 6; int(fw) < FlagWords {
					cg.hasFlags = true
					cg.flagMask[fw] |= uint64(1) << (fid & 63)
					cg.flagWordsMask |= uint32(1) << fw
				}
			}
			subEOFGuardMask |= uint64(1) << i
			if g.PostDecodeEOF {
				subPostDecodeEOFMask |= uint64(1) << i
			}
			subEOFGuardIdx[i] = int8(len(subEOFGuards))
			if cg.hasFlags && !cg.orAccessed && !cg.hasOrSubset && cg.orMinNest == 0 && !cg.hasOrFlags && cg.orMinWSRun == 0 && cg.orMinLen == 0 && cg.clauseCount == 0 {
				subEOFFlagOnlyMask |= uint64(1) << i
				subEOFFlagWordsUnion |= cg.flagWordsMask
			}
			subEOFGuards = append(subEOFGuards, cg)
		}
	}

	// Build DatabaseInfo symmetrically for native Go-streaming Program
	info := minirehs.DatabaseInfo{
		Backend:     minirehs.BackendMVS,
		Tier:        2,
		SIMD:        true,
		NumPatterns: numPats,
		Reports:     make([]minirehs.PatternReport, numPats),
	}
	for i, pat := range cs.patterns {
		pFlags := syntax.Perl
		if pat.Flags&minirehs.FlagCaseless != 0 {
			pFlags |= syntax.FoldCase
		}
		hasLit := false
		if raw, ok := unescapeQuoteMetaLiteral(pat.Expr); ok {
			hasLit = len(raw) >= 2
		} else if re, err := syntax.Parse(pat.Expr, pFlags); err == nil {
			hasLit = minRequiredLiteralBytes(re.Simplify()) >= 2 ||
				(strings.IndexAny(pat.Expr, "?*+|[\\") < 0 && len(pat.Expr) >= 1)
		}
		disp := "primary"
		if !hasLit {
			disp = "always-on"
			info.NumAlwaysOn++
		}
		info.Reports[i] = minirehs.PatternReport{
			ID:          pat.ID,
			Disposition: disp,
			HasLiteral:  hasLit,
		}
	}

	morphProg, err := b.compileMorphemeProg()
	if err != nil {
		return nil, err
	}

	prog := &Program{
		info:                 info,
		machines:             machines,
		maxGlushkov:          maxGlushkov,
		numFlags:             b.numFlags,
		actionNames:          indexActions(b, chainNames),
		factWord:             b.factWord,
		factIndex:            b.factIndex,
		observedMasks:        append([]literalBinding(nil), b.observedMasks...),
		reference:            b.reference,
		viewTerms:            b.viewTerms.freeze(),
		following:            append([]followingBinding(nil), b.following...),
		contexts:             append([]contextBinding(nil), b.contexts...),
		anchors:              append([]anchorBinding(nil), b.anchors...),
		classifiers:          append([]trackBinding(nil), b.classifiers...),
		trackStarts:          b.trackStarts,
		lexical:              append([]lexicalBinding(nil), b.lexical...),
		lineReducers:         append([]lineReducerSlot(nil), b.lineReducers...),
		bounds:               append([]*LiteralBoundsPlan(nil), b.bounds...),
		octets:               b.octets,
		numSlots:             b.numSlots,
		numRegs:              b.numRegs,
		passiveRegMask:       b.passiveRegMask,
		numPatterns:          numPats,
		numChains:            numChains,
		chainNames:           chainNames,
		chainGroups:          chainGroups,
		totalSteps:           totalSteps,
		invTotalSteps:        invTotalSteps,
		chainStepBase:        chainStepBase,
		totalStepSlots:       totalSlots,
		chainOptMask:         chainOptMask,
		modules:              append([]string(nil), b.modules...),
		numParallelDFAs:      len(b.parallelDFAs),
		dfaAutoStartMask:     dfaAutoStartMask,
		standaloneAutoMask:   standaloneAutoMask,
		standaloneEOFMask:    standaloneEOFMask,
		prodDFAs:             prodDFAs,
		eofProds:             eofProds,
		killableProds:        killableProds,
		standaloneDFAs:       standaloneDFAs,
		dfaToStandalone:      dfaToStandalone,
		prodOfDFA:            prodOfDFA,
		prodSlotOfDFA:        prodSlotOfDFA,
		numSubMachines:       len(b.trackStateSpecs),
		subAutoStartMask:     subAutoStartMask,
		regionEOF:            b.regionEOF,
		subEOFOnlyMask:       subEOFOnlyMask,
		subNoEOFMask:         subNoEOFMask,
		subEOFGuardMask:      subEOFGuardMask,
		subPostDecodeEOFMask: subPostDecodeEOFMask,
		subEOFFlagOnlyMask:   subEOFFlagOnlyMask,
		subEOFFlagWordsUnion: subEOFFlagWordsUnion,
		subEOFGuardIdx:       subEOFGuardIdx,
		subEOFGuards:         subEOFGuards,
		subEOFClauses:        subEOFClauses,
		subEOFClauseBPs:      subEOFClauseBPs,
		deferredSketchMask:   deferredSketchMask,
		subFactories:         subFactories,
		enclBadLinks:         append([]string(nil), b.enclBadLinks...),
		enclCellPlan:         b.enclCellPlan,
		splitPrefixes:        compileSplitPrefixTable(b.decodeSplitPrefixes),
		patMeta:              cs.metas,
		entryTable:           entryTable,
		advanceTable:         advanceTable,
		morphProg:            morphProg,
	}
	if prog.rawACMachine(StreamOptions{}) {
		prog.rawPairs = newRawPairs(&prog.machines[0].ac)
		prog.rawPairs.flagStop = prog.compileRawFlags()
		if prog.rawPairs.flagStop != nil {
			prog.rawPairs.flags = newRawFlagPairs(&prog.machines[0].ac)
		}
	}
	prog.compilePlain()
	prog.prefixTally = b.prefixTally
	prog.bindChainEdges(b.chainEdges, b.neighborhoods)
	prog.initC99Fast()
	prog.bindWindows(b.windows)
	return prog, nil
}

// compileExprInto helper wrapper just to keep local string check quiet if unused
var _ = strings.IndexAny
