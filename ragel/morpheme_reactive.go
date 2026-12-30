package ragel

import (
	"errors"
	"fmt"
	"math/bits"
)

const (
	// MaxMorphemeRules is the maximum number of precompiled reactive morpheme rules
	// per Program (4 * 64-bit words in MorphemeSummary.{RawHits,NormHits,Hits}).
	MaxMorphemeRules = 256
	// MaxMorphemeClasses is the maximum number of 64-bit O(1) vocabulary word classes.
	MaxMorphemeClasses = 64
	// MaxMorphemeWords is the maximum number of 64-bit Glushkov state words (16 * 64 = 1024 positions).
	MaxMorphemeWords = 16
	// MaxMorphemePos is the total NFA step capacity across all compiled reactive rules.
	MaxMorphemePos = MaxMorphemeWords * 64
)

// MorphemeRuleID identifies a precompiled reactive morpheme rule [0..MaxMorphemeRules-1].
type MorphemeRuleID uint16

// MorphemeVocabID identifies a precompiled case-folded morpheme vocabulary word (1-based; 0 = none).
type MorphemeVocabID uint16

// MorphemeClassID identifies one bit [0..63] in the 64-bit vocabulary class membership mask.
type MorphemeClassID uint8

// Exported AtomFamily ordinals for MorphemeStep.FamMask (1 << MorphFam*).
const (
	MorphFamNone           uint8 = morphFamNone
	MorphFamNumeric        uint8 = morphFamNumeric
	MorphFamIdentifier     uint8 = morphFamIdentifier
	MorphFamOperator       uint8 = morphFamOperator
	MorphFamDelimiter      uint8 = morphFamDelimiter
	MorphFamQuoteString    uint8 = morphFamQuoteString
	MorphFamTagMarkup      uint8 = morphFamTagMarkup
	MorphFamTextEncoding   uint8 = morphFamTextEncoding
	MorphFamControlInvalid uint8 = morphFamControlInvalid
	MorphFamEOF            uint8 = 15
)

// Exported OperatorCode ordinals for MorphemeStep.ReqOp.
const (
	MorphOpNone        uint8 = morphOpNone
	MorphOpAdd         uint8 = morphOpAdd
	MorphOpSub         uint8 = morphOpSub
	MorphOpMul         uint8 = morphOpMul
	MorphOpDiv         uint8 = morphOpDiv
	MorphOpMod         uint8 = morphOpMod
	MorphOpEq          uint8 = morphOpEq
	MorphOpNeq         uint8 = morphOpNeq
	MorphOpLt          uint8 = morphOpLt
	MorphOpLte         uint8 = morphOpLte
	MorphOpGt          uint8 = morphOpGt
	MorphOpGte         uint8 = morphOpGte
	MorphOpCmpIdentity uint8 = morphOpCmpIdentity
	MorphOpCmpPattern  uint8 = morphOpCmpPattern
	MorphOpCmpSet      uint8 = morphOpCmpSet
	MorphOpCmpRange    uint8 = morphOpCmpRange
	MorphOpLogicAnd    uint8 = morphOpLogicAnd
	MorphOpLogicOr     uint8 = morphOpLogicOr
	MorphOpLogicXor    uint8 = morphOpLogicXor
	MorphOpLogicNot    uint8 = morphOpLogicNot
	MorphOpAssign      uint8 = morphOpAssign
	MorphOpColonKV     uint8 = morphOpColonKV
	MorphOpDot         uint8 = morphOpDot
	MorphOpNamespace   uint8 = morphOpNamespace
	MorphOpArrow       uint8 = morphOpArrow
	MorphOpPipe        uint8 = morphOpPipe
	MorphOpSemi        uint8 = morphOpSemi
	MorphOpComma       uint8 = morphOpComma
	MorphOpBitAnd      uint8 = morphOpBitAnd
	MorphOpBitShift    uint8 = morphOpBitShift
)

// Per-atom structural flags exposed to reactive MorphemeStep predicates.
const (
	MorphAtomFirst     uint8 = 1 << 0 // First emitted atom of track (PrefixTrimSOI)
	MorphAtomRawZero   uint8 = 1 << 1 // Atom starts strictly at track byte offset 0 (PrefixSOI)
	MorphAtomAtSOL     uint8 = 1 << 2 // First atom of track or preceded by MorphBoundLineBreak
	MorphAtomAdjacent  uint8 = 1 << 3 // Immediately adjacent to previous atom (tokStart == prevEnd && preBound == 0)
	MorphAtomCallee    uint8 = 1 << 4 // Identifier immediately followed by '(' (or fullwidth '(')
	MorphAtomPureAlpha uint8 = 1 << 5 // Identifier consists strictly of ASCII letters [A-Za-z]
	MorphAtomClosedStr uint8 = 1 << 6 // Closed quoted string literal (vs unclosed standalone quote)
	MorphAtomHasEscape uint8 = 1 << 7 // Quoted string contains backslash escape or Unicode fold
)

// Loop modes for MorphemeStep.LoopMode.
const (
	MorphLoopNone      uint8 = 0
	MorphLoopGap       uint8 = 1 // Wait across arbitrary non-forbidden tokens before matching this step
	MorphLoopRepeat    uint8 = 2 // One-or-more (+) self-loop when this step matches
	MorphLoopGapRepeat uint8 = 3 // Both gap-wait before matching and self-loop on match
)

// Bounded O(1) 16-slot ring lookbehind predicates for MorphemeStep.LBOp.
const (
	MorphLBNone         uint8 = 0
	MorphLBSameSymHash  uint8 = 1 // evt.symHash != 0 && ring[pos-offset].symHash == evt.symHash (e.g. 'a'=='a', x => exec(x))
	MorphLBDiffSymHash  uint8 = 2 // ring[pos-offset].symHash != evt.symHash (e.g. conflicting values)
	MorphLBMagEq        uint8 = 3 // both numeric && ring[pos-offset].symHash == evt.symHash
	MorphLBMagNeq       uint8 = 4 // both numeric && ring[pos-offset].symHash != evt.symHash
	MorphLBPrevChEq     uint8 = 5 // (ring[pos-offset].ch | 32) == (byte(lbArg) | 32) or exact punct
	MorphLBPrevVocabEq  uint8 = 6 // ring[pos-offset].vocabID == lbArg
	MorphLBPrevClassBit uint8 = 7 // (ring[pos-offset].classMask & (1 << lbArg)) != 0
)

// MorphemeStep specifies one declarative token/boundary/lookbehind transition in a reactive rule.
type MorphemeStep struct {
	FamMask         uint16
	ReqVocabID      MorphemeVocabID
	ReqClassMask    uint64
	ForbidClassMask uint64
	ReqOp           uint8
	ReqCh           byte
	ChCaseless      bool
	ReqFlags        uint8
	ForbidFlags     uint8
	ReqBoundAny     uint32
	ForbidBound     uint32
	MinLen          uint16
	MaxLen          uint16
	LoopMode        uint8
	GapForbidBound  uint32
	GapForbidFam    uint16
	GapForbidCh     byte
	LBOffset        uint8
	LBOp            uint8
	LBArg           uint16
	IsOptional      bool
}

// MorphStepWord matches an unquoted identifier or closed string literal with exact compiled word ID vid.
func MorphStepWord(vid MorphemeVocabID) MorphemeStep {
	return MorphemeStep{
		FamMask:    (1 << MorphFamIdentifier) | (1 << MorphFamQuoteString),
		ReqVocabID: vid,
	}
}

// MorphStepIdentWord matches strictly an unquoted identifier with compiled word ID vid.
func MorphStepIdentWord(vid MorphemeVocabID) MorphemeStep {
	return MorphemeStep{
		FamMask:    1 << MorphFamIdentifier,
		ReqVocabID: vid,
	}
}

// MorphStepClass matches an unquoted identifier or closed string literal belonging to class cid.
func MorphStepClass(cid MorphemeClassID) MorphemeStep {
	return MorphemeStep{
		FamMask:      (1 << MorphFamIdentifier) | (1 << MorphFamQuoteString),
		ReqClassMask: uint64(1) << cid,
	}
}

// MorphStepIdentClass matches strictly an unquoted identifier belonging to class cid.
func MorphStepIdentClass(cid MorphemeClassID) MorphemeStep {
	return MorphemeStep{
		FamMask:      1 << MorphFamIdentifier,
		ReqClassMask: uint64(1) << cid,
	}
}

// MorphStepClasses matches an unquoted identifier or closed string literal matching any bit in classMask.
func MorphStepClasses(classMask uint64) MorphemeStep {
	return MorphemeStep{
		FamMask:      (1 << MorphFamIdentifier) | (1 << MorphFamQuoteString),
		ReqClassMask: classMask,
	}
}

// MorphStepPunct matches a single delimiter/operator/sigil/quote token starting with ASCII byte ch.
func MorphStepPunct(ch byte) MorphemeStep {
	return MorphemeStep{
		FamMask: (1 << MorphFamOperator) | (1 << MorphFamDelimiter) | (1 << MorphFamTagMarkup) | (1 << MorphFamQuoteString),
		ReqCh:   ch,
	}
}

// MorphStepOp matches an operator token (including multi-char operators like ==, !=, <=, >=, &&, ||, =>, ->, :=) with code op.
func MorphStepOp(op uint8) MorphemeStep {
	return MorphemeStep{
		FamMask: (1 << MorphFamOperator) | (1 << MorphFamDelimiter) | (1 << MorphFamTagMarkup) | (1 << MorphFamIdentifier),
		ReqOp:   op,
	}
}

// MorphStepFam matches any atom whose family bit is in famMask (e.g. 1<<MorphFamNumeric).
func MorphStepFam(famMask uint16) MorphemeStep {
	return MorphemeStep{FamMask: famMask}
}

// MorphStepEOF matches the end-of-track pseudo-atom (with optional maxTrackBytes > 0 track length cap).
func MorphStepEOF(maxTrackBytes uint16) MorphemeStep {
	return MorphemeStep{
		FamMask: 1 << MorphFamEOF,
		MaxLen:  maxTrackBytes,
	}
}

func (s MorphemeStep) OnlyFam(famMask uint16) MorphemeStep { s.FamMask = famMask; return s }
func (s MorphemeStep) AtFirst() MorphemeStep               { s.ReqFlags |= MorphAtomFirst; return s }
func (s MorphemeStep) AtRawZero() MorphemeStep {
	s.ReqFlags |= MorphAtomRawZero | MorphAtomFirst
	return s
}
func (s MorphemeStep) AtSOL() MorphemeStep                     { s.ReqFlags |= MorphAtomAtSOL; return s }
func (s MorphemeStep) Adjacent() MorphemeStep                  { s.ReqFlags |= MorphAtomAdjacent; return s }
func (s MorphemeStep) NotAdjacent() MorphemeStep               { s.ForbidFlags |= MorphAtomAdjacent; return s }
func (s MorphemeStep) AsCallee() MorphemeStep                  { s.ReqFlags |= MorphAtomCallee; return s }
func (s MorphemeStep) PureAlpha() MorphemeStep                 { s.ReqFlags |= MorphAtomPureAlpha; return s }
func (s MorphemeStep) ClosedString() MorphemeStep              { s.ReqFlags |= MorphAtomClosedStr; return s }
func (s MorphemeStep) ReqBound(mask uint32) MorphemeStep       { s.ReqBoundAny |= mask; return s }
func (s MorphemeStep) ForbidBoundary(mask uint32) MorphemeStep { s.ForbidBound |= mask; return s }
func (s MorphemeStep) ForbidClass(mask uint64) MorphemeStep    { s.ForbidClassMask |= mask; return s }
func (s MorphemeStep) Optional() MorphemeStep                  { s.IsOptional = true; return s }

func (s MorphemeStep) LenBetween(minL, maxL uint16) MorphemeStep {
	s.MinLen, s.MaxLen = minL, maxL
	return s
}

func (s MorphemeStep) Repeat() MorphemeStep {
	if s.LoopMode == MorphLoopGap {
		s.LoopMode = MorphLoopGapRepeat
	} else {
		s.LoopMode = MorphLoopRepeat
	}
	return s
}

func (s MorphemeStep) WithGap(forbidBound uint32, forbidFam uint16, forbidCh byte) MorphemeStep {
	if s.LoopMode == MorphLoopRepeat {
		s.LoopMode = MorphLoopGapRepeat
	} else {
		s.LoopMode = MorphLoopGap
	}
	s.GapForbidBound = forbidBound
	s.GapForbidFam = forbidFam
	s.GapForbidCh = forbidCh
	return s
}

func (s MorphemeStep) Lookbehind(offset uint8, op uint8, arg uint16) MorphemeStep {
	if offset > 15 {
		panic("ragel: MorphemeStep lookbehind offset must be <= 15")
	}
	s.LBOffset, s.LBOp, s.LBArg = offset, op, arg
	return s
}

// HasRule reports whether reactive rule id matched on either TrackRaw or TrackDecoded.
func (m *MorphemeSummary) HasRule(id MorphemeRuleID) bool {
	return uint(id) < MaxMorphemeRules && (m.Hits[id>>6]&(uint64(1)<<(id&63))) != 0
}

// HasRawRule reports whether reactive rule id matched on TrackRaw.
func (m *MorphemeSummary) HasRawRule(id MorphemeRuleID) bool {
	return uint(id) < MaxMorphemeRules && (m.RawHits[id>>6]&(uint64(1)<<(id&63))) != 0
}

// HasNormRule reports whether reactive rule id matched on TrackDecoded.
func (m *MorphemeSummary) HasNormRule(id MorphemeRuleID) bool {
	return uint(id) < MaxMorphemeRules && (m.NormHits[id>>6]&(uint64(1)<<(id&63))) != 0
}

// HasAnyRule reports whether any rule bit in mask matched on either track.
func (m *MorphemeSummary) HasAnyRule(mask *[4]uint64) bool {
	return ((m.Hits[0] & mask[0]) | (m.Hits[1] & mask[1]) | (m.Hits[2] & mask[2]) | (m.Hits[3] & mask[3])) != 0
}

type morphVocabSpec struct {
	word      string
	symHash   uint64
	pack8     uint64
	classMask uint64
	id        MorphemeVocabID
}

type morphRuleSpec struct {
	id     MorphemeRuleID
	name   string
	tracks TrackMask
	steps  []MorphemeStep
}

func morphHashFoldWord(word string) (symHash uint64, pack8 uint64, norm string) {
	buf := make([]byte, len(word))
	h := uint64(14695981039346656037)
	var p8 uint64
	for i := 0; i < len(word); i++ {
		c := word[i]
		if c >= 'A' && c <= 'Z' {
			c |= 32
		}
		buf[i] = c
		h = (h ^ uint64(c)) * 1099511628211
		if i < 8 {
			p8 |= uint64(c) << (uint(i) * 8)
		}
	}
	if h == 0 {
		h = 1
	}
	return h, p8, string(buf)
}

// MorphemeWord registers a case-folded vocabulary atom in Builder and returns its O(1) MorphemeVocabID.
func (b *Builder) MorphemeWord(word string) MorphemeVocabID {
	if len(word) == 0 || len(word) > 255 {
		panic("ragel.MorphemeWord: word length must be in [1..255]")
	}
	h, p8, norm := morphHashFoldWord(word)
	if b.morphWordByStr == nil {
		b.morphWordByStr = make(map[string]MorphemeVocabID)
	}
	if id, ok := b.morphWordByStr[norm]; ok {
		return id
	}
	id := MorphemeVocabID(len(b.morphVocab) + 1)
	b.morphWordByStr[norm] = id
	b.morphVocab = append(b.morphVocab, morphVocabSpec{
		word:    norm,
		symHash: h,
		pack8:   p8,
		id:      id,
	})
	return id
}

// MorphemeClass registers a named 64-bit O(1) vocabulary word set and tags all words with its bit.
func (b *Builder) MorphemeClass(name string, words ...string) MorphemeClassID {
	if b.numMorphClasses >= MaxMorphemeClasses {
		panic("ragel.MorphemeClass: exceeded MaxMorphemeClasses (64)")
	}
	cid := MorphemeClassID(b.numMorphClasses)
	b.numMorphClasses++
	b.morphClassNames = append(b.morphClassNames, name)
	bit := uint64(1) << cid
	for _, w := range words {
		if len(w) == 0 {
			continue
		}
		vid := b.MorphemeWord(w)
		b.morphVocab[vid-1].classMask |= bit
	}
	return cid
}

// AddMorphemeRule compiles a single-pass reactive morpheme sequence rule on TrackRaw | TrackDecoded.
func (b *Builder) AddMorphemeRule(name string, steps ...MorphemeStep) MorphemeRuleID {
	return b.AddMorphemeRuleTracks(name, TrackMaskRaw|TrackMaskDecoded, steps...)
}

// AddMorphemeRuleTracks compiles a single-pass reactive morpheme sequence rule restricted to tracks.
func (b *Builder) AddMorphemeRuleTracks(name string, tracks TrackMask, steps ...MorphemeStep) MorphemeRuleID {
	if len(steps) == 0 || len(steps) > 64 {
		panic("ragel.AddMorphemeRule: rule must have 1..64 steps")
	}
	if len(b.morphRules) >= MaxMorphemeRules {
		panic("ragel.AddMorphemeRule: exceeded MaxMorphemeRules (256)")
	}
	id := MorphemeRuleID(len(b.morphRules))
	cp := make([]MorphemeStep, len(steps))
	copy(cp, steps)
	b.morphRules = append(b.morphRules, morphRuleSpec{
		id:     id,
		name:   name,
		tracks: tracks,
		steps:  cp,
	})
	return id
}

// ParseMorphemePhrase decomposes a multi-morpheme literal phrase (such as "$where",
// "content-length", "a.b.c", "${expr:") using the exact morpheme
// lexical rules into an ordered slice of MorphemeStep with adjacency constraints.
func (b *Builder) ParseMorphemePhrase(phrase string) []MorphemeStep {
	data := []byte(phrase)
	n := len(data)
	var out []MorphemeStep
	prevEnd := -1
	i := 0
	for i < n {
		ch := data[i]
		if ch >= 0x80 {
			i++
			continue
		}
		kind := morphASCIIKind[ch]
		if kind == morphKindWhitespace || kind == morphKindLineBreak {
			for i < n && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n') {
				i++
			}
			continue
		}
		tokStart := i
		adj := prevEnd == tokStart
		switch kind {
		case morphKindAlpha, morphKindIdentJoiner:
			i++
			for i < n {
				c := data[i]
				if ((c|32)-'a' < 26) || (c >= '0' && c <= '9') || c == '_' {
					i++
				} else {
					break
				}
			}
			vid := b.MorphemeWord(string(data[tokStart:i]))
			st := MorphStepIdentWord(vid)
			if adj {
				st = st.Adjacent()
			}
			out = append(out, st)
			prevEnd = i
		case morphKindDigit:
			i++
			for i < n && data[i] >= '0' && data[i] <= '9' {
				i++
			}
			if i+1 < n && data[i] == '.' && data[i+1] >= '0' && data[i+1] <= '9' {
				i++
				for i < n && data[i] >= '0' && data[i] <= '9' {
					i++
				}
			}
			st := MorphStepFam(1 << MorphFamNumeric)
			if adj {
				st = st.Adjacent()
			}
			out = append(out, st)
			prevEnd = i
		default:
			op := morphASCIIOp[ch]
			adv := 1
			if i+1 < n {
				nx := data[i+1]
				switch {
				case ch == '=' && nx == '=':
					op, adv = morphOpEq, 2
					if i+2 < n && data[i+2] == '=' {
						adv = 3
					}
				case ch == '!' && nx == '=':
					op, adv = morphOpNeq, 2
					if i+2 < n && data[i+2] == '=' {
						adv = 3
					}
				case ch == '<' && nx == '>':
					op, adv = morphOpNeq, 2
				case ch == '<' && nx == '=':
					op, adv = morphOpLte, 2
				case ch == '>' && nx == '=':
					op, adv = morphOpGte, 2
				case ch == '<' && nx == '<':
					op, adv = morphOpBitShift, 2
				case ch == '>' && nx == '>':
					op, adv = morphOpBitShift, 2
				case ch == '&' && nx == '&':
					op, adv = morphOpLogicAnd, 2
				case ch == '|' && nx == '|':
					op, adv = morphOpLogicOr, 2
				case ch == ':' && nx == '=':
					op, adv = morphOpAssign, 2
				case ch == ':' && nx == ':':
					op, adv = morphOpNamespace, 2
				case ch == '-' && nx == '>':
					op, adv = morphOpArrow, 2
				case ch == '=' && nx == '>':
					op, adv = morphOpArrow, 2
				}
			}
			var st MorphemeStep
			if adv > 1 && op != morphOpNone {
				st = MorphStepOp(op)
			} else {
				st = MorphStepPunct(ch)
			}
			if adj {
				st = st.Adjacent()
			}
			out = append(out, st)
			i += adv
			prevEnd = i
		}
	}
	return out
}

// ==================== Compiled Flat Tables (Exact Match to C99 ragel_c_morph_*) ====================

// morphVocabEntry matches C99 ragel_c_morph_vocab_entry (32 bytes, 8-byte aligned).
type morphVocabEntry struct {
	symHash   uint64
	pack8     uint64
	classMask uint64
	vocabID   uint16
	wordLen   uint16
	pad       uint32
}

// compiledMorphStep matches C99 ragel_c_morph_step (64 bytes, 8-byte aligned).
type compiledMorphStep struct {
	nextMask        uint64
	reqClassMask    uint64
	forbidClassMask uint64
	reqBoundAny     uint32
	forbidBound     uint32
	gapForbidBound  uint32
	famMask         uint16
	reqVocabID      uint16
	minLen          uint16
	maxLen          uint16
	gapForbidFam    uint16
	lbArg           uint16
	ruleID          uint8
	acceptHere      uint8
	reqOp           uint8
	reqCh           uint8
	chFoldMask      uint8
	reqFlags        uint8
	forbidFlags     uint8
	loopMode        uint8
	gapForbidCh     uint8
	lbOffset        uint8
	lbOp            uint8
	tracksMask      uint8
}

// morphStartMask pairs a 64-bit word index [0..15] with an initial active position bitmask.
// Matches C99 ragel_c_morph_start_mask (16 bytes).
type morphStartMask struct {
	mask    uint64
	wordIdx uint32
	pad     uint32
}

type compiledMorphemeProg struct {
	numRules     int
	numWords     int
	vocabMask    uint32
	vocabMaxLen  uint16
	vocabTab     []morphVocabEntry
	steps        []compiledMorphStep
	startFirst   [MaxMorphemeWords]uint64
	startAny     [MaxMorphemeWords]uint64
	vocabStartLo []uint32
	vocabStartHi []uint32
	classStartLo [MaxMorphemeClasses]uint32
	classStartHi [MaxMorphemeClasses]uint32
	chStartLo    [128]uint32
	chStartHi    [128]uint32
	famStart     [16][MaxMorphemeWords]uint64
	startPool    []morphStartMask
}

func (b *Builder) compileMorphemeProg() (*compiledMorphemeProg, error) {
	if len(b.morphRules) == 0 && len(b.morphVocab) == 0 {
		return nil, nil
	}
	mp := &compiledMorphemeProg{
		numRules: len(b.morphRules),
	}

	// 1. Compile power-of-two open-addressed vocabulary hash table (load factor <= 0.35).
	if len(b.morphVocab) > 0 {
		tabSize := uint32(64)
		for int(tabSize) < len(b.morphVocab)*3 {
			tabSize <<= 1
		}
		mp.vocabMask = tabSize - 1
		mp.vocabTab = make([]morphVocabEntry, tabSize)
		var maxL uint16
		for i := range b.morphVocab {
			v := &b.morphVocab[i]
			wl := uint16(len(v.word))
			if wl > maxL {
				maxL = wl
			}
			slot := uint32(v.symHash^(v.symHash>>32)) & mp.vocabMask
			for {
				if mp.vocabTab[slot].symHash == 0 {
					mp.vocabTab[slot] = morphVocabEntry{
						symHash:   v.symHash,
						pack8:     v.pack8,
						classMask: v.classMask,
						vocabID:   uint16(v.id),
						wordLen:   wl,
					}
					break
				}
				if mp.vocabTab[slot].symHash == v.symHash &&
					mp.vocabTab[slot].wordLen == wl &&
					mp.vocabTab[slot].pack8 == v.pack8 {
					return nil, fmt.Errorf("ragel: duplicate morpheme vocabulary hash collision for %q", v.word)
				}
				slot = (slot + 1) & mp.vocabMask
			}
		}
		mp.vocabMaxLen = maxL
	}

	if len(b.morphRules) == 0 {
		return mp, nil
	}

	// 2. Pack each rule's steps contiguously inside one 64-bit Glushkov word so intra-rule
	// transitions and epsilon-optional closures execute as a single 64-bit OR.
	var wordUsed [MaxMorphemeWords]int
	numWords := 0

	type starterBucket struct {
		entries map[uint32]uint64
	}
	vocabBuckets := make([]map[uint32]uint64, len(b.morphVocab)+1)
	var classBuckets [MaxMorphemeClasses]map[uint32]uint64
	var chBuckets [128]map[uint32]uint64
	addBucket := func(m *map[uint32]uint64, w uint32, bit uint64) {
		if *m == nil {
			*m = make(map[uint32]uint64)
		}
		(*m)[w] |= bit
	}

	mp.steps = make([]compiledMorphStep, MaxMorphemePos)

	for ri := range b.morphRules {
		r := &b.morphRules[ri]
		k := len(r.steps)
		if k == 0 || k > 64 {
			return nil, errors.New("ragel: invalid morpheme rule step count")
		}
		placedWord := -1
		for w := 0; w < MaxMorphemeWords; w++ {
			if wordUsed[w]+k <= 64 {
				placedWord = w
				break
			}
		}
		if placedWord < 0 {
			return nil, fmt.Errorf("ragel: reactive morpheme rules exceeded %d Glushkov NFA positions", MaxMorphemePos)
		}
		if placedWord+1 > numWords {
			numWords = placedWord + 1
		}
		baseBit := wordUsed[placedWord]
		wordUsed[placedWord] += k

		tmask := uint8(r.tracks & (TrackMaskRaw | TrackMaskDecoded))
		if tmask == 0 {
			tmask = uint8(TrackMaskRaw | TrackMaskDecoded)
		}

		// Compute epsilon-closure successor bitmask for each step j in [0..k-1].
		for j := 0; j < k; j++ {
			st := &r.steps[j]
			var nextMask uint64
			var acceptHere uint8
			if st.LoopMode == MorphLoopRepeat || st.LoopMode == MorphLoopGapRepeat {
				nextMask |= uint64(1) << uint(baseBit+j)
			}
			reachedEnd := true
			for nxt := j + 1; nxt < k; nxt++ {
				nextMask |= uint64(1) << uint(baseBit+nxt)
				if !r.steps[nxt].IsOptional {
					reachedEnd = false
					break
				}
			}
			if reachedEnd {
				acceptHere = 1
			}
			famMask := st.FamMask
			if famMask == 0 {
				famMask = 0x7fff // all non-EOF families
			}
			var foldMask uint8
			reqCh := st.ReqCh
			if st.ChCaseless && reqCh >= 'A' && reqCh <= 'Z' {
				reqCh |= 32
				foldMask = 32
			} else if st.ChCaseless && reqCh >= 'a' && reqCh <= 'z' {
				foldMask = 32
			}
			pos := placedWord*64 + baseBit + j
			mp.steps[pos] = compiledMorphStep{
				nextMask:        nextMask,
				reqClassMask:    st.ReqClassMask,
				forbidClassMask: st.ForbidClassMask,
				reqBoundAny:     st.ReqBoundAny,
				forbidBound:     st.ForbidBound,
				gapForbidBound:  st.GapForbidBound,
				famMask:         famMask,
				reqVocabID:      uint16(st.ReqVocabID),
				minLen:          st.MinLen,
				maxLen:          st.MaxLen,
				gapForbidFam:    st.GapForbidFam,
				lbArg:           st.LBArg,
				ruleID:          uint8(r.id),
				acceptHere:      acceptHere,
				reqOp:           st.ReqOp,
				reqCh:           reqCh,
				chFoldMask:      foldMask,
				reqFlags:        st.ReqFlags,
				forbidFlags:     st.ForbidFlags,
				loopMode:        st.LoopMode,
				gapForbidCh:     st.GapForbidCh,
				lbOffset:        st.LBOffset,
				lbOp:            st.LBOp,
				tracksMask:      tmask,
			}
		}

		// Register starter entry positions (step 0, plus subsequent steps while previous steps are optional).
		for j := 0; j < k; j++ {
			st := &r.steps[j]
			bit := uint64(1) << uint(baseBit+j)
			w32 := uint32(placedWord)
			if st.ReqVocabID != 0 && int(st.ReqVocabID) < len(vocabBuckets) {
				addBucket(&vocabBuckets[st.ReqVocabID], w32, bit)
			} else if st.ReqClassMask != 0 {
				for cm := st.ReqClassMask; cm != 0; cm &= cm - 1 {
					cid := bits.TrailingZeros64(cm)
					addBucket(&classBuckets[cid], w32, bit)
				}
			} else if st.ReqCh != 0 && st.ReqCh < 128 {
				if st.ChCaseless && ((st.ReqCh >= 'a' && st.ReqCh <= 'z') || (st.ReqCh >= 'A' && st.ReqCh <= 'Z')) {
					lo := st.ReqCh | 32
					up := lo &^ 32
					addBucket(&chBuckets[lo], w32, bit)
					addBucket(&chBuckets[up], w32, bit)
				} else {
					addBucket(&chBuckets[st.ReqCh], w32, bit)
				}
			} else if st.ReqFlags&MorphAtomFirst != 0 {
				mp.startFirst[placedWord] |= bit
			} else if st.FamMask != 0 && st.FamMask != 0x7fff {
				for fm := uint32(st.FamMask); fm != 0; fm &= fm - 1 {
					fid := bits.TrailingZeros32(fm)
					if fid < 16 {
						mp.famStart[fid][placedWord] |= bit
					}
				}
			} else {
				mp.startAny[placedWord] |= bit
			}
			if !st.IsOptional {
				break
			}
		}
	}

	mp.numWords = numWords
	mp.steps = mp.steps[:numWords*64]

	// Flatten CSR starter pools deterministically in word order.
	appendMap := func(m map[uint32]uint64) (uint32, uint32) {
		lo := uint32(len(mp.startPool))
		if len(m) == 0 {
			return lo, lo
		}
		for w := uint32(0); w < uint32(numWords); w++ {
			if mask := m[w]; mask != 0 {
				mp.startPool = append(mp.startPool, morphStartMask{mask: mask, wordIdx: w})
			}
		}
		return lo, uint32(len(mp.startPool))
	}

	mp.vocabStartLo = make([]uint32, len(vocabBuckets))
	mp.vocabStartHi = make([]uint32, len(vocabBuckets))
	for vid := range vocabBuckets {
		mp.vocabStartLo[vid], mp.vocabStartHi[vid] = appendMap(vocabBuckets[vid])
	}
	for cid := 0; cid < MaxMorphemeClasses; cid++ {
		mp.classStartLo[cid], mp.classStartHi[cid] = appendMap(classBuckets[cid])
	}
	for ch := 0; ch < 128; ch++ {
		mp.chStartLo[ch], mp.chStartHi[ch] = appendMap(chBuckets[ch])
	}

	return mp, nil
}

// ==================== Pure-Go Single-Pass Reactive Transducer ====================

type morphAtomEvtGo struct {
	symHash   uint64
	classMask uint64
	preBound  uint32
	vocabID   uint16
	tokLen    uint16
	fam       uint8
	op        uint8
	ch        uint8
	flags     uint8
}

type morphReactiveRunnerGo struct {
	ring        [16]morphAtomEvtGo
	state       [MaxMorphemeWords]uint64
	hits        [4]uint64
	atomIdx     uint32
	activeWords uint16
	trackBit    uint8
}

func (mp *compiledMorphemeProg) lookupVocab(symHash, pack8 uint64, wlen uint32) (uint16, uint64) {
	if mp == nil || mp.vocabMask == 0 || wlen == 0 || wlen > uint32(mp.vocabMaxLen) {
		return 0, 0
	}
	if symHash == 0 {
		symHash = 1
	}
	wl := uint16(wlen)
	slot := uint32(symHash^(symHash>>32)) & mp.vocabMask
	for {
		ve := &mp.vocabTab[slot]
		if ve.symHash == 0 {
			return 0, 0
		}
		if ve.symHash == symHash && ve.wordLen == wl && ve.pack8 == pack8 {
			return ve.vocabID, ve.classMask
		}
		slot = (slot + 1) & mp.vocabMask
	}
}

func morphMatchStepGo(st *compiledMorphStep, evt *morphAtomEvtGo, ring *[16]morphAtomEvtGo, atomIdx uint32, trackBit uint8) bool {
	if (st.tracksMask & trackBit) == 0 {
		return false
	}
	if (st.famMask & (uint16(1) << evt.fam)) == 0 {
		return false
	}
	if st.reqVocabID != 0 && evt.vocabID != st.reqVocabID {
		return false
	}
	if st.reqClassMask != 0 && (evt.classMask&st.reqClassMask) == 0 {
		return false
	}
	if st.forbidClassMask != 0 && (evt.classMask&st.forbidClassMask) != 0 {
		return false
	}
	if st.reqOp != 0 && evt.op != st.reqOp {
		return false
	}
	if st.reqCh != 0 && (evt.ch|st.chFoldMask) != st.reqCh {
		return false
	}
	if (evt.flags & st.reqFlags) != st.reqFlags {
		return false
	}
	if (evt.flags & st.forbidFlags) != 0 {
		return false
	}
	if st.reqBoundAny != 0 && (evt.preBound&st.reqBoundAny) == 0 {
		return false
	}
	if st.forbidBound != 0 && (evt.preBound&st.forbidBound) != 0 {
		return false
	}
	if st.minLen != 0 && evt.tokLen < st.minLen {
		return false
	}
	if st.maxLen != 0 && evt.tokLen > st.maxLen {
		return false
	}
	if st.lbOffset != 0 {
		if atomIdx < uint32(st.lbOffset) {
			return false
		}
		prev := &ring[(atomIdx-uint32(st.lbOffset))&15]
		switch st.lbOp {
		case MorphLBSameSymHash:
			if evt.symHash == 0 || prev.symHash != evt.symHash {
				return false
			}
		case MorphLBDiffSymHash:
			if prev.symHash == evt.symHash {
				return false
			}
		case MorphLBMagEq:
			if prev.fam != MorphFamNumeric || evt.fam != MorphFamNumeric || prev.symHash != evt.symHash {
				return false
			}
		case MorphLBMagNeq:
			if prev.fam != MorphFamNumeric || evt.fam != MorphFamNumeric || prev.symHash == evt.symHash {
				return false
			}
		case MorphLBPrevChEq:
			if prev.ch != uint8(st.lbArg) {
				return false
			}
		case MorphLBPrevVocabEq:
			if prev.vocabID != st.lbArg {
				return false
			}
		case MorphLBPrevClassBit:
			if st.lbArg >= 64 || (prev.classMask&(uint64(1)<<st.lbArg)) == 0 {
				return false
			}
		}
	}
	return true
}

func (mp *compiledMorphemeProg) pushEventGo(run *morphReactiveRunnerGo, evt morphAtomEvtGo) {
	if mp == nil || mp.numRules == 0 {
		return
	}
	idx := run.atomIdx
	if idx == 0 && evt.fam != MorphFamEOF {
		evt.flags |= MorphAtomFirst | MorphAtomAtSOL
	} else if evt.preBound&MorphBoundLineBreak != 0 {
		evt.flags |= MorphAtomAtSOL
	}

	// 1. Gather starter masks for this atom event.
	var spawn [MaxMorphemeWords]uint64
	var spawnWords uint16
	nw := mp.numWords

	if idx == 0 {
		for w := 0; w < nw; w++ {
			if m := mp.startFirst[w]; m != 0 {
				spawn[w] |= m
				spawnWords |= uint16(1) << w
			}
		}
	}
	if evt.fam != MorphFamEOF {
		for w := 0; w < nw; w++ {
			if m := mp.startAny[w] | mp.famStart[evt.fam&15][w]; m != 0 {
				spawn[w] |= m
				spawnWords |= uint16(1) << w
			}
		}
		if evt.vocabID != 0 && int(evt.vocabID) < len(mp.vocabStartLo) {
			for k := mp.vocabStartLo[evt.vocabID]; k < mp.vocabStartHi[evt.vocabID]; k++ {
				e := mp.startPool[k]
				spawn[e.wordIdx] |= e.mask
				spawnWords |= uint16(1) << e.wordIdx
			}
		}
		for cm := evt.classMask; cm != 0; cm &= cm - 1 {
			cid := bits.TrailingZeros64(cm)
			for k := mp.classStartLo[cid]; k < mp.classStartHi[cid]; k++ {
				e := mp.startPool[k]
				spawn[e.wordIdx] |= e.mask
				spawnWords |= uint16(1) << e.wordIdx
			}
		}
		if evt.ch < 128 {
			for k := mp.chStartLo[evt.ch]; k < mp.chStartHi[evt.ch]; k++ {
				e := mp.startPool[k]
				spawn[e.wordIdx] |= e.mask
				spawnWords |= uint16(1) << e.wordIdx
			}
		}
	} else {
		for w := 0; w < nw; w++ {
			if m := mp.famStart[MorphFamEOF][w]; m != 0 {
				spawn[w] |= m
				spawnWords |= uint16(1) << w
			}
		}
	}

	workWords := run.activeWords | spawnWords
	if workWords != 0 {
		var nextState [MaxMorphemeWords]uint64
		var nextWords uint16
		for wm := workWords; wm != 0; wm &= wm - 1 {
			w := bits.TrailingZeros16(wm)
			prevBits := run.state[w]
			allBits := prevBits | spawn[w]
			wBase := w << 6
			var outWord uint64
			for bitsMask := allBits; bitsMask != 0; bitsMask &= bitsMask - 1 {
				b := bits.TrailingZeros64(bitsMask)
				bit := uint64(1) << b
				st := &mp.steps[wBase+b]
				if morphMatchStepGo(st, &evt, &run.ring, idx, run.trackBit) {
					if st.acceptHere != 0 {
						rid := st.ruleID
						run.hits[rid>>6] |= uint64(1) << (rid & 63)
					}
					outWord |= st.nextMask
				}
				// Gap-waiting applies only to states already live prior to this atom (not newly spawned on this atom).
				if (prevBits&bit) != 0 && (st.loopMode == MorphLoopGap || st.loopMode == MorphLoopGapRepeat) &&
					evt.fam != MorphFamEOF &&
					(st.tracksMask&run.trackBit) != 0 &&
					(evt.preBound&st.gapForbidBound) == 0 &&
					(st.gapForbidFam&(uint16(1)<<evt.fam)) == 0 &&
					(st.gapForbidCh == 0 || evt.ch != st.gapForbidCh) {
					outWord |= bit
				}
			}
			if outWord != 0 {
				nextState[w] = outWord
				nextWords |= uint16(1) << w
			}
		}
		run.state = nextState
		run.activeWords = nextWords
	}

	if evt.fam != MorphFamEOF {
		run.ring[idx&15] = evt
		run.atomIdx = idx + 1
	}
}
