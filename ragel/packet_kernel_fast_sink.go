package ragel

import "math/bits"

// CompactZeroStats holds a strictly read-only summary of a single-track
// zero-effects action column for synchronous consumption during a FlowFastSink
// callback. Borrowed array pointers remain valid only until the callback returns.
type CompactZeroStats struct {
	prog           *Program
	RawByteMask    [4]uint64
	Flags          *[FlagWords]uint64
	HeadRoles      *[6]uint16
	TailRoles      *[6]uint16
	Trans          *[36]uint16
	RawSketch12    *[12]float32
	Sketch         DeferredSketch12
	ZeroIdx        int32
	DirtyFlagWords uint32
	RawDecodeFlags DecodeFlags
	RawTrim        TrackTrimStats
	Entropy        float64
	MinWinEntropy  float64
	MaxWinEntropy  float64
	BytesTotal     int
	MaxWSRun       int
	IndentedLines  int
	Digits         int
	Uppers         int
	Lowers         int
	HexChars       int
	Vowels         int
	WeirdSpaces    int
	Ctrls          int
	HighBytes      int
	Alphas         int
	Spaces         int
	B64Chars       int
	Symbols        int
	DistinctSyms   int
	Slashes        int
	Backslashes    int
	QuotesSingle   int
	QuotesDouble   int
	QuotesTick     int
	RepeatAdj      int
	PeriodicAdj    int
	TokenSwitches  int
	CaseFlips      int
	AlphaAdj       int
	RawMaxNest     int
	RawBracketImb  int
	LongestASCII   int
	FreqDot        uint16
	FreqDash       uint16
	FreqGt         uint16
	FreqPct        uint16
	FreqSemi       uint16
	FreqComma      uint16
	FreqLBrace     uint16
	CaptureSlots   [4]uint16
	HasAllowSlots  bool
	CaptureReg     int32
	B64Len         int
	B64ArenaOff    uint32
	B64Buf         []byte
	B64PfxDecoded  bool
	B64MaskHit     bool
	ValidUTF8      bool
	HasEntropy     bool
	HasWinEntropy  bool
	RunHit         bool
	TrackOnly      bool
	Dec            *CompactDecZeroStats
}

// CompactDecZeroStats holds a strictly read-only summary of a fused
// TrackDecoded zero-effects column attached to CompactZeroStats.Dec.
type CompactDecZeroStats struct {
	prog               *Program
	NormByteMask       [4]uint64
	Flags              *[FlagWords]uint64
	NormSketch12       *[12]float32
	DirtyFlagWords     uint32
	NormDecodeFlags    DecodeFlags
	NormTrim           TrackTrimStats
	NormLen            int
	URLEncBytes        int
	HTMLEntCount       int
	HexUniEsc          int
	JSONASCIIEscapes   int
	HTMLNumericASCII   int
	EvasionUnicodeHits int
	BidiMarkHits       int
	LatinFoldHits      int
	LatinInfixHits     int
	CommentHits        int
	NullBytes          int
	NestedLayers       int
	NormDigits         int
	NormAlphas         int
	NormVowels         int
	NormBlanks         int
	NormSpaces         int
	NormNewlines       int
	NormSlashes        int
	NormHighBytes      int
	NormLetterBytes    int
	NormOverlongLeads  int
	NormSymbols        int
	NormMaxWSRun       int
	NormIndentedLines  int
	RawCatMask         uint16
	DecCatMask         uint16
	NormPrefix         [4]uint16
	CaptureSlots       [4]uint16
	CaptureReg         int32
	HasAllowSlots      bool
	NormValidUTF8      bool
	QueryPlusDecoded   bool
	SingleLayerURL     bool
	URLDecodedUpper    bool
}

// Flag reports whether the specified FlagID bit was set on the decoded track.
func (d *CompactDecZeroStats) Flag(id FlagID) bool {
	if d == nil || d.Flags == nil {
		return false
	}
	w := uint(id >> 6)
	if w >= FlagWords || d.DirtyFlagWords&(uint32(1)<<w) == 0 {
		return false
	}
	return d.Flags[w]&(uint64(1)<<(id&63)) != 0
}

// Intersects reports whether any active decoded-track flag overlaps mask.
func (d *CompactDecZeroStats) Intersects(mask *[FlagWords]uint64) bool {
	if d == nil || d.Flags == nil || mask == nil {
		return false
	}
	for dw := d.DirtyFlagWords; dw != 0; {
		wi := bits.TrailingZeros32(dw)
		dw &= dw - 1
		if d.Flags[wi]&mask[wi] != 0 {
			return true
		}
	}
	return false
}

// LiteralMask reads a compiled ObserveLiterals mask directly from decoded-track
// flags without rescanning. Matches LiteralProjection.Mask bit-for-bit.
func (d *CompactDecZeroStats) LiteralMask(mask *LiteralMask) (result [2]uint64, ok bool) {
	if d == nil || d.prog == nil || d.Flags == nil || mask == nil {
		return
	}
	for _, bound := range d.prog.observedMasks {
		if bound.mask != mask {
			continue
		}
		i := bound.base
		dirty := d.DirtyFlagWords >> i
		if dirty&1 != 0 {
			result[0] = d.Flags[i]
			if bound.width != 0 {
				result[0] = (result[0] >> bound.shift) & (uint64(1)<<bound.width - 1)
			}
		}
		if bound.words == 2 && dirty&2 != 0 {
			result[1] = d.Flags[i+1]
		}
		return result, true
	}
	return
}

// LiteralBits reads the primary ObserveLiterals bank directly from decoded-track
// flags. Matches LiteralProjection.Bits bit-for-bit.
func (d *CompactDecZeroStats) LiteralBits() (uint64, bool) {
	if d == nil || d.prog == nil || d.Flags == nil || d.prog.factIndex == 0 {
		return 0, false
	}
	idx := d.prog.factIndex - 1
	if d.DirtyFlagWords&(uint32(1)<<idx) == 0 {
		return 0, true
	}
	return d.Flags[idx], true
}

// Flag reports whether the specified FlagID bit was set on the raw track.
func (s *CompactZeroStats) Flag(id FlagID) bool {
	if s == nil || s.Flags == nil {
		return false
	}
	w := uint(id >> 6)
	if w >= FlagWords || s.DirtyFlagWords&(uint32(1)<<w) == 0 {
		return false
	}
	return s.Flags[w]&(uint64(1)<<(id&63)) != 0
}

// Intersects reports whether any active raw-track flag overlaps mask.
func (s *CompactZeroStats) Intersects(mask *[FlagWords]uint64) bool {
	if s == nil || s.Flags == nil || mask == nil {
		return false
	}
	for dw := s.DirtyFlagWords; dw != 0; {
		wi := bits.TrailingZeros32(dw)
		dw &= dw - 1
		if s.Flags[wi]&mask[wi] != 0 {
			return true
		}
	}
	return false
}

// LiteralMask reads a compiled ObserveLiterals mask directly from raw-track
// flags without rescanning. Matches LiteralProjection.Mask bit-for-bit.
func (s *CompactZeroStats) LiteralMask(mask *LiteralMask) (result [2]uint64, ok bool) {
	if s == nil || s.prog == nil || s.Flags == nil || mask == nil {
		return
	}
	for _, bound := range s.prog.observedMasks {
		if bound.mask != mask {
			continue
		}
		i := bound.base
		dirty := s.DirtyFlagWords >> i
		if dirty&1 != 0 {
			result[0] = s.Flags[i]
			if bound.width != 0 {
				result[0] = (result[0] >> bound.shift) & (uint64(1)<<bound.width - 1)
			}
		}
		if bound.words == 2 && dirty&2 != 0 {
			result[1] = s.Flags[i+1]
		}
		return result, true
	}
	return
}

// LiteralBits reads the primary ObserveLiterals bank directly from raw-track
// flags. Matches LiteralProjection.Bits bit-for-bit.
func (s *CompactZeroStats) LiteralBits() (uint64, bool) {
	if s == nil || s.prog == nil || s.Flags == nil || s.prog.factIndex == 0 {
		return 0, false
	}
	idx := s.prog.factIndex - 1
	if s.DirtyFlagWords&(uint32(1)<<idx) == 0 {
		return 0, true
	}
	return s.Flags[idx], true
}

// FastFieldID carries the compact, strictly read-only field identity fields
// consumed by FlowFastSink callbacks without copying the full FlowIdentity struct.
const (
	FastItemDup uint8 = 1 << iota
	FastItemDupUnk
	FastItemBadName
	FastItemUnbal
)

type FastFieldID struct {
	Part       FlowPart
	PropRole   Role
	ValMask    uint16
	Bare       bool
	ItemFlags  uint8
	ScopeTag   uint8
	ScopeDepth uint8
	Parent     int32
	ScopeID    int32
	PropClass  Class
}

// FlowFastSink is an optional fast-path interface on FlowSink for consumers
// that consume read-only committed field facts directly without per-field
// FlowOutput / FieldFacts struct copying. Every argument is strictly read-only.
type FlowFastSink interface {
	FastFieldMode() bool
	CommitWire(id FastFieldID, role Role, rawStart, rawEnd int, exact uint16, status GrammarStatus)
	CommitEmpty(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, status GrammarStatus, hasItem bool)
	CommitConstant(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, exact uint16, status GrammarStatus, hasItem bool) bool
	CommitDropped(id FastFieldID, rawStart, rawEnd int, stats *CompactZeroStats) bool
	CommitScalar(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, hasItem bool, keyStart, keyEnd int, v *ViewFacts, sketch DeferredSketch12) bool
	CommitZeroAction(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, hasItem bool, keyStart, keyEnd int, unclosed bool, imbalance int, win SyntaxWindow, stats *CompactZeroStats) bool
}

// CompactScalar mirrors C pk_scalar_out byte-for-byte (104B, verified at init)
// for zero-copy read-only consumption during FlowCompactScalarSink.
type CompactScalar struct {
	Forms          uint64
	Counts         uint64
	Channels       uint64
	Entropy        float64
	Spread         float64
	Sketch         [12]int16
	SplitHead      [2]uint8
	SplitTotal     [2]uint8
	GroupHead      [6]uint8
	GroupTotal     [6]uint8
	Width          int32
	RunHits        uint8
	FollowedHits   uint8
	WordTags       uint8
	WordHits       uint8
	WordWhole      uint8
	Adjacent       uint8
	Lag3           uint8
	Lag2Only       uint8
	Tags           uint8
	Partitioned    uint8
	Complete       uint8
	EntropyKnown   uint8
	SketchDeferred uint8
	AdmitKind      uint8 // 0=unknown, 1=Hex, 2=Identifier, 3=Number
	SketchKeyLen   uint16
	SketchKeyOff   uint32
}

// FlowCompactScalarSink is an optional extension to FlowFastSink that avoids
// copying admitted <=64B scalar fields into ViewFacts / Rollup.
type FlowCompactScalarSink interface {
	CommitCompactScalar(
		id FastFieldID, role Role,
		rawStart, rawEnd int,
		view GrammarView, alias bool, hasItem bool,
		keyStart, keyEnd int,
		sc *CompactScalar, mask *[4]uint64,
		winBest uint64, winEnd int32, winKnown bool,
		words uint64, classes Class,
		sketch DeferredSketch12,
	) bool
}
