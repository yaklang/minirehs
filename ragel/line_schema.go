package ragel

import (
	"bytes"
	"unicode/utf8"
)

// LineSchema is a domain-agnostic, declarative multi-line document classifier.
// Callers supply all byte masks, literal sets, prefixes, stopwords, structural
// rules, and scoring tiers via LineSchemaSpec. Hot-path execution uses
// SIMD-accelerated bytes.IndexByte('\n') slicing with zero heap allocations
// and falls back to a bounded dual-lane streaming path only when escape-shadow
// decoding or pending-whitespace overflow applies.

const (
	MaxLineSlots  = 8
	MaxLinePrefix = 300
	LineNoSlot    = uint8(0xff)
)

// LinePosCheck verifies that a byte at Offset matches Mask.
type LinePosCheck struct {
	Offset uint8
	Mask   [4]uint64
}

// LineMaskReq requires literal-mask output bits across the full line,
// first 64 bytes, or first 48 bytes.
type LineMaskReq struct {
	All uint64
	M64 uint64
	M48 uint64
}

// LineHeadMatchSpec declares a structured single-line prefix/header shape.
type LineHeadMatchSpec struct {
	MinLen               uint16
	LeadMask             [4]uint64
	HasLeadMask          bool
	PosChecks            []LinePosCheck
	Prefixes             []string
	RequireByte          byte
	RequireByteFrom      uint8
	RequireByteAfterZero bool
	HasRequireByte       bool
	MaxScanLen           uint16 // 0 = full line prefix
	MaskAnyOf            []LineMaskReq
}

// LineBorderCheck matches a line bounded by EdgeByte with at least MinCount CountByte.
type LineBorderCheck struct {
	EdgeByte  byte
	CountByte byte
	MinCount  uint16
}

// LineCommentRule recognizes comment lines by prefix byte.
type LineCommentRule struct {
	PrefixByte        byte
	MinTotalLine      uint16
	MarkRepeat        bool
	MarkFirstLine     bool
	FirstLineSepByte  byte
	MinFirstLineBytes uint16
}

// LineOuterEnclosure rejects documents wrapped in a caller-specified outer container.
type LineOuterEnclosure struct {
	Enabled       bool
	MinLen        int
	SkipWS        [4]uint64
	ObjOpen       byte
	ObjClose      byte
	ObjFirstOK    [4]uint64
	ArrOpen       byte
	ArrClose      byte
	ArrFirstOK    [4]uint64
	ArrCancelByte byte
}

type LineRuleKind uint8

const (
	LineRuleNone LineRuleKind = iota
	LineRuleHeadMatch
	LineRuleBracketedHeader
	LineRuleBlockOpen
	LineRuleBlockClose
	LineRuleBlockStmt
	LineRuleKeyValue
	LineRuleListItem
	LineRuleDelimitedRow
	LineRuleHeaderPrefix
	LineRuleHeaderBody
	LineRuleMultiGapRow
	LineRuleWordDirective
)

// LineRuleSpec declares a single per-line structural classifier.
type LineRuleSpec struct {
	Kind             LineRuleKind
	Slot             uint8
	AltSlot          uint8 // LineNoSlot when unused
	RequireWithinCap bool
	Sep              byte
	OpenByte         byte
	CloseByte        byte
	MinLen           uint16
	MaxLen           uint16
	MinKey           uint8
	MaxKey           uint8
	MinIdentLen      uint8
	MaxIdentLen      uint8
	AllowQuotedIdent bool
	ForbidByte       byte
	HasForbidByte    bool
	AfterSepMask     [4]uint64
	HasAfterSepMask  bool
	StripPrefixes    []string
	AltAllowByte     byte
	AltMaxCount      uint8
	IdentMask        [4]uint64
	FirstKeyMask     [4]uint64
	BadMask          [4]uint64
	BadTailMask      [4]uint64
	CountByte        byte
	MaxCount         uint16
	MinCount         uint16
	ForbidTailByte   byte
	HasForbidTail    bool
	GapByte          byte
	OnlyFirstActive  bool
	RequiresHeader   bool
	SetsHeader       bool
	SetHdrOnNoLower  bool
	Prefixes         []string
	ExactWords       []string
	StopWords        []string
	Borders          []LineBorderCheck
	Heads            []LineHeadMatchSpec
}

// LineScoreTier evaluates summary hit ratios into a caller-defined score.
type LineScoreTier struct {
	MinTotal          uint16
	MaxTotal          uint16 // 0 = unbounded
	MinActive         uint16
	RequireNoDoubleNL bool
	RequireZeroDepth  bool
	RequireHeader     bool
	SlotA             uint8
	MinSlotA          uint16
	SlotB             uint8 // LineNoSlot when unused
	RatioNum          uint16
	RatioDen          uint16
	Score             int32
}

// LineSchemaSpec configures a compiled multi-line document schema.
type LineSchemaSpec struct {
	MinBytes              int
	MaxBytes              int
	PendingSpaceCap       int // 0 disables synthetic-newline pending-space overflow
	LineCap               int // defaults to MaxLinePrefix (300)
	MaxLines              int
	MaxBadLines           int // 0 = unlimited
	EnableEscapeShadow    bool
	EscapeShadowMaxBytes  int
	TrimWS                [4]uint64
	LineTrimWS            [4]uint64
	LowerMask             [4]uint64
	HardRejectBytes       [4]uint64
	RejectBytes           [4]uint64
	RejectLeadBytes       [4]uint64
	OuterEnclosure        LineOuterEnclosure
	GlobalAC              []LiteralBit
	GlobalRejectMask      uint64
	GlobalPairRejects     [][2]uint8
	RepeatCommentConflict uint64
	FirstLineConflict     uint64
	LineAC                []LiteralBit
	RejectLinePrefixes    []string
	Comments              []LineCommentRule
	Rules                 []LineRuleSpec
	ScoreTiers            []LineScoreTier
	ShadowEscChar         byte
	ShadowDisableEsc      []byte
	ShadowMarkEsc         []byte
	ShadowEmitMap         [][2]byte
	ShadowMinSkipRaw      int32
}

// LineStats is a fixed-size, pointer-free value returned by EvalBytes/EvalTrack.
type LineStats struct {
	Score        int32
	Rejected     uint8
	BadUTF8      uint8
	SawDoubleNL  uint8
	ShadowUsed   uint8
	HasHeader    uint8
	TotalLines   uint16
	ActiveLines  uint16
	CommentLines uint16
	BadLines     uint16
	EndDepth     uint16
	TrimmedLen   uint32
	RuleHits     [MaxLineSlots]uint16
}

// LineSchema is an immutable compiled multi-line document classifier.
type LineSchema struct {
	trackTrim          bool
	minBytes           int
	maxBytes           int
	pendingSpaceCap    int
	lineCap            int
	maxLines           int
	maxBadLines        int
	enableShadow       bool
	shadowLimit        int
	trimWS             [4]uint64
	lineTrimWS         [4]uint64
	lowerMask          [4]uint64
	hardReject         [4]uint64
	rejectBytes        [4]uint64
	rejectLead         [4]uint64
	outer              LineOuterEnclosure
	globalAC           *LiteralMask
	globalRejectMask   uint64
	globalPairRejects  [][2]uint8
	repeatCmtConflict  uint64
	firstLineConflict  uint64
	lineAC             *LiteralMask
	rejectLinePrefixes []string
	comments           []LineCommentRule
	rules              []LineRuleSpec
	scoreTiers         []LineScoreTier
	shadowEscChar      byte
	shadowDisableMask  [4]uint64
	shadowMarkMask     [4]uint64
	shadowEmitLUT      [256]byte
	shadowHasEmit      [256]bool
	shadowMinSkipRaw   int32
	shadowRejectSafe   bool
	shadowOuterSafe    bool
}

func lineMaskHas(m *[4]uint64, c byte) bool {
	return m[c>>6]&(uint64(1)<<(c&63)) != 0
}

func lineHasAnyMaskByte(b []byte, m *[4]uint64) bool {
	for i := 0; i < len(b); i++ {
		c := b[i]
		if m[c>>6]&(uint64(1)<<(c&63)) != 0 {
			return true
		}
	}
	return false
}

func lineSliceEqualFold(a []byte, lower string) bool {
	if len(a) != len(lower) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if asciiLowerLUT[a[i]] != lower[i] {
			return false
		}
	}
	return true
}

func lineSliceHasPrefixFold(a []byte, lower string) bool {
	if len(a) < len(lower) {
		return false
	}
	for i := 0; i < len(lower); i++ {
		if asciiLowerLUT[a[i]] != lower[i] {
			return false
		}
	}
	return true
}

func lineTrimByMask(b []byte, m *[4]uint64) []byte {
	i, j := 0, len(b)
	for i < j && lineMaskHas(m, b[i]) {
		i++
	}
	for j > i && lineMaskHas(m, b[j-1]) {
		j--
	}
	return b[i:j]
}

func lineCloneLower(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		b := []byte(s)
		for j := range b {
			b[j] = asciiLowerLUT[b[j]]
		}
		out[i] = string(b)
	}
	return out
}

// CompileLineSchema compiles spec into an immutable LineSchema.
func CompileLineSchema(spec LineSchemaSpec) *LineSchema {
	var globalAC, lineAC *LiteralMask
	if len(spec.GlobalAC) > 0 {
		var err error
		globalAC, err = CompileLiteralMask(spec.GlobalAC)
		if err != nil {
			panic("ragel.CompileLineSchema globalAC: " + err.Error())
		}
	}
	if len(spec.LineAC) > 0 {
		var err error
		lineAC, err = CompileLiteralMask(spec.LineAC)
		if err != nil {
			panic("ragel.CompileLineSchema lineAC: " + err.Error())
		}
	}
	s := &LineSchema{
		trackTrim:          spec.TrimWS == trackWhitespace,
		minBytes:           spec.MinBytes,
		maxBytes:           spec.MaxBytes,
		pendingSpaceCap:    spec.PendingSpaceCap,
		lineCap:            spec.LineCap,
		maxLines:           spec.MaxLines,
		maxBadLines:        spec.MaxBadLines,
		enableShadow:       spec.EnableEscapeShadow,
		shadowLimit:        spec.EscapeShadowMaxBytes,
		trimWS:             spec.TrimWS,
		lineTrimWS:         spec.LineTrimWS,
		lowerMask:          spec.LowerMask,
		hardReject:         spec.HardRejectBytes,
		rejectBytes:        spec.RejectBytes,
		rejectLead:         spec.RejectLeadBytes,
		outer:              spec.OuterEnclosure,
		globalAC:           globalAC,
		globalRejectMask:   spec.GlobalRejectMask,
		globalPairRejects:  append([][2]uint8(nil), spec.GlobalPairRejects...),
		repeatCmtConflict:  spec.RepeatCommentConflict,
		firstLineConflict:  spec.FirstLineConflict,
		lineAC:             lineAC,
		rejectLinePrefixes: lineCloneLower(spec.RejectLinePrefixes),
		comments:           append([]LineCommentRule(nil), spec.Comments...),
		scoreTiers:         append([]LineScoreTier(nil), spec.ScoreTiers...),
		shadowEscChar:      spec.ShadowEscChar,
		shadowMinSkipRaw:   spec.ShadowMinSkipRaw,
	}
	if s.lineCap <= 0 || s.lineCap > MaxLinePrefix {
		s.lineCap = MaxLinePrefix
	}
	if s.maxBytes <= 0 {
		s.maxBytes = 16384
	}
	if s.maxLines <= 0 {
		s.maxLines = 120
	}
	if s.pendingSpaceCap > 64 {
		panic("ragel.CompileLineSchema: PendingSpaceCap exceeds 64")
	}
	if s.shadowLimit <= 0 {
		s.shadowLimit = 4096
	}
	if s.shadowLimit > s.maxBytes {
		s.shadowLimit = s.maxBytes
	}
	if s.trimWS == ([4]uint64{}) {
		s.trimWS = BuildByteSetMask(" \t\n\v\f\r")
	}
	if s.lineTrimWS == ([4]uint64{}) {
		s.lineTrimWS = BuildByteSetMask(" \t\r\n")
	}
	if s.enableShadow {
		if s.shadowEscChar == 0 {
			s.shadowEscChar = '\\'
		}
		for _, c := range spec.ShadowDisableEsc {
			s.shadowDisableMask[c>>6] |= uint64(1) << (c & 63)
		}
		for _, c := range spec.ShadowMarkEsc {
			s.shadowMarkMask[c>>6] |= uint64(1) << (c & 63)
		}
		for _, kv := range spec.ShadowEmitMap {
			s.shadowEmitLUT[kv[0]] = kv[1]
			s.shadowHasEmit[kv[0]] = true
		}
		s.shadowRejectSafe = !lineMaskHas(&s.rejectBytes, s.shadowEscChar)
		if s.shadowRejectSafe {
			for b := 0; b < 256; b++ {
				if lineMaskHas(&s.rejectBytes, byte(b)) && s.shadowHasEmit[b] {
					s.shadowRejectSafe = false
					break
				}
			}
		}
		if s.outer.Enabled && s.minBytes >= s.outer.MinLen {
			safe := true
			checkOuterByte := func(c byte) {
				if c == 0 {
					return
				}
				if c == s.shadowEscChar || s.shadowHasEmit[c] {
					safe = false
					return
				}
				for k := 0; k < 256; k++ {
					if s.shadowHasEmit[k] && s.shadowEmitLUT[k] == c {
						safe = false
						return
					}
				}
			}
			checkOuterByte(s.outer.ObjOpen)
			checkOuterByte(s.outer.ObjClose)
			checkOuterByte(s.outer.ArrOpen)
			checkOuterByte(s.outer.ArrClose)
			checkOuterByte(s.outer.ArrCancelByte)
			s.shadowOuterSafe = safe
		}
	}
	s.rules = make([]LineRuleSpec, len(spec.Rules))
	for i, r := range spec.Rules {
		r.Prefixes = lineCloneLower(r.Prefixes)
		r.ExactWords = lineCloneLower(r.ExactWords)
		r.StopWords = lineCloneLower(r.StopWords)
		r.StripPrefixes = lineCloneLower(r.StripPrefixes)
		r.Borders = append([]LineBorderCheck(nil), r.Borders...)
		if len(r.Heads) > 0 {
			r.Heads = append([]LineHeadMatchSpec(nil), r.Heads...)
			for hi := range r.Heads {
				r.Heads[hi].Prefixes = lineCloneLower(r.Heads[hi].Prefixes)
				r.Heads[hi].PosChecks = append([]LinePosCheck(nil), r.Heads[hi].PosChecks...)
				r.Heads[hi].MaskAnyOf = append([]LineMaskReq(nil), r.Heads[hi].MaskAnyOf...)
			}
		}
		s.rules[i] = r
	}
	return s
}

func (s *LineSchema) globalMaskDead(mask uint64) bool {
	if mask&s.globalRejectMask != 0 {
		return true
	}
	for i := 0; i < len(s.globalPairRejects); i++ {
		a, b := s.globalPairRejects[i][0], s.globalPairRejects[i][1]
		if (mask&(uint64(1)<<a)) != 0 && (mask&(uint64(1)<<b)) != 0 {
			return true
		}
	}
	return false
}

// Compile the same alphabet as the cursor, not a second definition of
// whitespace owned by a schema. Only equivalent subscriptions can share
// its committed extent and longest run.
var trackWhitespace = func() (m [4]uint64) {
	for b, ws := range trimWSLUT {
		if ws {
			m[b>>6] |= 1 << (b & 63)
		}
	}
	return
}()

// documentExtent lends this spelling's committed summary to EOF actions.
// An ordinary match (including one ending at EOF), a base64 view, and a
// track without an alphabet cannot supply the proof.
func (ctx *ActionCtx) documentExtent() (*TrackTrimStats, *[4]uint64, int) {
	n := len(ctx.trackBuf)
	if n == 0 || ctx.sc == nil || ctx.mFrom != n || ctx.mTo != n {
		return nil, nil, 0
	}
	st := &ctx.sc.Stats
	trim, mask, run := &st.RawTrim, &st.RawByteMask, st.RawMaxWSRun
	switch ctx.trackKind {
	case TrackRaw:
		if st.BytesTotal != n {
			return nil, nil, 0
		}
	case TrackDecoded:
		if !st.HasDecoded || st.NormLen != n {
			return nil, nil, 0
		}
		trim, mask, run = &st.NormTrim, &st.NormByteMask, st.NormMaxWSRun
	default:
		return nil, nil, 0
	}
	if mask[0]|mask[1]|mask[2]|mask[3] == 0 || trim.LeadWS+trim.TrimLen+trim.TrailWS != n ||
		uint(trim.LeadWS) > uint(n) || uint(trim.TrimLen) > uint(n-trim.LeadWS) {
		return nil, nil, 0
	}
	return trim, mask, run
}

func (s *LineSchema) hasShadowMark(buf []byte) bool {
	esc := s.shadowEscChar
	for i := 0; i < len(buf); {
		j := bytes.IndexByte(buf[i:], esc)
		if j < 0 {
			return false
		}
		i += j + 1
		if i >= len(buf) {
			return false
		}
		b := buf[i]
		if lineMaskHas(&s.shadowDisableMask, b) {
			return false
		}
		if lineMaskHas(&s.shadowMarkMask, b) {
			return true
		}
		i++
	}
	return false
}

// EvalTrack classifies ctx's active track buffer without exposing raw bytes.
func (s *LineSchema) EvalTrack(ctx *ActionCtx) LineStats {
	if s == nil || ctx == nil {
		return LineStats{Rejected: 1}
	}
	buf := ctx.trackBuf
	if s.trackTrim && len(buf) >= s.minBytes {
		if trim, mask, run := ctx.documentExtent(); trim != nil {
			for i, bits := range mask {
				if bits&s.hardReject[i] != 0 {
					return LineStats{Rejected: 1}
				}
			}
			if !s.enableShadow || s.shadowRejectSafe {
				for i, bits := range mask {
					if bits&s.rejectBytes[i] != 0 {
						return LineStats{Rejected: 1}
					}
				}
			}
			if trim.TrimLen == 0 || trim.TrimLen < s.minBytes ||
				((!s.enableShadow || trim.FirstByte != s.shadowEscChar) && lineMaskHas(&s.rejectLead, trim.FirstByte)) {
				return LineStats{Rejected: 1}
			}
			b := buf[trim.LeadWS : trim.LeadWS+trim.TrimLen]
			if s.outer.Enabled && len(b) >= s.outer.MinLen && (!s.enableShadow || s.shadowOuterSafe) {
				first, last := b[0], b[len(b)-1]
				if first == s.outer.ObjOpen && last == s.outer.ObjClose {
					for i := 1; i < len(b); i++ {
						if !lineMaskHas(&s.outer.SkipWS, b[i]) {
							if (!s.enableShadow || b[i] != s.shadowEscChar) && lineMaskHas(&s.outer.ObjFirstOK, b[i]) {
								return LineStats{Rejected: 1}
							}
							break
						}
					}
				} else if first == s.outer.ArrOpen && last == s.outer.ArrClose &&
					(s.outer.ArrCancelByte == 0 || !lineMaskHas(mask, s.outer.ArrCancelByte)) {
					for i := 1; i < len(b); i++ {
						if !lineMaskHas(&s.outer.SkipWS, b[i]) {
							if (!s.enableShadow || b[i] != s.shadowEscChar) && lineMaskHas(&s.outer.ArrFirstOK, b[i]) {
								return LineStats{Rejected: 1}
							}
							break
						}
					}
				}
			}
			// Shadow decoding only affects the result when len(buf) <= shadowLimit
			// and an escape sequence can actually trigger shadowChanged before a disabling escape.
			if s.enableShadow && len(buf) <= s.shadowLimit && lineMaskHas(mask, s.shadowEscChar) && s.hasShadowMark(buf) {
				return s.evalStream(buf)
			}
			if s.enableShadow && !s.shadowRejectSafe {
				for i, bits := range mask {
					if bits&s.rejectBytes[i] != 0 {
						return LineStats{Rejected: 1}
					}
				}
			}
			if lineMaskHas(&s.rejectLead, trim.FirstByte) {
				return LineStats{Rejected: 1}
			}
			if s.pendingSpaceCap > 0 && run > s.pendingSpaceCap {
				// The longest run may consist entirely of outer whitespace.
				if run > trim.LeadWS && run > trim.TrailWS {
					return s.evalStream(buf)
				}
				return s.evalFast(buf)
			}
			return s.evalLines(b, mask[2]|mask[3] != 0)
		}
	}
	return s.EvalBytes(buf)
}

// MatchPosAt verifies a bounded list of positional byte checks relative to start
// on ctx's active track without exposing raw bytes.
func (s *LineSchema) MatchPosAt(ctx *ActionCtx, start int, checks []LinePosCheck) bool {
	if ctx == nil || start < 0 || start >= len(ctx.trackBuf) {
		return false
	}
	line := ctx.trackBuf[start:]
	for i := 0; i < len(checks); i++ {
		pc := &checks[i]
		if int(pc.Offset) >= len(line) || !lineMaskHas(&pc.Mask, line[pc.Offset]) {
			return false
		}
	}
	return true
}

// EvalBytes classifies buf using the compiled schema.
func (s *LineSchema) EvalBytes(buf []byte) LineStats {
	if len(buf) < s.minBytes {
		return LineStats{Rejected: 1}
	}
	if s.enableShadow {
		probeLen := len(buf)
		if probeLen > s.shadowLimit {
			probeLen = s.shadowLimit
		}
		if bytes.IndexByte(buf[:probeLen], s.shadowEscChar) >= 0 {
			return s.evalStream(buf)
		}
	}
	return s.evalFast(buf)
}

func (s *LineSchema) evalFast(buf []byte) LineStats {
	lead := 0
	var orHigh byte
	for lead < len(buf) {
		c := buf[lead]
		if lineMaskHas(&s.hardReject, c) || lineMaskHas(&s.rejectBytes, c) {
			return LineStats{Rejected: 1}
		}
		if !lineMaskHas(&s.trimWS, c) {
			break
		}
		lead++
	}
	if lead >= len(buf) || lineMaskHas(&s.rejectLead, buf[lead]) {
		return LineStats{Rejected: 1}
	}
	end := len(buf)
	for end > lead {
		c := buf[end-1]
		if lineMaskHas(&s.hardReject, c) || lineMaskHas(&s.rejectBytes, c) {
			return LineStats{Rejected: 1}
		}
		if !lineMaskHas(&s.trimWS, c) {
			break
		}
		end--
	}
	b := buf[lead:end]
	if len(b) < s.minBytes {
		return LineStats{Rejected: 1}
	}

	hard := s.hardReject
	rej := s.rejectBytes
	tws := s.trimWS
	wsRun := 0
	maxWSRun := 0
	for i := 0; i < len(b); i++ {
		c := b[i]
		orHigh |= c
		if hard[c>>6]&(uint64(1)<<(c&63)) != 0 || rej[c>>6]&(uint64(1)<<(c&63)) != 0 {
			return LineStats{Rejected: 1}
		}
		if tws[c>>6]&(uint64(1)<<(c&63)) != 0 {
			wsRun++
			if wsRun > maxWSRun {
				maxWSRun = wsRun
			}
		} else {
			wsRun = 0
		}
	}
	if s.pendingSpaceCap > 0 && maxWSRun > s.pendingSpaceCap {
		return s.evalStream(buf)
	}
	return s.evalLines(b, orHigh&0x80 != 0)
}

func (s *LineSchema) evalLines(b []byte, high bool) LineStats {
	if len(b) > s.maxBytes {
		return LineStats{Rejected: 1}
	}

	if s.outer.Enabled && len(b) >= s.outer.MinLen {
		first := b[0]
		last := b[len(b)-1]
		if first == s.outer.ObjOpen && last == s.outer.ObjClose {
			for i := 1; i < len(b); i++ {
				if !lineMaskHas(&s.outer.SkipWS, b[i]) {
					if lineMaskHas(&s.outer.ObjFirstOK, b[i]) {
						return LineStats{Rejected: 1}
					}
					break
				}
			}
		} else if first == s.outer.ArrOpen && last == s.outer.ArrClose {
			ok := false
			cancelFrom := len(b)
			for i := 1; i < len(b); i++ {
				if !lineMaskHas(&s.outer.SkipWS, b[i]) {
					ok = lineMaskHas(&s.outer.ArrFirstOK, b[i])
					cancelFrom = i + 1
					break
				}
			}
			if ok && (s.outer.ArrCancelByte == 0 || cancelFrom >= len(b) || bytes.IndexByte(b[cancelFrom:], s.outer.ArrCancelByte) < 0) {
				return LineStats{Rejected: 1}
			}
		}
	}

	var globalMask uint64
	if g := s.globalAC; g != nil {
		rejMask := s.globalRejectMask
		if ft := g.fastTrans; len(ft) > 0 && g.rowShift == 0 {
			alpha := &g.alpha
			output := g.output
			outShift := g.outputShift & literalShiftMask
			st := 0
			for i := 0; i < len(b); i++ {
				x := ft[st|int(alpha[b[i]])]
				st = int(x & 0x7fff)
				if x >= 0x8000 {
					o := output[st>>outShift][0]
					if o&rejMask != 0 {
						return LineStats{Rejected: 1}
					}
					globalMask |= o
				}
			}
		} else {
			var st int
			for i := 0; i < len(b); i++ {
				nxt, o, _ := g.step(st, b[i])
				st = int(nxt)
				if o&rejMask != 0 {
					return LineStats{Rejected: 1}
				}
				globalMask |= o
			}
		}
		if s.globalMaskDead(globalMask) {
			return LineStats{Rejected: 1}
		}
	}
	if high && !utf8.Valid(b) {
		return LineStats{Rejected: 1, BadUTF8: 1}
	}

	var out LineStats
	out.TrimmedLen = uint32(len(b))
	var depth int
	var repeatCmt, firstLineCmt, hasHeader bool
	prevNL := false
	pos := 0
	for pos < len(b) && int(out.TotalLines) < s.maxLines {
		nl := bytes.IndexByte(b[pos:], '\n')
		var rawLine []byte
		if nl < 0 {
			rawLine = b[pos:]
			pos = len(b)
		} else {
			rawLine = b[pos : pos+nl]
			if nl == 0 {
				if prevNL {
					out.SawDoubleNL = 1
				}
				prevNL = true
				out.TotalLines++
				pos++
				continue
			}
			prevNL = true
			pos += nl + 1
		}
		li := 0
		for li < len(rawLine) && (rawLine[li] == ' ' || rawLine[li] == '\t' || rawLine[li] == '\r') {
			li++
		}
		rawTrimLead := rawLine[li:]
		fullLen := len(rawTrimLead)
		out.TotalLines++
		if fullLen == 0 {
			continue
		}
		capLen := fullLen
		if capLen > s.lineCap {
			capLen = s.lineCap
		}
		ln := lineTrimByMask(rawTrimLead[:capLen], &s.lineTrimWS)
		if len(ln) == 0 {
			continue
		}
		var tailLast byte
		lowerSeen := false
		for i := fullLen - 1; i >= 0; i-- {
			c := rawTrimLead[i]
			if tailLast == 0 && !lineMaskHas(&s.trimWS, c) {
				tailLast = c
			}
			if !lowerSeen && lineMaskHas(&s.lowerMask, c) {
				lowerSeen = true
			}
			if tailLast != 0 && lowerSeen {
				break
			}
		}
		if s.processLine(ln, fullLen, tailLast, !lowerSeen, globalMask, &out, &depth, &repeatCmt, &firstLineCmt, &hasHeader) {
			return LineStats{Rejected: 1}
		}
	}
	if pos < len(b) && firstLineCmt && out.SawDoubleNL == 0 && s.firstLineConflict != 0 {
		if prevNL && b[pos] == '\n' {
			out.SawDoubleNL = 1
		} else if bytes.Index(b[pos:], []byte("\n\n")) >= 0 {
			out.SawDoubleNL = 1
		}
	}
	if hasHeader {
		out.HasHeader = 1
	}
	out.EndDepth = uint16(depth)
	if (repeatCmt && globalMask&s.repeatCmtConflict != 0) ||
		(firstLineCmt && out.SawDoubleNL != 0 && globalMask&s.firstLineConflict != 0) {
		return LineStats{Rejected: 1}
	}
	out.Score = s.evalScore(&out)
	return out
}

func (s *LineSchema) processLine(
	ln []byte,
	fullLen int,
	tailLast byte,
	allLowerAbsent bool,
	globalMask uint64,
	out *LineStats,
	depth *int,
	repeatCmt *bool,
	firstLineCmt *bool,
	hasHeader *bool,
) (dead bool) {
	for i := 0; i < len(s.rejectLinePrefixes); i++ {
		if lineSliceHasPrefixFold(ln, s.rejectLinePrefixes[i]) {
			return true
		}
	}
	for i := 0; i < len(s.comments); i++ {
		cm := &s.comments[i]
		if ln[0] != cm.PrefixByte {
			continue
		}
		if cm.MinTotalLine > 0 && out.TotalLines < cm.MinTotalLine {
			continue
		}
		if cm.MarkRepeat && len(ln) >= 2 && ln[1] == cm.PrefixByte {
			*repeatCmt = true
			if globalMask&s.repeatCmtConflict != 0 {
				return true
			}
		}
		if cm.MarkFirstLine && out.TotalLines == 1 && len(ln) >= int(cm.MinFirstLineBytes) && ln[1] == cm.FirstLineSepByte {
			*firstLineCmt = true
		}
		out.CommentLines++
		return false
	}

	out.ActiveLines++
	for i := 0; i < len(s.rules); i++ {
		r := &s.rules[i]
		hit, primary, alt := s.matchRule(r, ln, fullLen, tailLast, allLowerAbsent, out, depth, hasHeader)
		if hit {
			if primary < MaxLineSlots {
				out.RuleHits[primary]++
			}
			if alt < MaxLineSlots {
				out.RuleHits[alt]++
			}
			return false
		}
	}
	out.BadLines++
	if s.maxBadLines > 0 && int(out.BadLines) >= s.maxBadLines {
		return true
	}
	return false
}

func (s *LineSchema) matchRule(
	r *LineRuleSpec,
	ln []byte,
	fullLen int,
	tailLast byte,
	allLowerAbsent bool,
	out *LineStats,
	depth *int,
	hasHeader *bool,
) (hit bool, primary uint8, alt uint8) {
	primary = r.Slot
	alt = LineNoSlot
	withinCap := fullLen <= s.lineCap
	switch r.Kind {
	case LineRuleHeadMatch:
		return s.matchHeadRules(r.Heads, ln), primary, alt
	case LineRuleBracketedHeader:
		if r.RequireWithinCap && !withinCap {
			return false, LineNoSlot, LineNoSlot
		}
		if len(ln) < int(r.MinLen) || (r.MaxLen > 0 && len(ln) > int(r.MaxLen)) {
			return false, LineNoSlot, LineNoSlot
		}
		if ln[0] != r.OpenByte || ln[len(ln)-1] != r.CloseByte {
			return false, LineNoSlot, LineNoSlot
		}
		inner := lineTrimOuterPair(ln, r.OpenByte, r.CloseByte)
		return lineIsIdent(inner, &r.IdentMask, r.MinIdentLen, r.MaxIdentLen, r.AllowQuotedIdent, 0, 0), primary, alt
	case LineRuleBlockOpen:
		if r.RequireWithinCap && !withinCap {
			return false, LineNoSlot, LineNoSlot
		}
		if tailLast != r.Sep || len(ln) == 0 {
			return false, LineNoSlot, LineNoSlot
		}
		prefix := lineTrimByMask(ln[:len(ln)-1], &s.lineTrimWS)
		if len(prefix) < int(r.MinKey) || lineHasAnyMaskByte(prefix, &r.BadMask) {
			return false, LineNoSlot, LineNoSlot
		}
		*depth++
		return true, primary, alt
	case LineRuleBlockClose:
		if r.RequireWithinCap && !withinCap {
			return false, LineNoSlot, LineNoSlot
		}
		if len(ln) == 1 && ln[0] == r.Sep && *depth > 0 {
			*depth--
			return true, primary, alt
		}
		return false, LineNoSlot, LineNoSlot
	case LineRuleBlockStmt:
		if *depth <= 0 || tailLast != r.Sep || (r.RequireWithinCap && !withinCap) {
			return false, LineNoSlot, LineNoSlot
		}
		stmt := ln[:len(ln)-1]
		sp := lineFindSpaceOrTab(stmt)
		return sp >= int(r.MinKey) && lineIsIdent(stmt[:sp], &r.IdentMask, r.MinIdentLen, r.MaxIdentLen, r.AllowQuotedIdent, 0, 0), primary, alt
	case LineRuleKeyValue:
		if r.RequireWithinCap && !withinCap {
			return false, LineNoSlot, LineNoSlot
		}
		pos := bytes.IndexByte(ln, r.Sep)
		if pos < int(r.MinKey) {
			return false, LineNoSlot, LineNoSlot
		}
		if r.HasAfterSepMask && pos+1 < len(ln) && !lineMaskHas(&r.AfterSepMask, ln[pos+1]) {
			return false, LineNoSlot, LineNoSlot
		}
		if r.HasForbidByte && bytes.IndexByte(ln, r.ForbidByte) >= 0 {
			return false, LineNoSlot, LineNoSlot
		}
		k := lineTrimByMask(ln[:pos], &s.lineTrimWS)
		for p := 0; p < len(r.StripPrefixes); p++ {
			pfx := r.StripPrefixes[p]
			if len(k) >= len(pfx) && lineSliceHasPrefixFold(k, pfx) {
				k = lineTrimByMask(k[len(pfx):], &s.lineTrimWS)
				break
			}
		}
		if lineIsIdent(k, &r.IdentMask, r.MinIdentLen, r.MaxIdentLen, r.AllowQuotedIdent, 0, 0) {
			return true, primary, r.AltSlot
		}
		if r.AltSlot < MaxLineSlots && r.AltMaxCount > 0 && lineIsIdent(k, &r.IdentMask, r.MinIdentLen, r.MaxIdentLen, r.AllowQuotedIdent, r.AltAllowByte, r.AltMaxCount) {
			return true, LineNoSlot, r.AltSlot
		}
		return false, LineNoSlot, LineNoSlot
	case LineRuleListItem:
		if r.RequireWithinCap && !withinCap {
			return false, LineNoSlot, LineNoSlot
		}
		if len(ln) < int(r.MinLen) {
			return false, LineNoSlot, LineNoSlot
		}
		matched := false
		for p := 0; p < len(r.Prefixes); p++ {
			if lineSliceHasPrefixFold(ln, r.Prefixes[p]) {
				matched = true
				break
			}
		}
		return matched && lineCountByte(ln, r.CountByte) <= int(r.MaxCount), primary, alt
	case LineRuleDelimitedRow:
		if r.RequireWithinCap && !withinCap {
			return false, LineNoSlot, LineNoSlot
		}
		last := ln[len(ln)-1]
		for i := 0; i < len(r.Borders); i++ {
			bd := &r.Borders[i]
			if ln[0] == bd.EdgeByte && last == bd.EdgeByte && lineCountByte(ln, bd.CountByte) >= int(bd.MinCount) {
				return true, primary, alt
			}
		}
		return false, LineNoSlot, LineNoSlot
	case LineRuleHeaderPrefix:
		if r.OnlyFirstActive && out.ActiveLines != 1 {
			return false, LineNoSlot, LineNoSlot
		}
		for i := 0; i < len(r.Prefixes); i++ {
			if lineSliceHasPrefixFold(ln, r.Prefixes[i]) {
				if r.SetsHeader {
					*hasHeader = true
				}
				return true, primary, alt
			}
		}
		return false, LineNoSlot, LineNoSlot
	case LineRuleHeaderBody:
		if r.RequiresHeader && !*hasHeader {
			return false, LineNoSlot, LineNoSlot
		}
		if r.HasForbidTail && tailLast == r.ForbidTailByte {
			return false, LineNoSlot, LineNoSlot
		}
		return lineCountByte(ln, r.CountByte) >= int(r.MinCount), primary, alt
	case LineRuleMultiGapRow:
		gaps := 0
		inGap := false
		gb := r.GapByte
		for i := 0; i+1 < len(ln); i++ {
			if ln[i] == gb && ln[i+1] == gb {
				if !inGap {
					gaps++
					inGap = true
				}
			} else {
				inGap = false
			}
		}
		if gaps >= int(r.MinCount) {
			if r.SetHdrOnNoLower && out.ActiveLines == 1 && allLowerAbsent {
				*hasHeader = true
			}
			return true, primary, alt
		}
		return false, LineNoSlot, LineNoSlot
	case LineRuleWordDirective:
		if r.RequireWithinCap && !withinCap {
			return false, LineNoSlot, LineNoSlot
		}
		for i := 0; i < len(r.ExactWords); i++ {
			if lineSliceEqualFold(ln, r.ExactWords[i]) {
				return true, primary, alt
			}
		}
		if len(ln) < int(r.MinLen) || (r.MaxLen > 0 && len(ln) > int(r.MaxLen)) {
			return false, LineNoSlot, LineNoSlot
		}
		if lineHasAnyMaskByte(ln, &r.BadMask) || lineMaskHas(&r.BadTailMask, ln[len(ln)-1]) {
			return false, LineNoSlot, LineNoSlot
		}
		sp := lineFindSpaceOrTab(ln)
		if sp < int(r.MinKey) || (r.MaxKey > 0 && sp > int(r.MaxKey)) {
			return false, LineNoSlot, LineNoSlot
		}
		key := ln[:sp]
		if !lineMaskHas(&r.FirstKeyMask, key[0]) {
			return false, LineNoSlot, LineNoSlot
		}
		for i := 0; i < len(key); i++ {
			if !lineMaskHas(&r.IdentMask, key[i]) {
				return false, LineNoSlot, LineNoSlot
			}
		}
		for i := 0; i < len(r.StopWords); i++ {
			sw := r.StopWords[i]
			if len(key) == len(sw) && lineSliceEqualFold(key, sw) {
				return false, LineNoSlot, LineNoSlot
			}
		}
		rest := lineTrimByMask(ln[sp+1:], &s.lineTrimWS)
		return len(rest) > 0 && lineCountByte(rest, r.CountByte) <= int(r.MaxCount), primary, alt
	}
	return false, LineNoSlot, LineNoSlot
}

func (s *LineSchema) matchHeadRules(heads []LineHeadMatchSpec, ln []byte) bool {
	if len(heads) == 0 {
		return false
	}
	var acNeed uint32
	maxScan := 0
	for i := 0; i < len(heads); i++ {
		h := &heads[i]
		if !lineHeadGuardMatch(h, ln) {
			continue
		}
		if len(h.MaskAnyOf) == 0 {
			return true
		}
		acNeed |= uint32(1) << uint(i)
		lim := len(ln)
		if h.MaxScanLen > 0 && int(h.MaxScanLen) < lim {
			lim = int(h.MaxScanLen)
		}
		if lim > maxScan {
			maxScan = lim
		}
	}
	if acNeed == 0 || s.lineAC == nil {
		return false
	}
	var maskAll, mask64, mask48 uint64
	ac := s.lineAC
	var st int
	for i := 0; i < maxScan; i++ {
		nxt, o, _ := ac.step(st, ln[i])
		st = int(nxt)
		maskAll |= o
		if i < 64 {
			mask64 |= o
		}
		if i < 48 {
			mask48 |= o
		}
	}
	for i := 0; i < len(heads); i++ {
		if acNeed&(uint32(1)<<uint(i)) == 0 {
			continue
		}
		reqs := heads[i].MaskAnyOf
		for j := 0; j < len(reqs); j++ {
			req := reqs[j]
			if (maskAll&req.All) == req.All && (mask64&req.M64) == req.M64 && (mask48&req.M48) == req.M48 {
				return true
			}
		}
	}
	return false
}

func lineHeadGuardMatch(h *LineHeadMatchSpec, ln []byte) bool {
	if len(ln) < int(h.MinLen) {
		return false
	}
	if h.HasLeadMask && !lineMaskHas(&h.LeadMask, ln[0]) {
		return false
	}
	for i := 0; i < len(h.PosChecks); i++ {
		pc := &h.PosChecks[i]
		if int(pc.Offset) >= len(ln) || !lineMaskHas(&pc.Mask, ln[pc.Offset]) {
			return false
		}
	}
	if len(h.Prefixes) > 0 {
		ok := false
		for i := 0; i < len(h.Prefixes); i++ {
			if lineSliceHasPrefixFold(ln, h.Prefixes[i]) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if h.HasRequireByte {
		from := int(h.RequireByteFrom)
		if from >= len(ln) {
			return false
		}
		idx := bytes.IndexByte(ln[from:], h.RequireByte)
		if h.RequireByteAfterZero {
			if idx <= 0 {
				return false
			}
		} else if idx < 0 {
			return false
		}
	}
	return true
}

func (s *LineSchema) evalScore(out *LineStats) int32 {
	if out.Rejected != 0 {
		return 0
	}
	for i := 0; i < len(s.scoreTiers); i++ {
		t := &s.scoreTiers[i]
		if t.MinTotal > 0 && out.TotalLines < t.MinTotal {
			continue
		}
		if t.MaxTotal > 0 && out.TotalLines > t.MaxTotal {
			continue
		}
		if t.MinActive > 0 && out.ActiveLines < t.MinActive {
			continue
		}
		if t.RequireNoDoubleNL && out.SawDoubleNL != 0 {
			continue
		}
		if t.RequireZeroDepth && out.EndDepth != 0 {
			continue
		}
		if t.RequireHeader && out.HasHeader == 0 {
			continue
		}
		var a, b uint32
		if t.SlotA < MaxLineSlots {
			a = uint32(out.RuleHits[t.SlotA])
		}
		if t.SlotB < MaxLineSlots {
			b = uint32(out.RuleHits[t.SlotB])
		}
		if a < uint32(t.MinSlotA) {
			continue
		}
		if t.RatioNum > 0 && (a+b)*uint32(t.RatioNum) < uint32(out.ActiveLines)*uint32(t.RatioDen) {
			continue
		}
		return t.Score
	}
	return 0
}

type lineStreamLane struct {
	maxTrimLen   int
	leadDone     bool
	n            int
	firstByte    byte
	dead         bool
	pendWS       [64]byte
	pendWSCnt    int
	pendOverflow bool
	acState      int
	globalMask   uint64
	sawDoubleNL  bool
	prevNL       bool
	repeatCmt    bool
	firstLineCmt bool
	hasHeader    bool
	outerObjInit uint8
	outerArrInit uint8
	outerArrSemi bool
	lastNonWS    byte
	depth        int
	stats        LineStats
	curLineLen   int
	curLineBuf   [MaxLinePrefix]byte
	lineTailLast byte
	lineLower    bool
}

func (l *lineStreamLane) reset(maxLen int) {
	*l = lineStreamLane{maxTrimLen: maxLen}
}

func (l *lineStreamLane) step(s *LineSchema, b byte) {
	if l.dead {
		return
	}
	if lineMaskHas(&s.rejectBytes, b) {
		l.dead = true
		return
	}
	isWS := lineMaskHas(&s.trimWS, b)
	if !l.leadDone {
		if isWS {
			return
		}
		if lineMaskHas(&s.rejectLead, b) {
			l.dead = true
			return
		}
		l.leadDone = true
		l.firstByte = b
		if s.outer.Enabled {
			if b == s.outer.ObjOpen {
				l.outerObjInit = 1
			} else if b == s.outer.ArrOpen {
				l.outerArrInit = 1
			}
		}
	}
	if isWS {
		capN := len(l.pendWS)
		if s.pendingSpaceCap > 0 && s.pendingSpaceCap < capN {
			capN = s.pendingSpaceCap
		}
		if s.pendingSpaceCap > 0 && l.pendWSCnt < capN {
			l.pendWS[l.pendWSCnt] = b
			l.pendWSCnt++
			return
		}
		if s.pendingSpaceCap > 0 {
			l.pendOverflow = true
			return
		}
		l.stepTrimmed(s, b)
		return
	}
	if l.pendOverflow {
		l.stepTrimmed(s, '\n')
		l.pendOverflow = false
	}
	for k := 0; k < l.pendWSCnt; k++ {
		l.stepTrimmed(s, l.pendWS[k])
		if l.dead {
			l.pendWSCnt = 0
			return
		}
	}
	l.pendWSCnt = 0
	l.stepTrimmed(s, b)
}

func (l *lineStreamLane) stepTrimmed(s *LineSchema, b byte) {
	if l.dead {
		return
	}
	l.n++
	if l.n == 1 && lineMaskHas(&s.rejectLead, b) {
		l.dead = true
		return
	}
	if l.n > l.maxTrimLen {
		l.dead = true
		return
	}
	if !lineMaskHas(&s.trimWS, b) {
		l.lastNonWS = b
	}
	if s.outer.Enabled {
		if l.outerObjInit == 1 && !lineMaskHas(&s.outer.SkipWS, b) {
			if lineMaskHas(&s.outer.ObjFirstOK, b) {
				l.outerObjInit = 2
			} else {
				l.outerObjInit = 3
			}
		} else if l.outerArrInit == 1 && !lineMaskHas(&s.outer.SkipWS, b) {
			if lineMaskHas(&s.outer.ArrFirstOK, b) {
				l.outerArrInit = 2
			} else {
				l.outerArrInit = 3
			}
		}
		if s.outer.ArrCancelByte != 0 && b == s.outer.ArrCancelByte && l.outerArrInit == 2 {
			l.outerArrSemi = true
		}
	}
	if s.globalAC != nil {
		nxt, o, _ := s.globalAC.step(l.acState, b)
		l.acState = int(nxt)
		l.globalMask |= o
		if s.globalMaskDead(l.globalMask) {
			l.dead = true
			return
		}
		if l.repeatCmt && l.globalMask&s.repeatCmtConflict != 0 {
			l.dead = true
			return
		}
	}
	if b == '\n' {
		if l.prevNL {
			l.sawDoubleNL = true
		}
		l.prevNL = true
		l.flushLine(s)
		return
	}
	l.prevNL = false
	if l.curLineLen == 0 && (b == ' ' || b == '\t' || b == '\r') {
		return
	}
	if l.curLineLen < s.lineCap {
		l.curLineBuf[l.curLineLen] = b
	}
	l.curLineLen++
	if !lineMaskHas(&s.trimWS, b) {
		l.lineTailLast = b
	}
	if lineMaskHas(&s.lowerMask, b) {
		l.lineLower = true
	}
}

func (l *lineStreamLane) flushLine(s *LineSchema) {
	if l.dead || int(l.stats.TotalLines) >= s.maxLines {
		l.curLineLen = 0
		l.lineTailLast = 0
		l.lineLower = false
		return
	}
	l.stats.TotalLines++
	fullLen := l.curLineLen
	lim := fullLen
	if lim > s.lineCap {
		lim = s.lineCap
	}
	ln := lineTrimByMask(l.curLineBuf[:lim], &s.lineTrimWS)
	tailLast := l.lineTailLast
	allLowerAbsent := !l.lineLower
	l.curLineLen = 0
	l.lineTailLast = 0
	l.lineLower = false
	if len(ln) == 0 {
		return
	}
	if s.processLine(ln, fullLen, tailLast, allLowerAbsent, l.globalMask, &l.stats, &l.depth, &l.repeatCmt, &l.firstLineCmt, &l.hasHeader) {
		l.dead = true
	}
}

func (l *lineStreamLane) finish(s *LineSchema) LineStats {
	if l.dead || l.n < s.minBytes || l.n > l.maxTrimLen || s.globalMaskDead(l.globalMask) {
		return LineStats{Rejected: 1}
	}
	if lineMaskHas(&s.rejectLead, l.firstByte) {
		return LineStats{Rejected: 1}
	}
	if s.outer.Enabled && l.n >= s.outer.MinLen {
		if (l.firstByte == s.outer.ObjOpen && l.lastNonWS == s.outer.ObjClose && l.outerObjInit == 2) ||
			(l.firstByte == s.outer.ArrOpen && l.lastNonWS == s.outer.ArrClose && l.outerArrInit == 2 && !l.outerArrSemi) {
			return LineStats{Rejected: 1}
		}
	}
	l.flushLine(s)
	if l.dead {
		return LineStats{Rejected: 1}
	}
	if (l.repeatCmt && l.globalMask&s.repeatCmtConflict != 0) ||
		(l.firstLineCmt && l.sawDoubleNL && l.globalMask&s.firstLineConflict != 0) {
		return LineStats{Rejected: 1}
	}
	out := l.stats
	if l.sawDoubleNL {
		out.SawDoubleNL = 1
	}
	if l.hasHeader {
		out.HasHeader = 1
	}
	out.EndDepth = uint16(l.depth)
	out.TrimmedLen = uint32(l.n)
	out.Score = s.evalScore(&out)
	return out
}

func (s *LineSchema) evalStream(buf []byte) LineStats {
	var raw lineStreamLane
	var sh lineStreamLane
	raw.reset(s.maxBytes)
	rawN := 0
	sawHigh := false
	var utf8State uint8
	unescLive := false
	escPend := false
	shadowChanged := false
	escChar := s.shadowEscChar

	for i := 0; i < len(buf); i++ {
		b := buf[i]
		if lineMaskHas(&s.hardReject, b) {
			return LineStats{Rejected: 1}
		}
		rawN++
		if b >= 0x80 || utf8State != 0 {
			sawHigh = true
			utf8State = docStepUTF8(utf8State, b)
		}
		if s.pendingSpaceCap > 0 && rawN > s.maxBytes+s.pendingSpaceCap && raw.n > s.maxBytes {
			return LineStats{Rejected: 1}
		}
		if s.enableShadow && !unescLive && b == escChar {
			unescLive = true
			if raw.n <= s.shadowLimit && !raw.dead {
				sh = raw
				sh.maxTrimLen = s.shadowLimit
			} else {
				sh.dead = true
			}
			escPend = true
			raw.step(s, b)
			if raw.dead && sh.dead {
				return LineStats{Rejected: 1}
			}
			continue
		}
		raw.step(s, b)
		if unescLive && !sh.dead {
			if rawN > s.shadowLimit {
				sh.dead = true
			} else if escPend {
				escPend = false
				if lineMaskHas(&s.shadowDisableMask, b) {
					sh.dead = true
				} else if s.shadowHasEmit[b] {
					if lineMaskHas(&s.shadowMarkMask, b) {
						shadowChanged = true
					}
					sh.step(s, s.shadowEmitLUT[b])
				} else {
					sh.step(s, escChar)
					sh.step(s, b)
				}
			} else if b == escChar {
				escPend = true
			} else {
				sh.step(s, b)
			}
		}
		if raw.dead && (!unescLive || sh.dead) {
			return LineStats{Rejected: 1}
		}
	}
	if sawHigh && utf8State != 0 {
		return LineStats{Rejected: 1, BadUTF8: 1}
	}
	out := raw.finish(s)
	if unescLive && shadowChanged && out.Score < s.shadowMinSkipRaw && rawN <= s.shadowLimit {
		if escPend {
			sh.step(s, escChar)
		}
		shOut := sh.finish(s)
		if shOut.Score > out.Score {
			shOut.ShadowUsed = 1
			return shOut
		}
	}
	return out
}

func docStepUTF8(state, b byte) byte {
	if b < 0x80 {
		if state != 0 {
			return 0xff
		}
		return 0
	}
	if state == 0xff {
		return 0xff
	}
	if state == 0 {
		if b >= 0xc2 && b <= 0xdf {
			return 1
		}
		if b >= 0xe0 && b <= 0xef {
			if b == 0xe0 {
				return 0x2a
			}
			if b == 0xed {
				return 0x2b
			}
			return 2
		}
		if b >= 0xf0 && b <= 0xf4 {
			if b == 0xf0 {
				return 0x3a
			}
			if b == 0xf4 {
				return 0x3b
			}
			return 3
		}
		return 0xff
	}
	switch state {
	case 1, 2, 3:
		if b >= 0x80 && b <= 0xbf {
			if state == 1 {
				return 0
			}
			return state - 1
		}
	case 0x2a:
		if b >= 0xa0 && b <= 0xbf {
			return 1
		}
	case 0x2b:
		if b >= 0x80 && b <= 0x9f {
			return 1
		}
	case 0x3a:
		if b >= 0x90 && b <= 0xbf {
			return 2
		}
	case 0x3b:
		if b >= 0x80 && b <= 0x8f {
			return 2
		}
	}
	return 0xff
}

func lineIsIdent(k []byte, mask *[4]uint64, minLen, maxLen uint8, allowQuote bool, allowExtra byte, maxExtra uint8) bool {
	if len(k) < int(minLen) || (maxLen > 0 && len(k) > int(maxLen)) {
		return false
	}
	if allowQuote && len(k) >= 2 && ((k[0] == '"' && k[len(k)-1] == '"') || (k[0] == '\'' && k[len(k)-1] == '\'')) {
		k = k[1 : len(k)-1]
	}
	if len(k) < int(minLen) {
		return false
	}
	extra := 0
	for i := 0; i < len(k); i++ {
		c := k[i]
		if lineMaskHas(mask, c) {
			continue
		}
		if maxExtra > 0 && c == allowExtra && i > 0 && i+1 < len(k) {
			extra++
			if extra <= int(maxExtra) {
				continue
			}
		}
		return false
	}
	return true
}

func lineTrimOuterPair(b []byte, openB, closeB byte) []byte {
	i, j := 0, len(b)
	for i < j && (b[i] == openB || b[i] == closeB) {
		i++
	}
	for j > i && (b[j-1] == openB || b[j-1] == closeB) {
		j--
	}
	return b[i:j]
}

func lineFindSpaceOrTab(b []byte) int {
	for i := 0; i < len(b); i++ {
		if b[i] == ' ' || b[i] == '\t' {
			return i
		}
	}
	return -1
}

func lineCountByte(b []byte, ch byte) int {
	n := 0
	for i := 0; i < len(b); i++ {
		if b[i] == ch {
			n++
		}
	}
	return n
}
