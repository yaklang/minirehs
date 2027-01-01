package ragel

import (
	"bytes"
	"math/bits"
)

// block_schema.go provides domain-agnostic compiled primitives for multi-form
// balanced block documents, prefix-keyed line documents, and optional
// escape-shadow decoding. All dictionaries, masks, delimiters, prefixes, and
// scoring thresholds are caller-owned via spec structs and compiled once into
// read-only tables. Hot-path evaluation performs zero heap allocations.

// SeqPairSpec matches an ordered non-adjacent pair of matcher output bits:
// OpenBit observed first, followed at any later byte by CloseBit.
type SeqPairSpec struct {
	OpenBit  uint8
	CloseBit uint8
}

func seqPairHit64(pairs []SeqPairSpec, out uint64, openState *uint8) bool {
	hit := false
	for i := range pairs {
		p := pairs[i]
		bit := uint8(1) << i
		if (out & (uint64(1) << p.OpenBit)) != 0 {
			*openState |= bit
		}
		if (*openState&bit) != 0 && (out&(uint64(1)<<p.CloseBit)) != 0 {
			hit = true
		}
	}
	return hit
}

const (
	MaxBlockForms  = 4
	MaxFormAliases = 4
	MaxFormGuards  = 4
	MaxSeqPairs    = 4
	MaxBlockPrefix = 24
)

// QuotedArgGuardSpec watches a quoted argument immediately following a matcher trigger.
type QuotedArgGuardSpec struct {
	TriggerBit  uint8
	FirstOnly   bool
	SkipHWS     bool
	QuoteBytes  [4]uint64
	EscapeByte  byte
	ForbidBytes [4]uint64
	ForbidMask  uint64
	ForbidPairs []SeqPairSpec
}

// BlockFormSpec declares a single balanced-block or unbracketed-quoted directive form.
type BlockFormSpec struct {
	ID                              uint8
	Score                           int32
	Prefixes                        []string
	OpenDelim                       byte // 0 for unbracketed quoted-directive form
	CloseDelim                      byte
	MinOpenPos                      int // inclusive; 0 disables
	MaxOpenPos                      int // inclusive; 0 disables
	HeadInvalidBytes                [4]uint64
	HeadRejectPair                  [2]byte
	HeadRequireMask                 uint64
	QuoteByte                       byte
	EscapeByte                      byte
	SkipEscOutsideQuote             bool
	RejectOutsideBytes              [4]uint64
	RejectInsideBodyBytes           [4]uint64
	RejectAfterFirstQuote           bool
	AfterQuoteAllowBytes            [4]uint64
	RejectBodyMask                  uint64
	RejectBodyPairs                 []SeqPairSpec
	RejectNewlineOutsideQuoteInBody bool
	RequireBodySep                  byte
	RequireBodyAllMask              uint64
	RequireBodyAnyMask              uint64
	MinBodyAnyCount                 uint8
	RequireCloseAtEOF               bool
	MaxDepth                        int
	QuotedArgGuards                 []QuotedArgGuardSpec
}

type BalancedBlockSpec struct {
	Matcher *LiteralMask
	Forms   []BlockFormSpec
}

type BalancedBlockFacts struct {
	Matched       uint8
	FormID        uint8
	ClosedCleanly uint8
	SawQuote      uint8
	RejectCode    uint8
	MaxDepth      uint16
	BodyAnyMask   uint64
	AllMask       uint64
	TrimmedLen    uint32
	Score         int32
}

type compiledBlockGuard struct {
	triggerBit  uint8
	firstOnly   bool
	skipHWS     bool
	quoteBytes  [4]uint64
	escByte     byte
	forbidBytes [4]uint64
	forbidMask  uint64
	pairCnt     uint8
	pairs       [MaxSeqPairs]SeqPairSpec
}

type compiledBlockPrefix struct {
	len uint8
	buf [MaxBlockPrefix]byte
}

type compiledBlockForm struct {
	id                  uint8
	score               int32
	pfxCnt              uint8
	pfxs                [MaxFormAliases]compiledBlockPrefix
	leadMask            [4]uint64
	openDelim           byte
	closeDelim          byte
	minOpenPos          int
	maxOpenPos          int
	headInvalid         [4]uint64
	headRejectPair      [2]byte
	headReqMask         uint64
	quoteByte           byte
	escByte             byte
	skipEscOut          bool
	rejOut              [4]uint64
	rejBodyBytes        [4]uint64
	rejAfterFirstQ      bool
	afterQAllow         [4]uint64
	rejBodyMask         uint64
	rejBodyPairCnt      uint8
	rejBodyPairs        [MaxSeqPairs]SeqPairSpec
	rejNLOutInBody      bool
	reqBodySep          byte
	reqBodyAllMask      uint64
	reqBodyAnyMask      uint64
	minBodyAnyCnt       uint8
	reqCloseAtEOF       bool
	maxDepth            int
	guardCnt            uint8
	guards              [MaxFormGuards]compiledBlockGuard
	hasGuards           bool
	hasBodyPairTracking bool
}

type BalancedBlockSchema struct {
	matcher  *LiteralMask
	formCnt  uint8
	forms    [MaxBlockForms]compiledBlockForm
	leadMask [4]uint64
}

func CompileBalancedBlockSchema(spec BalancedBlockSpec) *BalancedBlockSchema {
	s := &BalancedBlockSchema{matcher: spec.Matcher}
	for i, f := range spec.Forms {
		if i >= MaxBlockForms {
			break
		}
		var cf compiledBlockForm
		cf.id = f.ID
		cf.score = f.Score
		for _, p := range f.Prefixes {
			if cf.pfxCnt >= MaxFormAliases || len(p) == 0 || len(p) > MaxBlockPrefix {
				continue
			}
			var cp compiledBlockPrefix
			cp.len = uint8(len(p))
			for j := 0; j < len(p); j++ {
				cp.buf[j] = asciiLowerLUT[p[j]]
			}
			cf.pfxs[cf.pfxCnt] = cp
			cf.pfxCnt++
			lead := cp.buf[0]
			cf.leadMask[lead>>6] |= uint64(1) << (lead & 63)
			s.leadMask[lead>>6] |= uint64(1) << (lead & 63)
		}
		if cf.pfxCnt == 0 {
			continue
		}
		cf.openDelim = f.OpenDelim
		cf.closeDelim = f.CloseDelim
		cf.minOpenPos = f.MinOpenPos
		cf.maxOpenPos = f.MaxOpenPos
		cf.headInvalid = f.HeadInvalidBytes
		cf.headRejectPair = f.HeadRejectPair
		cf.headReqMask = f.HeadRequireMask
		cf.quoteByte = f.QuoteByte
		cf.escByte = f.EscapeByte
		cf.skipEscOut = f.SkipEscOutsideQuote
		cf.rejOut = f.RejectOutsideBytes
		cf.rejBodyBytes = f.RejectInsideBodyBytes
		cf.rejAfterFirstQ = f.RejectAfterFirstQuote
		cf.afterQAllow = f.AfterQuoteAllowBytes
		cf.rejBodyMask = f.RejectBodyMask
		for j, p := range f.RejectBodyPairs {
			if j >= MaxSeqPairs {
				break
			}
			cf.rejBodyPairs[j] = p
			cf.rejBodyPairCnt++
			cf.hasBodyPairTracking = true
		}
		cf.rejNLOutInBody = f.RejectNewlineOutsideQuoteInBody
		cf.reqBodySep = f.RequireBodySep
		cf.reqBodyAllMask = f.RequireBodyAllMask
		cf.reqBodyAnyMask = f.RequireBodyAnyMask
		cf.minBodyAnyCnt = f.MinBodyAnyCount
		cf.reqCloseAtEOF = f.RequireCloseAtEOF
		cf.maxDepth = f.MaxDepth
		for j, g := range f.QuotedArgGuards {
			if j >= MaxFormGuards {
				break
			}
			var cg compiledBlockGuard
			cg.triggerBit = g.TriggerBit
			cg.firstOnly = g.FirstOnly
			cg.skipHWS = g.SkipHWS
			cg.quoteBytes = g.QuoteBytes
			cg.escByte = g.EscapeByte
			cg.forbidBytes = g.ForbidBytes
			cg.forbidMask = g.ForbidMask
			for k, p := range g.ForbidPairs {
				if k >= MaxSeqPairs {
					break
				}
				cg.pairs[k] = p
				cg.pairCnt++
			}
			cf.guards[j] = cg
			cf.guardCnt++
			cf.hasGuards = true
		}
		s.forms[s.formCnt] = cf
		s.formCnt++
	}
	return s
}

func (cf *compiledBlockForm) matchPrefix(b []byte) bool {
	if len(b) == 0 || !lineMaskHas(&cf.leadMask, asciiLowerLUT[b[0]]) {
		return false
	}
	for i := uint8(0); i < cf.pfxCnt; i++ {
		p := &cf.pfxs[i]
		pl := int(p.len)
		if len(b) < pl {
			continue
		}
		ok := true
		for j := 0; j < pl; j++ {
			if asciiLowerLUT[b[j]] != p.buf[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// EvalTrimmed evaluates pre-trimmed bytes against compiled block forms with zero allocations.
func (s *BalancedBlockSchema) EvalTrimmed(b []byte) BalancedBlockFacts {
	var out BalancedBlockFacts
	if s == nil || len(b) == 0 || !lineMaskHas(&s.leadMask, asciiLowerLUT[b[0]]) {
		return out
	}
	var form *compiledBlockForm
	for i := uint8(0); i < s.formCnt; i++ {
		if s.forms[i].matchPrefix(b) {
			form = &s.forms[i]
			break
		}
	}
	if form == nil {
		return out
	}
	return s.evalForm(form, b)
}

func (s *BalancedBlockSchema) evalForm(form *compiledBlockForm, b []byte) BalancedBlockFacts {
	out := BalancedBlockFacts{
		Matched:    1,
		FormID:     form.id,
		TrimmedLen: uint32(len(b)),
	}
	m := s.matcher
	hasM := m != nil

	var mSt int
	var pairOpen uint8
	var globalPairHit bool
	var headMask uint64
	var allMask uint64
	var bodyAnyMask uint64
	sawSep := form.reqBodySep == 0

	var gSeen uint8
	var gCapKind uint8
	var gIdx uint8
	var gQuoteCh byte
	var gEsc bool
	var gMSt int
	var gPairOpen uint8
	var gHitBad bool
	var gFailed uint8

	stepGuard := func(c byte, o uint64) {
		if !form.hasGuards {
			return
		}
		g := &form.guards[gIdx]
		if gCapKind == 1 {
			if g.skipHWS && (c == ' ' || c == '\t') {
				return
			}
			if lineMaskHas(&g.quoteBytes, c) {
				gCapKind = 2
				gQuoteCh = c
				gEsc = false
				gMSt = 0
				gPairOpen = 0
				gHitBad = false
				return
			}
			gCapKind = 0
		} else if gCapKind == 2 {
			feed := true
			if gEsc {
				gEsc = false
			} else if g.escByte != 0 && c == g.escByte {
				gEsc = true
			} else if c == gQuoteCh {
				if gHitBad {
					gFailed |= uint8(1) << gIdx
				}
				gCapKind = 0
				feed = false
			}
			if feed {
				if lineMaskHas(&g.forbidBytes, c) {
					gHitBad = true
				}
				if hasM {
					nxt, go0, _ := m.step(gMSt, c)
					gMSt = int(nxt)
					if (go0 & g.forbidMask) != 0 {
						gHitBad = true
					}
					if g.pairCnt > 0 && seqPairHit64(g.pairs[:g.pairCnt], go0, &gPairOpen) {
						gHitBad = true
					}
				}
			}
			return
		}
		for k := uint8(0); k < form.guardCnt; k++ {
			gk := &form.guards[k]
			bit := uint8(1) << k
			if (o & (uint64(1) << gk.triggerBit)) != 0 {
				if !gk.firstOnly || (gSeen&bit) == 0 {
					gSeen |= bit
					gCapKind = 1
					gIdx = k
					break
				}
			}
		}
	}

	inBody := form.openDelim == 0
	closedLast := false
	inQ := false
	seenQ := false
	esc := false
	depth := 0
	maxDepth := 0
	var prevByte byte

	for i := 0; i < len(b); i++ {
		c := b[i]
		var o uint64
		if hasM {
			nxt, lo, _ := m.step(mSt, c)
			mSt = int(nxt)
			o = lo
			allMask |= o
			if form.hasBodyPairTracking && seqPairHit64(form.rejBodyPairs[:form.rejBodyPairCnt], o, &pairOpen) {
				globalPairHit = true
			}
		}
		stepGuard(c, o)

		if !inBody {
			if c == form.openDelim {
				if (form.minOpenPos > 0 && i < form.minOpenPos) ||
					(form.maxOpenPos > 0 && i > form.maxOpenPos) ||
					(form.headReqMask != 0 && (headMask&form.headReqMask) == 0) ||
					(form.headRejectPair[0] != 0 && prevByte == form.headRejectPair[0] && c == form.headRejectPair[1]) {
					out.RejectCode = 1
					return out
				}
				inBody = true
				depth = 1
				maxDepth = 1
				prevByte = c
				continue
			}
			if (form.maxOpenPos > 0 && i > form.maxOpenPos) || lineMaskHas(&form.headInvalid, c) {
				out.RejectCode = 1
				return out
			}
			headMask |= o
			prevByte = c
			continue
		}

		if form.openDelim != 0 {
			if closedLast {
				out.RejectCode = 4
				return out
			}
			if lineMaskHas(&form.rejBodyBytes, c) {
				out.RejectCode = 2
				return out
			}
			if form.reqBodySep != 0 && c == form.reqBodySep {
				sawSep = true
			}
			if (o&form.rejBodyMask) != 0 || globalPairHit {
				out.RejectCode = 3
				return out
			}
			bodyAnyMask |= o & form.reqBodyAnyMask
		}

		if esc {
			esc = false
			prevByte = c
			continue
		}
		if form.escByte != 0 && c == form.escByte && (inQ || form.skipEscOut) {
			esc = true
			prevByte = c
			continue
		}
		if form.quoteByte != 0 && c == form.quoteByte {
			inQ = !inQ
			seenQ = true
			out.SawQuote = 1
			prevByte = c
			continue
		}
		if !inQ {
			if form.rejNLOutInBody && (c == '\r' || c == '\n') {
				out.RejectCode = 2
				return out
			}
			if lineMaskHas(&form.rejOut, c) {
				out.RejectCode = 8
				return out
			}
			if form.rejAfterFirstQ && seenQ && !lineMaskHas(&form.afterQAllow, c) {
				out.RejectCode = 8
				return out
			}
			if form.openDelim != 0 {
				if c == form.openDelim {
					depth++
					if depth > maxDepth {
						maxDepth = depth
					}
					if form.maxDepth > 0 && depth > form.maxDepth {
						out.RejectCode = 4
						return out
					}
				} else if c == form.closeDelim {
					depth--
					if depth <= 0 {
						closedLast = true
					}
				}
			}
		}
		prevByte = c
	}

	out.MaxDepth = uint16(maxDepth)
	out.AllMask = allMask
	out.BodyAnyMask = bodyAnyMask

	if !inBody || inQ || esc || (form.openDelim != 0 && (depth != 0 || !closedLast)) ||
		(form.reqCloseAtEOF && form.closeDelim != 0 && b[len(b)-1] != form.closeDelim) {
		out.RejectCode = 7
		return out
	}
	out.ClosedCleanly = 1
	if gFailed != 0 {
		out.RejectCode = 5
		return out
	}
	if !sawSep ||
		(form.reqBodyAllMask != 0 && (allMask&form.reqBodyAllMask) != form.reqBodyAllMask) ||
		(form.minBodyAnyCnt > 0 && uint8(bits.OnesCount64(bodyAnyMask)) < form.minBodyAnyCnt) {
		out.RejectCode = 6
		return out
	}
	out.Score = form.score
	return out
}

// LineKVSpec validates structured line-oriented `key: value` documents where
// designated syntax keys satisfy a PatternSyntaxSchema and metadata keys must
// not contain disallowed literals, bytes, or sequence pairs.
type LineKVSpec struct {
	Score              int32
	LeadAllow          [4]uint64
	CommentByte        byte
	ListLeadByte       byte
	MinColonPos        int
	EarlyColonCheckPos int
	MaxActiveLines     int
	MaxLineBytes       int
	TrimBytes          [4]uint64
	BlockMatcher       *LiteralMask
	RequireAnyMask     uint64
	SyntaxKeyPrefixes  []string
	MetaKeyPrefixes    []string
	ListItemPrefix     string
	ListItemQuotes     [4]uint64
	MinSyntaxScore     int32
	MetaForbidMatcher  *LiteralMask
	MetaForbidMask     uint64
	MetaForbidBytes    [4]uint64
	MetaForbidPairs    []SeqPairSpec
}

type LineKVSchema struct {
	spec       LineKVSpec
	syntax     *PatternSyntaxSchema
	allPfxs    []string
	isSyntax   []bool
	metaPairN  uint8
	metaPairs  [MaxSeqPairs]SeqPairSpec
	hasMetaRej bool
}

func CompileLineKVSchema(spec LineKVSpec, syntax *PatternSyntaxSchema) *LineKVSchema {
	if spec.MaxActiveLines <= 0 {
		spec.MaxActiveLines = 28
	}
	if spec.MaxLineBytes <= 0 {
		spec.MaxLineBytes = 1088
	}
	allPfxs := make([]string, 0, len(spec.SyntaxKeyPrefixes)+len(spec.MetaKeyPrefixes))
	isSyntax := make([]bool, 0, len(spec.SyntaxKeyPrefixes)+len(spec.MetaKeyPrefixes))
	for _, p := range lineCloneLower(spec.SyntaxKeyPrefixes) {
		allPfxs = append(allPfxs, p)
		isSyntax = append(isSyntax, true)
	}
	for _, p := range lineCloneLower(spec.MetaKeyPrefixes) {
		allPfxs = append(allPfxs, p)
		isSyntax = append(isSyntax, false)
	}
	metaPairs := spec.MetaForbidPairs
	spec.SyntaxKeyPrefixes = nil
	spec.MetaKeyPrefixes = nil
	spec.MetaForbidPairs = nil
	ls := &LineKVSchema{
		spec:     spec,
		syntax:   syntax,
		allPfxs:  allPfxs,
		isSyntax: isSyntax,
	}
	for i, p := range metaPairs {
		if i >= MaxSeqPairs {
			break
		}
		ls.metaPairs[i] = p
		ls.metaPairN++
	}
	emptyMask := spec.MetaForbidBytes == ([4]uint64{})
	ls.hasMetaRej = spec.MetaForbidMatcher != nil && (spec.MetaForbidMask != 0 || ls.metaPairN > 0) || !emptyMask
	return ls
}

func (ls *LineKVSchema) metaValueBad(val []byte) bool {
	if !ls.hasMetaRej {
		return false
	}
	m := ls.spec.MetaForbidMatcher
	var st int
	var pairOpen uint8
	for i := 0; i < len(val); i++ {
		c := val[i]
		if lineMaskHas(&ls.spec.MetaForbidBytes, c) {
			return true
		}
		if m != nil {
			nxt, o, _ := m.step(st, c)
			st = int(nxt)
			if (o & ls.spec.MetaForbidMask) != 0 {
				return true
			}
			if ls.metaPairN > 0 && seqPairHit64(ls.metaPairs[:ls.metaPairN], o, &pairOpen) {
				return true
			}
		}
	}
	return false
}

// EvalTrimmed evaluates pre-trimmed bytes as a prefix-keyed line document. Zero allocations.
func (ls *LineKVSchema) EvalTrimmed(b []byte) int32 {
	if ls == nil || len(b) == 0 {
		return 0
	}
	lead := asciiLowerLUT[b[0]]
	if !lineMaskHas(&ls.spec.LeadAllow, lead) {
		return 0
	}
	firstColon := bytes.IndexByte(b, ':')
	if firstColon < ls.spec.MinColonPos {
		return 0
	}
	if ls.spec.EarlyColonCheckPos > 0 && len(b) > ls.spec.EarlyColonCheckPos &&
		firstColon > ls.spec.EarlyColonCheckPos &&
		b[0] != ls.spec.CommentByte && b[0] != ls.spec.ListLeadByte {
		return 0
	}

	activeLines := 0
	validLines := 0
	syntaxHits := 0
	pos := 0
	for pos <= len(b) {
		nl := bytes.IndexByte(b[pos:], '\n')
		var rawLine []byte
		if nl < 0 {
			rawLine = b[pos:]
			pos = len(b) + 1
		} else {
			rawLine = b[pos : pos+nl]
			pos += nl + 1
		}
		if len(rawLine) > ls.spec.MaxLineBytes {
			rawLine = rawLine[:ls.spec.MaxLineBytes]
		}
		ln := lineTrimByMask(rawLine, &ls.spec.TrimBytes)
		if len(ln) == 0 || (ls.spec.CommentByte != 0 && ln[0] == ls.spec.CommentByte) {
			continue
		}
		activeLines++
		if activeLines > ls.spec.MaxActiveLines {
			return 0
		}
		matched := false
		isSyntax := false
		for i, pfx := range ls.allPfxs {
			if lineSliceHasPrefixFold(ln, pfx) {
				matched = true
				isSyntax = ls.isSyntax[i]
				break
			}
		}
		if !matched && len(ls.spec.ListItemPrefix) > 0 &&
			len(ln) >= len(ls.spec.ListItemPrefix)+2 &&
			lineSliceHasPrefixFold(ln, ls.spec.ListItemPrefix) {
			qPos := len(ls.spec.ListItemPrefix)
			qCh := ln[qPos]
			if lineMaskHas(&ls.spec.ListItemQuotes, qCh) && ln[len(ln)-1] == qCh {
				val := ln[qPos+1 : len(ln)-1]
				if ls.syntax != nil && ls.syntax.EvalBytes(val) >= ls.spec.MinSyntaxScore {
					matched = true
					syntaxHits++
				}
			}
		}
		if !matched {
			return 0
		}
		validLines++
		colon := bytes.IndexByte(ln, ':')
		if isSyntax {
			if colon > 0 && colon+1 < len(ln) {
				val := lineTrimByMask(ln[colon+1:], &ls.spec.TrimBytes)
				if len(val) >= 2 && lineMaskHas(&ls.spec.ListItemQuotes, val[0]) && val[len(val)-1] == val[0] {
					val = val[1 : len(val)-1]
				}
				if len(val) == 0 {
					continue
				}
				if ls.syntax != nil && ls.syntax.EvalBytes(val) >= ls.spec.MinSyntaxScore {
					syntaxHits++
				} else {
					return 0
				}
			}
		} else if colon > 0 && colon+1 < len(ln) {
			val := lineTrimByMask(ln[colon+1:], &ls.spec.TrimBytes)
			if len(val) > 0 && ls.metaValueBad(val) {
				return 0
			}
		}
	}
	if activeLines >= 1 && activeLines <= ls.spec.MaxActiveLines &&
		validLines == activeLines && syntaxHits >= 1 {
		if ls.spec.BlockMatcher != nil && ls.spec.RequireAnyMask != 0 {
			seen, _ := ls.spec.BlockMatcher.Matches(b)
			if (seen & ls.spec.RequireAnyMask) == 0 {
				return 0
			}
		}
		return ls.spec.Score
	}
	return 0
}

// EscapeShadowSpec declares a generic single-escape shadow decoding pass.
type EscapeShadowSpec struct {
	Enabled            bool
	TriggerByte        byte
	MapTo              [256]byte
	MarkChanged        [4]uint64
	KillEsc            [4]uint64
	PreserveUnknown    bool
	EvalIfPrimaryBelow int32
}

// MultiFormDocSpec binds balanced blocks, prefix-keyed line docs, pattern syntax,
// outer bounds/UTF-8/NUL checks, and an optional escape shadow into one evaluator.
type MultiFormDocSpec struct {
	MinBytes         int
	MaxBytes         int
	MaxTrimOverflow  int
	MaxInternalWSRun int
	TrimWS           [4]uint64
	RejectNUL        bool
	ValidateUTF8     bool
	Shadow           EscapeShadowSpec
	Blocks           *BalancedBlockSchema
	LineKV           *LineKVSchema
	Syntax           *PatternSyntaxSchema
}

const (
	DocMatchNone   uint8 = 0
	DocMatchBlock  uint8 = 1
	DocMatchLineKV uint8 = 2
	DocMatchSyntax uint8 = 3

	DocRejectNone   uint8 = 0
	DocRejectLen    uint8 = 1
	DocRejectNUL    uint8 = 2
	DocRejectUTF8   uint8 = 3
	DocRejectBudget uint8 = 4
)

type MultiFormDocFacts struct {
	Score      int32
	MatchKind  uint8
	FormID     uint8
	UsedShadow uint8
	RejectCode uint8
	Block      BalancedBlockFacts
	Syntax     PatternSyntaxFacts
}

type MultiFormDocSchema struct {
	trackTrim bool
	spec      MultiFormDocSpec
}

func CompileMultiFormDocSchema(spec MultiFormDocSpec) *MultiFormDocSchema {
	if spec.MinBytes <= 0 {
		spec.MinBytes = 4
	}
	if spec.MaxBytes <= 0 {
		spec.MaxBytes = 4096
	}
	return &MultiFormDocSchema{spec: spec, trackTrim: spec.TrimWS == trackWhitespace}
}

// EvalTrack classifies ctx's active track buffer without exposing raw bytes,
// reusing committed StreamStats to avoid redundant NUL/UTF-8 and trigger scans.
func (m *MultiFormDocSchema) EvalTrack(ctx *ActionCtx) MultiFormDocFacts {
	if m == nil || ctx == nil {
		return MultiFormDocFacts{RejectCode: DocRejectLen}
	}
	buf := ctx.trackBuf
	st := ctx.Stats()
	if st != nil {
		dec := ctx.Track() == TrackDecoded
		match := (!dec && st.BytesTotal == len(buf)) || (dec && st.HasDecoded && st.NormLen == len(buf))
		if match {
			if len(buf) < m.spec.MinBytes {
				return MultiFormDocFacts{RejectCode: DocRejectLen}
			}
			if m.spec.RejectNUL && st.ActiveNUL(dec) {
				return MultiFormDocFacts{RejectCode: DocRejectNUL}
			}
			if m.spec.ValidateUTF8 {
				valid := st.ValidUTF8
				if dec {
					valid = st.NormValidUTF8
				}
				if !valid {
					return MultiFormDocFacts{RejectCode: DocRejectUTF8}
				}
			}
			noTrigger := m.spec.Shadow.Enabled && m.spec.Shadow.TriggerByte == '\\' && !dec && st.Backslashes == 0
			if m.trackTrim {
				if trim, mask, run := ctx.documentExtent(); trim != nil {
					b := buf[trim.LeadWS : trim.LeadWS+trim.TrimLen]
					noTrigger = noTrigger || !lineMaskHas(mask, m.spec.Shadow.TriggerByte)
					if m.spec.MaxInternalWSRun > 0 && run > m.spec.MaxInternalWSRun &&
						(run > trim.LeadWS && run > trim.TrailWS || hasWSRunExceeding(b, &m.spec.TrimWS, m.spec.MaxInternalWSRun)) {
						return m.evalCollapsedWS(b, len(buf), noTrigger)
					}
					return m.evalPrepared(b, len(buf), noTrigger)
				}
			}
			return m.evalValidated(buf, noTrigger)
		}
	}
	return m.EvalBytes(buf)
}

func (m *MultiFormDocSchema) evalTrimmedView(trimmed []byte) MultiFormDocFacts {
	var out MultiFormDocFacts
	if len(trimmed) == 0 || len(trimmed) > m.spec.MaxBytes {
		out.RejectCode = DocRejectBudget
		return out
	}
	if m.spec.Blocks != nil {
		bf := m.spec.Blocks.EvalTrimmed(trimmed)
		out.Block = bf
		if bf.Score > 0 {
			out.Score = bf.Score
			out.MatchKind = DocMatchBlock
			out.FormID = bf.FormID
			return out
		}
	}
	if m.spec.LineKV != nil {
		if sc := m.spec.LineKV.EvalTrimmed(trimmed); sc > 0 {
			out.Score = sc
			out.MatchKind = DocMatchLineKV
			return out
		}
	}
	if m.spec.Syntax != nil {
		sf := m.spec.Syntax.EvalFacts(trimmed)
		out.Syntax = sf
		if sf.Score > 0 {
			out.Score = sf.Score
			out.MatchKind = DocMatchSyntax
			return out
		}
	}
	return out
}

func (m *MultiFormDocSchema) decodeShadow(src []byte, dst []byte) (int, bool, bool) {
	sh := &m.spec.Shadow
	esc := false
	changed := false
	w := 0
	for i := 0; i < len(src); i++ {
		c := src[i]
		if esc {
			esc = false
			if lineMaskHas(&sh.KillEsc, c) {
				return 0, false, false
			}
			if rep := sh.MapTo[c]; rep != 0 {
				if lineMaskHas(&sh.MarkChanged, c) {
					changed = true
				}
				if w >= len(dst) {
					return 0, false, false
				}
				dst[w] = rep
				w++
			} else if sh.PreserveUnknown {
				if w+2 > len(dst) {
					return 0, false, false
				}
				dst[w] = sh.TriggerByte
				dst[w+1] = c
				w += 2
			}
			continue
		}
		if c == sh.TriggerByte {
			esc = true
			continue
		}
		if w >= len(dst) {
			return 0, false, false
		}
		dst[w] = c
		w++
	}
	if esc && sh.PreserveUnknown {
		if w >= len(dst) {
			return 0, false, false
		}
		dst[w] = sh.TriggerByte
		w++
	}
	return w, changed, true
}

func collapseInternalDocWS(src, dst []byte, trimWS *[4]uint64, maxRun int) (int, bool) {
	w := 0
	run := 0
	changed := false
	for i := 0; i < len(src); i++ {
		b := src[i]
		if lineMaskHas(trimWS, b) {
			run++
			if run > maxRun {
				changed = true
				continue
			}
		} else {
			run = 0
		}
		if w >= len(dst) {
			return w + 1, changed
		}
		dst[w] = b
		w++
	}
	return w, changed
}

func hasWSRunExceeding(src []byte, trimWS *[4]uint64, maxRun int) bool {
	run := 0
	for i := 0; i < len(src); i++ {
		if lineMaskHas(trimWS, src[i]) {
			run++
			if run > maxRun {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

//go:noinline
func (m *MultiFormDocSchema) evalCollapsedWS(rawTrimmed []byte, origLen int, noTrigger bool) MultiFormDocFacts {
	var out MultiFormDocFacts
	var wsBuf [4160]byte
	dstCap := m.spec.MaxBytes
	if dstCap > len(wsBuf) {
		dstCap = len(wsBuf)
	}
	wn, _ := collapseInternalDocWS(rawTrimmed, wsBuf[:dstCap], &m.spec.TrimWS, m.spec.MaxInternalWSRun)
	if wn > m.spec.MaxBytes {
		out.RejectCode = DocRejectBudget
		return out
	}
	return m.evalPrepared(wsBuf[:wn], origLen, noTrigger)
}

//go:noinline
func (m *MultiFormDocSchema) evalShadow(trimmed []byte, primary MultiFormDocFacts) MultiFormDocFacts {
	var shadowStack [4160]byte
	shadowDst := shadowStack[:]
	if len(trimmed) > len(shadowStack) {
		shadowDst = make([]byte, len(trimmed))
	}
	wn, changed, ok := m.decodeShadow(trimmed, shadowDst)
	if !ok || !changed || wn < m.spec.MinBytes {
		return primary
	}
	st := lineTrimByMask(shadowDst[:wn], &m.spec.TrimWS)
	if m.spec.MaxInternalWSRun > 0 && hasWSRunExceeding(st, &m.spec.TrimWS, m.spec.MaxInternalWSRun) {
		var shWSBuf [4160]byte
		dstCap := m.spec.MaxBytes
		if dstCap > len(shWSBuf) {
			dstCap = len(shWSBuf)
		}
		sw, sChanged := collapseInternalDocWS(st, shWSBuf[:dstCap], &m.spec.TrimWS, m.spec.MaxInternalWSRun)
		if sw > m.spec.MaxBytes {
			return primary
		}
		if sChanged {
			st = shWSBuf[:sw]
		}
	}
	if len(st) >= m.spec.MinBytes && len(st) <= m.spec.MaxBytes {
		sf := m.evalTrimmedView(st)
		if sf.Score > primary.Score {
			sf.UsedShadow = 1
			return sf
		}
	}
	return primary
}

func (m *MultiFormDocSchema) hasShadowMark(buf []byte) bool {
	sh := &m.spec.Shadow
	esc := sh.TriggerByte
	for i := 0; i < len(buf); {
		j := bytes.IndexByte(buf[i:], esc)
		if j < 0 {
			return false
		}
		i += j + 1
		if i >= len(buf) {
			return false
		}
		c := buf[i]
		if lineMaskHas(&sh.KillEsc, c) {
			return false
		}
		if sh.MapTo[c] != 0 && lineMaskHas(&sh.MarkChanged, c) {
			return true
		}
		i++
	}
	return false
}

func (m *MultiFormDocSchema) evalPrepared(trimmed []byte, origLen int, noTrigger bool) MultiFormDocFacts {
	var out MultiFormDocFacts
	if origLen > m.spec.MaxBytes+m.spec.MaxTrimOverflow && len(trimmed) > m.spec.MaxBytes {
		out.RejectCode = DocRejectBudget
		return out
	}
	if len(trimmed) < m.spec.MinBytes || len(trimmed) > m.spec.MaxBytes {
		out.RejectCode = DocRejectLen
		return out
	}
	out = m.evalTrimmedView(trimmed)
	sh := &m.spec.Shadow
	if !noTrigger && sh.Enabled && out.Score < sh.EvalIfPrimaryBelow && m.hasShadowMark(trimmed) {
		return m.evalShadow(trimmed, out)
	}
	return out
}

func (m *MultiFormDocSchema) evalValidated(buf []byte, noTrigger bool) MultiFormDocFacts {
	rawTrimmed := lineTrimByMask(buf, &m.spec.TrimWS)
	if m.spec.MaxInternalWSRun > 0 && len(rawTrimmed) > m.spec.MaxInternalWSRun &&
		hasWSRunExceeding(rawTrimmed, &m.spec.TrimWS, m.spec.MaxInternalWSRun) {
		return m.evalCollapsedWS(rawTrimmed, len(buf), noTrigger)
	}
	return m.evalPrepared(rawTrimmed, len(buf), noTrigger)
}

// EvalBytes runs outer validation (bounds, NUL, UTF-8), primary evaluation,
// and lazy zero-alloc escape-shadow fallback when configured.
func (m *MultiFormDocSchema) EvalBytes(buf []byte) MultiFormDocFacts {
	var out MultiFormDocFacts
	n := len(buf)
	if n < m.spec.MinBytes {
		out.RejectCode = DocRejectLen
		return out
	}
	if m.spec.RejectNUL || m.spec.ValidateUTF8 {
		var uState byte
		sawHigh := false
		for i := 0; i < n; i++ {
			b := buf[i]
			if m.spec.RejectNUL && b == 0 {
				out.RejectCode = DocRejectNUL
				return out
			}
			if m.spec.ValidateUTF8 && (b >= 0x80 || uState != 0) {
				sawHigh = true
				uState = docStepUTF8(uState, b)
				if uState == 0xff {
					out.RejectCode = DocRejectUTF8
					return out
				}
			}
		}
		if m.spec.ValidateUTF8 && sawHigh && uState != 0 {
			out.RejectCode = DocRejectUTF8
			return out
		}
	}
	return m.evalValidated(buf, false)
}
