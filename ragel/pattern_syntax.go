package ragel

// pattern_syntax.go provides a domain-agnostic bounded structural pattern-syntax
// recognizer (delimited and bare anchored/grouped/quantified expressions).
// Zero domain literals are embedded; all forbidden terms and suppression rules
// are injected via PatternSyntaxSpec.

// EscapeSuppressRule suppresses counting a single-letter escape class when
// immediately followed by a case-insensitive literal suffix.
type EscapeSuppressRule struct {
	EscByte     byte
	FollowLower string
}

type PatternSyntaxSpec struct {
	MinBytes            int
	MaxBytes            int
	RejectBytes         [4]uint64
	DelimiterByte       byte
	DelimRejectSecond   [4]uint64
	DelimPrefixBytes    [4]uint64
	DelimMinBody        int
	DelimMinTotal       int
	DelimPrefixMinTotal int
	MaxTrailingFlags    int
	FlagBytes           [4]uint64
	ClassEscapes        [4]uint64
	EscapeTailWindow    int
	EscapeTailMaxShort  int
	EscapeAlwaysCount   [4]uint64
	EscapeSuppress      []EscapeSuppressRule
	PropBraceEscapes    [4]uint64
	PropBraceMaxLen     int
	HexBraceEscapes     [4]uint64
	HexBraceMaxLen      int
	MaxHexPairs         int
	MetaEscapes         [4]uint64
	MaxQuantInnerLen    int
	MaxQuantDigits      int
	MaxWordSpaces       int
	MaxUnquotedSingle   int
	MaxUnquotedDouble   int
	QueryRejectPair     [2]byte
	Matcher             *LiteralMask
	ForbidMask          uint64
	CondRejectBit       uint8
	CondAllowBit        uint8
	HasCondReject       bool
	ScoreBothAnchored   int32
	ScoreDelimited      int32
	ScoreGroup          int32
	ScoreConstruct      int32
	MinGroupScore       int32
	MinConstructScore   int32
}

type PatternSyntaxFacts struct {
	Score              int32
	UsedDelimited      uint8
	EscapeClasses      uint16
	EscapedMeta        uint16
	GroupConstructs    uint16
	CharClasses        uint16
	BoundedQuantifiers uint16
	Quantifiers        uint16
	Alternations       uint16
	HasStartAnchor     uint8
	HasEndAnchor       uint8
}

type PatternSyntaxSchema struct {
	spec PatternSyntaxSpec
}

func CompilePatternSyntaxSchema(spec PatternSyntaxSpec) *PatternSyntaxSchema {
	if spec.MinBytes <= 0 {
		spec.MinBytes = 4
	}
	if spec.MaxBytes <= 0 {
		spec.MaxBytes = 1024
	}
	if spec.EscapeTailWindow <= 0 {
		spec.EscapeTailWindow = 4
	}
	if spec.EscapeTailMaxShort <= 0 {
		spec.EscapeTailMaxShort = 3
	}
	if spec.PropBraceMaxLen <= 0 {
		spec.PropBraceMaxLen = 24
	}
	if spec.HexBraceMaxLen <= 0 {
		spec.HexBraceMaxLen = 8
	}
	if spec.MaxHexPairs <= 0 {
		spec.MaxHexPairs = 4
	}
	if spec.MaxQuantInnerLen <= 0 {
		spec.MaxQuantInnerLen = 9
	}
	if spec.MaxQuantDigits <= 0 {
		spec.MaxQuantDigits = 4
	}
	if spec.MaxWordSpaces <= 0 {
		spec.MaxWordSpaces = 3
	}
	if spec.MaxUnquotedSingle <= 0 {
		spec.MaxUnquotedSingle = 8
	}
	if spec.MaxUnquotedDouble <= 0 {
		spec.MaxUnquotedDouble = 8
	}
	spec.EscapeSuppress = append([]EscapeSuppressRule(nil), spec.EscapeSuppress...)
	return &PatternSyntaxSchema{spec: spec}
}

func patIsASCIIWord(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func patIsASCIIHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

type patCounts struct {
	escapeClasses        int
	escapedMeta          int
	groupConstructs      int
	charClasses          int
	boundedQuantifiers   int
	quantifiers          int
	alternations         int
	parenGroups          int
	unquotedSingle       int
	unquotedDouble       int
	rawWordSpaces        int
	hasCaretStart        bool
	dollarLast           bool
	queryA               bool
	queryB               bool
	inQueryPfx           bool
	headCheck            uint8
	hasQuantAlreadyForCC bool
}

type patParser struct {
	dead              bool
	esc               bool
	inCC              bool
	ccStart           int
	ccHasRange        bool
	ccLen             int
	parenDepth        int
	waitTailLetters   int
	tailLen           int
	tailKind          byte
	tailSuppRule      int8
	tailSuppIdx       int
	braceMode         uint8
	braceLen          int
	braceCommas       int
	braceDigB         int
	braceDigA         int
	braceBad          bool
	expectQuantTailCC bool
	pendingSemiWord   bool
	pendingCCDash     bool
	waitCaretCC       bool
	waitQueryGroup    bool
	pendingPipeSpace  bool
	pendingWordSpace  bool
	lastWordChar      bool
	unescDollar       bool
	lastCh            byte
	cnt               patCounts
}

func (p *patParser) resolveEOF(spec *PatternSyntaxSpec) {
	if p.braceMode == 3 {
		p.dead = true
	}
	p.braceMode = 0
	if p.waitTailLetters > 0 {
		suppressed := p.tailSuppRule >= 0 && p.tailSuppIdx == len(spec.EscapeSuppress[p.tailSuppRule].FollowLower)
		if !suppressed && (p.tailLen < spec.EscapeTailMaxShort || lineMaskHas(&spec.EscapeAlwaysCount, p.tailKind)) {
			p.cnt.escapeClasses++
		}
		p.waitTailLetters = 0
	}
}

func (p *patParser) step(spec *PatternSyntaxSpec, i int, b byte, atStart bool, hexEscShared *int) {
	if p.dead {
		return
	}
	if p.pendingSemiWord {
		p.pendingSemiWord = false
		if b == ' ' || b == '\t' || patIsASCIIWord(b) {
			p.dead = true
			return
		}
	}
	if p.expectQuantTailCC {
		p.expectQuantTailCC = false
		if !p.inCC && (b == '+' || b == '*' || b == '?' || b == '{') && !p.cnt.hasQuantAlreadyForCC {
			p.cnt.charClasses++
		}
	}
	if p.waitTailLetters > 0 {
		suppressed := false
		if p.tailSuppRule >= 0 {
			want := spec.EscapeSuppress[p.tailSuppRule].FollowLower
			if p.tailSuppIdx < len(want) {
				if asciiLowerLUT[b] != want[p.tailSuppIdx] {
					p.tailSuppRule = -1
				} else {
					p.tailSuppIdx++
					if p.tailSuppIdx == len(want) {
						p.waitTailLetters = 0
						suppressed = true
					}
				}
			}
		}
		if p.waitTailLetters > 0 {
			if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') {
				p.tailLen++
				p.waitTailLetters--
				if p.waitTailLetters == 0 && !suppressed {
					if p.tailLen < spec.EscapeTailMaxShort || lineMaskHas(&spec.EscapeAlwaysCount, p.tailKind) {
						p.cnt.escapeClasses++
					}
				}
			} else {
				if !suppressed && (p.tailLen < spec.EscapeTailMaxShort || lineMaskHas(&spec.EscapeAlwaysCount, p.tailKind)) {
					p.cnt.escapeClasses++
				}
				p.waitTailLetters = 0
			}
		}
	}

	if atStart {
		if b == '^' {
			p.cnt.hasCaretStart = true
		} else if b == '(' {
			p.cnt.headCheck = 1
		}
	} else if p.cnt.headCheck > 0 {
		switch {
		case p.cnt.headCheck == 1 && b == '?':
			p.cnt.inQueryPfx = true
			p.cnt.headCheck = 2
		case p.cnt.headCheck == 2 && (asciiLowerLUT[b] == 'i' || asciiLowerLUT[b] == 'm' || asciiLowerLUT[b] == 's'):
			p.cnt.headCheck = 3
		case p.cnt.headCheck == 3 && asciiLowerLUT[p.lastCh] == 'i' && asciiLowerLUT[b] == 'm':
			p.cnt.headCheck = 4
		case (p.cnt.headCheck == 3 || p.cnt.headCheck == 4) && b == ')':
			p.cnt.headCheck = 5
		case p.cnt.headCheck == 5 && b == '^':
			p.cnt.hasCaretStart = true
			p.cnt.headCheck = 0
		default:
			p.cnt.headCheck = 0
		}
	}

	p.cnt.dollarLast = b == '$' && !p.esc
	if spec.QueryRejectPair[0] != 0 {
		if b == spec.QueryRejectPair[0] {
			p.cnt.queryA = true
		} else if b == spec.QueryRejectPair[1] {
			p.cnt.queryB = true
		}
	}

	prevUnescDollar := p.unescDollar
	p.unescDollar = false

	switch p.braceMode {
	case 1:
		p.braceLen++
		if b == '}' {
			if p.braceLen > 1 && p.braceLen-1 <= spec.PropBraceMaxLen {
				p.cnt.escapeClasses++
			}
			p.braceMode = 0
			p.lastCh = b
			return
		}
		if p.braceLen > spec.PropBraceMaxLen+1 {
			p.braceMode = 0
		}
		p.lastCh = b
		return
	case 2:
		p.braceLen++
		if b == '}' {
			if p.braceLen > 1 && p.braceLen-1 <= spec.HexBraceMaxLen {
				p.cnt.escapeClasses++
			}
			p.braceMode = 0
			p.lastCh = b
			return
		}
		if p.braceLen > spec.HexBraceMaxLen+1 {
			p.braceMode = 0
		}
		p.lastCh = b
		return
	case 3:
		if b == '}' {
			if p.braceLen == 0 || p.braceBad || p.braceDigB == 0 ||
				(p.braceCommas == 1 && p.braceDigA > spec.MaxQuantDigits) ||
				p.braceDigB > spec.MaxQuantDigits {
				p.dead = true
			} else {
				p.cnt.boundedQuantifiers++
			}
			p.braceMode = 0
			p.lastCh = b
			return
		}
		p.braceLen++
		if p.braceLen > spec.MaxQuantInnerLen {
			p.dead = true
			p.braceMode = 0
			p.lastCh = b
			return
		}
		if b >= '0' && b <= '9' {
			if p.braceCommas == 0 {
				p.braceDigB++
			} else {
				p.braceDigA++
			}
		} else if b == ',' && p.braceCommas == 0 {
			p.braceCommas++
		} else {
			p.braceBad = true
		}
		p.lastCh = b
		return
	case 4:
		if p.braceLen == 0 {
			if b == '{' {
				p.braceMode = 2
				p.braceLen = 0
				p.lastCh = b
				return
			}
			if patIsASCIIHex(b) {
				p.braceLen = 1
				p.lastCh = b
				return
			}
			p.braceMode = 0
		} else if p.braceLen == 1 {
			if patIsASCIIHex(b) && hexEscShared != nil {
				*hexEscShared++
				if *hexEscShared >= spec.MaxHexPairs {
					p.dead = true
				}
			}
			p.braceMode = 0
			p.lastCh = b
			return
		}
	case 5:
		p.braceMode = 0
		if b == '{' {
			p.braceMode = 1
			p.braceLen = 0
			p.lastCh = b
			return
		}
	}

	if p.esc {
		p.esc = false
		if p.inCC {
			p.ccHasRange = true
			p.ccLen++
			p.lastCh = b
			return
		}
		switch {
		case lineMaskHas(&spec.ClassEscapes, b):
			p.waitTailLetters = spec.EscapeTailWindow
			p.tailLen = 0
			p.tailKind = b
			p.tailSuppRule = -1
			p.tailSuppIdx = 0
			for ri := range spec.EscapeSuppress {
				if spec.EscapeSuppress[ri].EscByte == b {
					p.tailSuppRule = int8(ri)
					break
				}
			}
		case lineMaskHas(&spec.PropBraceEscapes, b):
			p.braceMode = 5
		case lineMaskHas(&spec.HexBraceEscapes, b):
			p.braceMode = 4
			p.braceLen = 0
		case lineMaskHas(&spec.MetaEscapes, b):
			p.cnt.escapedMeta++
		}
		p.lastCh = b
		return
	}
	if b == '\\' {
		p.esc = true
		p.lastWordChar = false
		p.pendingWordSpace = false
		p.lastCh = b
		return
	}
	if p.inCC {
		if b == ']' && i > p.ccStart {
			p.inCC = false
			if p.ccHasRange || p.ccLen >= 3 {
				p.cnt.charClasses++
				p.cnt.hasQuantAlreadyForCC = true
			} else {
				p.cnt.hasQuantAlreadyForCC = false
			}
			p.expectQuantTailCC = true
		} else {
			p.ccLen++
			if p.pendingCCDash && b != ']' {
				p.ccHasRange = true
			}
			p.pendingCCDash = (b == '-' && i > p.ccStart)
		}
		p.lastCh = b
		return
	}

	if prevUnescDollar && b == '(' {
		p.dead = true
		return
	}
	if p.pendingPipeSpace {
		p.pendingPipeSpace = false
		if b == ' ' {
			p.dead = true
			return
		}
	}

	switch b {
	case '[':
		p.inCC = true
		p.ccHasRange = false
		p.ccLen = 0
		p.ccStart = i + 1
		p.pendingCCDash = false
		p.waitCaretCC = true
	case '(':
		p.parenDepth++
		p.cnt.parenGroups++
		p.waitQueryGroup = true
	case ')':
		if p.parenDepth <= 0 {
			p.dead = true
			return
		}
		p.parenDepth--
	case '{':
		p.braceMode = 3
		p.braceLen = 0
		p.braceCommas = 0
		p.braceDigB = 0
		p.braceDigA = 0
		p.braceBad = false
	case '}':
		p.dead = true
		return
	case '+', '*', '?':
		if b == '?' && p.waitQueryGroup {
			p.cnt.groupConstructs++
		}
		if !atStart && p.lastCh != '^' && p.lastCh != '(' && p.lastCh != '|' {
			p.cnt.quantifiers++
		}
	case '|':
		if p.parenDepth == 0 {
			if !atStart && p.lastCh == ' ' {
				p.dead = true
				return
			}
			p.pendingPipeSpace = true
		}
		p.cnt.alternations++
	case '`':
		p.dead = true
		return
	case ';':
		if p.parenDepth == 0 {
			p.dead = true
			return
		}
		p.pendingSemiWord = true
	case '\'':
		p.cnt.unquotedSingle++
	case '"':
		p.cnt.unquotedDouble++
	case ' ':
		if p.lastWordChar {
			p.pendingWordSpace = true
		}
	default:
		if p.waitCaretCC && b == '^' && i == p.ccStart {
			p.ccHasRange = true
			p.ccStart = i + 1
		}
		if p.pendingWordSpace && patIsASCIIWord(b) {
			p.cnt.rawWordSpaces++
			if p.cnt.rawWordSpaces >= spec.MaxWordSpaces {
				p.dead = true
				return
			}
		}
	}
	if b != ' ' {
		p.pendingWordSpace = false
	}
	p.lastWordChar = patIsASCIIWord(b)
	if b != '[' {
		p.waitCaretCC = false
	}
	if b != '(' {
		p.waitQueryGroup = false
	}
	p.lastCh = b
	p.unescDollar = (b == '$')
}

func (rs *PatternSyntaxSchema) EvalBytes(b []byte) int32 {
	return rs.EvalFacts(b).Score
}

func (rs *PatternSyntaxSchema) EvalFacts(b []byte) PatternSyntaxFacts {
	var out PatternSyntaxFacts
	if rs == nil {
		return out
	}
	sp := &rs.spec
	n := len(b)
	if n < sp.MinBytes || n > sp.MaxBytes {
		return out
	}
	var bare, slashInner patParser
	var slashSnap patCounts
	openSlash := -1
	slashDead := false
	slashClosed := false
	slashSnapOK := false
	slashFlagsLen := 0
	hasMeta := false
	hexEscCnt := 0

	m := sp.Matcher
	var mSt int
	var sawCondAllow, sawCondRej bool

	for i := 0; i < n; i++ {
		c := b[i]
		if lineMaskHas(&sp.RejectBytes, c) {
			return out
		}
		if i == 0 {
			if c == '^' || c == sp.DelimiterByte {
				hasMeta = true
			}
			if c == sp.DelimiterByte {
				openSlash = 0
			} else if !lineMaskHas(&sp.DelimPrefixBytes, c) {
				slashDead = true
			}
		} else if i == 1 {
			if openSlash == 0 {
				if lineMaskHas(&sp.DelimRejectSecond, c) {
					openSlash = -1
					slashDead = true
				}
			} else if !slashDead && c == sp.DelimiterByte {
				openSlash = 1
				hasMeta = true
			} else {
				slashDead = true
			}
		}
		if c == '\\' || c == '[' || c == '(' {
			hasMeta = true
		}
		if m != nil {
			nxt, o, _ := m.step(mSt, c)
			mSt = int(nxt)
			if (o & sp.ForbidMask) != 0 {
				return out
			}
			if sp.HasCondReject {
				if (o & (uint64(1) << sp.CondAllowBit)) != 0 {
					sawCondAllow = true
				}
				if (o & (uint64(1) << sp.CondRejectBit)) != 0 {
					sawCondRej = true
				}
			}
		}

		bare.step(sp, i, c, i == 0, &hexEscCnt)
		if !slashDead && i > openSlash {
			if slashClosed {
				if slashSnapOK && slashFlagsLen < sp.MaxTrailingFlags && lineMaskHas(&sp.FlagBytes, c) {
					slashFlagsLen++
				} else {
					slashSnapOK = false
					slashDead = true
				}
			} else {
				relIdx := i - (openSlash + 1)
				if !slashInner.esc && !slashInner.inCC && c == sp.DelimiterByte {
					slashClosed = true
					if relIdx >= sp.DelimMinBody && !slashInner.dead {
						snapCore := slashInner
						snapCore.resolveEOF(sp)
						if !snapCore.dead && !snapCore.esc && !snapCore.inCC && snapCore.parenDepth == 0 {
							slashSnap = snapCore.cnt
							slashSnapOK = true
							slashFlagsLen = 0
						} else {
							slashDead = true
						}
					} else {
						slashDead = true
					}
				} else {
					slashInner.step(sp, relIdx, c, relIdx == 0, nil)
				}
			}
		}
		if bare.dead && slashDead {
			return out
		}
	}

	if !hasMeta || (sp.HasCondReject && sawCondRej && !sawCondAllow) {
		return out
	}

	var cnt *patCounts
	hasSlash := false
	if !slashDead && slashClosed && openSlash >= 0 &&
		((openSlash == 0 && n >= sp.DelimMinTotal) || (openSlash == 1 && n >= sp.DelimPrefixMinTotal)) &&
		slashSnapOK && !slashInner.esc && !slashInner.inCC &&
		!slashInner.dead && slashInner.parenDepth == 0 && slashInner.braceMode == 0 {
		hasSlash = true
		cnt = &slashSnap
	} else {
		if !bare.cnt.hasCaretStart && !bare.cnt.dollarLast && !bare.cnt.inQueryPfx &&
			bare.cnt.queryA && bare.cnt.queryB {
			return out
		}
		bare.resolveEOF(sp)
		if bare.dead || bare.esc || bare.inCC || bare.parenDepth != 0 {
			return out
		}
		cnt = &bare.cnt
	}

	allowPrefixQuote := cnt.groupConstructs >= 2 && (cnt.escapeClasses >= 1 || cnt.boundedQuantifiers >= 1)
	if cnt.unquotedSingle%2 == 1 || cnt.unquotedSingle > sp.MaxUnquotedSingle ||
		cnt.unquotedDouble > sp.MaxUnquotedDouble ||
		(!allowPrefixQuote && cnt.unquotedDouble%2 == 1) {
		return out
	}

	realOps := cnt.escapeClasses + cnt.groupConstructs + cnt.charClasses + cnt.boundedQuantifiers + cnt.quantifiers + cnt.alternations
	core := cnt.escapeClasses + cnt.escapedMeta + cnt.groupConstructs + cnt.charClasses + cnt.boundedQuantifiers
	score := cnt.escapeClasses*2 + cnt.escapedMeta + cnt.groupConstructs*3 + cnt.charClasses*2 + cnt.boundedQuantifiers*2
	if hasSlash {
		score += 2
		out.UsedDelimited = 1
	}
	if cnt.hasCaretStart {
		score++
		out.HasStartAnchor = 1
	}
	if cnt.dollarLast {
		score++
		out.HasEndAnchor = 1
	}
	if cnt.quantifiers >= 1 {
		score++
	}
	if cnt.alternations >= 1 && (cnt.parenGroups >= 1 || cnt.hasCaretStart || hasSlash) {
		score++
	}

	out.EscapeClasses = uint16(cnt.escapeClasses)
	out.EscapedMeta = uint16(cnt.escapedMeta)
	out.GroupConstructs = uint16(cnt.groupConstructs)
	out.CharClasses = uint16(cnt.charClasses)
	out.BoundedQuantifiers = uint16(cnt.boundedQuantifiers)
	out.Quantifiers = uint16(cnt.quantifiers)
	out.Alternations = uint16(cnt.alternations)

	if cnt.hasCaretStart && cnt.dollarLast && (core+cnt.quantifiers >= 1) {
		out.Score = sp.ScoreBothAnchored
	} else if hasSlash && (realOps >= 1 || cnt.hasCaretStart || cnt.dollarLast) {
		out.Score = sp.ScoreDelimited
	} else if cnt.groupConstructs >= 1 && int32(score) >= sp.MinGroupScore {
		out.Score = sp.ScoreGroup
	} else if int32(score) >= sp.MinConstructScore &&
		(cnt.escapeClasses >= 1 || cnt.groupConstructs >= 1 ||
			(cnt.charClasses >= 1 && (cnt.quantifiers >= 1 || cnt.boundedQuantifiers >= 1))) {
		out.Score = sp.ScoreConstruct
	}
	return out
}
