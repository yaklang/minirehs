package ragel

import (
	"bytes"
	"errors"
)

// DelimitedBlockMode controls how StripInto transforms a matched delimited span.
type DelimitedBlockMode uint8

const (
	// DelimitedStrip removes the entire span from Open through Close.
	DelimitedStrip DelimitedBlockMode = iota
	// DelimitedUnwrap emits only the inner bytes between Open and Close.
	DelimitedUnwrap
	// DelimitedPreserve emits the complete span verbatim without scanning inside it.
	DelimitedPreserve
)

// DelimitedBlockRule declares one open/close delimited span rule.
type DelimitedBlockRule struct {
	ID              int
	Open            []byte
	Close           []byte
	Mode            DelimitedBlockMode
	SpaceOnCut      bool // when stripping, emit a single ' ' if previous output byte is not ' '
	BreakOnUnclosed bool // when true, an unclosed span stops StripInto instead of copying tail
	FoldOpen        bool
	FoldClose       bool
}

// DelimitedBlockSpec configures a compiled DelimitedBlockPlan.
type DelimitedBlockSpec struct {
	Rules            []DelimitedBlockRule
	RespectTagQuotes bool // ignore openers inside <... "..."/'...' ...> tag attributes
}

// DelimitedSpan describes one located open..close span in source coordinates.
type DelimitedSpan struct {
	RuleID    int
	OpenStart int
	BodyStart int
	BodyEnd   int
	CloseEnd  int
}

// DelimitedBlockStats summarizes rule counts observed during StripInto.
type DelimitedBlockStats struct {
	Matched      [16]int
	TotalMatched int
	Unclosed     bool
}

// DelimitedBlockPlan is an immutable compiled scanner for open/close delimited blocks.
type DelimitedBlockPlan struct {
	rules            []compiledBlockRule
	openers          *BytePatternPlan
	respectTagQuotes bool
}

type compiledBlockRule struct {
	id              int
	openLen         int
	closeLen        int
	closePlan       *BytePatternPlan
	mode            DelimitedBlockMode
	spaceOnCut      bool
	breakOnUnclosed bool
}

// CompileDelimitedBlockPlan compiles caller-supplied open/close delimiter rules
// into compiled BytePatternPlans for zero-allocation single-pass scanning and stripping.
func CompileDelimitedBlockPlan(spec DelimitedBlockSpec) (*DelimitedBlockPlan, error) {
	if len(spec.Rules) == 0 || len(spec.Rules) > 16 {
		return nil, errors.New("ragel: invalid delimited block rule count")
	}
	openPats := make([]BytePattern, len(spec.Rules))
	rules := make([]compiledBlockRule, len(spec.Rules))
	for i, r := range spec.Rules {
		if len(r.Open) == 0 || len(r.Close) == 0 {
			return nil, errors.New("ragel: empty delimiter in block rule")
		}
		openPats[i] = BytePattern{ID: i, Bytes: r.Open, FoldASCII: r.FoldOpen}
		cp, err := CompileBytePatternPlan(BytePatternSpec{
			Patterns: []BytePattern{{ID: 0, Bytes: r.Close, FoldASCII: r.FoldClose}},
		})
		if err != nil {
			return nil, err
		}
		rules[i] = compiledBlockRule{
			id:              r.ID,
			openLen:         len(r.Open),
			closeLen:        len(r.Close),
			closePlan:       cp,
			mode:            r.Mode,
			spaceOnCut:      r.SpaceOnCut,
			breakOnUnclosed: r.BreakOnUnclosed,
		}
	}
	openers, err := CompileBytePatternPlan(BytePatternSpec{Patterns: openPats})
	if err != nil {
		return nil, err
	}
	return &DelimitedBlockPlan{
		rules:            rules,
		openers:          openers,
		respectTagQuotes: spec.RespectTagQuotes,
	}, nil
}

// MatchAt checks whether src[pos:] starts with any declared opener and locates its
// matching closer. If the opener matches but no closer exists, ok is false and
// span.OpenStart == pos with span.CloseEnd == -1.
func (p *DelimitedBlockPlan) MatchAt(src []byte, pos int) (DelimitedSpan, bool) {
	if p == nil || pos < 0 || pos >= len(src) {
		return DelimitedSpan{OpenStart: -1, CloseEnd: -1}, false
	}
	mask := p.openers.MatchPrefix(src[pos:])
	if mask == 0 {
		return DelimitedSpan{OpenStart: -1, CloseEnd: -1}, false
	}
	idx := trailingZeros64(mask)
	r := &p.rules[idx]
	bodyStart := pos + r.openLen
	relClose, _ := r.closePlan.FindFirst(src[bodyStart:])
	if relClose < 0 {
		return DelimitedSpan{
			RuleID:    r.id,
			OpenStart: pos,
			BodyStart: bodyStart,
			BodyEnd:   len(src),
			CloseEnd:  -1,
		}, false
	}
	bodyEnd := bodyStart + relClose
	return DelimitedSpan{
		RuleID:    r.id,
		OpenStart: pos,
		BodyStart: bodyStart,
		BodyEnd:   bodyEnd,
		CloseEnd:  bodyEnd + r.closeLen,
	}, true
}

// FindNext locates the earliest complete open..close span at or after from.
func (p *DelimitedBlockPlan) FindNext(src []byte, from int) (DelimitedSpan, bool) {
	if p == nil || from < 0 || from >= len(src) {
		return DelimitedSpan{OpenStart: -1, CloseEnd: -1}, false
	}
	relOpen, idx := p.openers.FindFirst(src[from:])
	if relOpen < 0 {
		return DelimitedSpan{OpenStart: -1, CloseEnd: -1}, false
	}
	openStart := from + relOpen
	r := &p.rules[idx]
	bodyStart := openStart + r.openLen
	relClose, _ := r.closePlan.FindFirst(src[bodyStart:])
	if relClose < 0 {
		return DelimitedSpan{
			RuleID:    r.id,
			OpenStart: openStart,
			BodyStart: bodyStart,
			BodyEnd:   len(src),
			CloseEnd:  -1,
		}, false
	}
	bodyEnd := bodyStart + relClose
	return DelimitedSpan{
		RuleID:    r.id,
		OpenStart: openStart,
		BodyStart: bodyStart,
		BodyEnd:   bodyEnd,
		CloseEnd:  bodyEnd + r.closeLen,
	}, true
}

// StripInto copies src into dst[:cap(dst)] applying each rule's Strip, Unwrap,
// or Preserve action in a single pass with zero heap allocations when dst fits.
func (p *DelimitedBlockPlan) StripInto(dst, src []byte) ([]byte, DelimitedBlockStats) {
	var stats DelimitedBlockStats
	if p == nil || len(src) == 0 {
		return dst[:0], stats
	}
	limit := len(dst)
	if limit == 0 {
		limit = cap(dst)
		dst = dst[:limit]
	}
	n := 0
	inTag := false
	var quote byte
	for i := 0; i < len(src) && n < limit; {
		c := src[i]
		if !p.respectTagQuotes || !inTag {
			if mask := p.openers.MatchPrefix(src[i:]); mask != 0 {
				idx := trailingZeros64(mask)
				r := &p.rules[idx]
				bodyStart := i + r.openLen
				relClose, _ := r.closePlan.FindFirst(src[bodyStart:])
				if relClose < 0 {
					stats.Unclosed = true
					if r.breakOnUnclosed {
						break
					}
					switch r.mode {
					case DelimitedPreserve:
						n += copy(dst[n:limit], src[i:])
					case DelimitedUnwrap:
						n += copy(dst[n:limit], src[bodyStart:])
					case DelimitedStrip:
						if r.spaceOnCut && n > 0 && dst[n-1] != ' ' && n < limit {
							dst[n] = ' '
							n++
						}
					}
					break
				}
				stats.Matched[idx]++
				stats.TotalMatched++
				bodyEnd := bodyStart + relClose
				closeEnd := bodyEnd + r.closeLen
				switch r.mode {
				case DelimitedStrip:
					if r.spaceOnCut && n > 0 && dst[n-1] != ' ' && n < limit {
						dst[n] = ' '
						n++
					}
				case DelimitedUnwrap:
					n += copy(dst[n:limit], src[bodyStart:bodyEnd])
				case DelimitedPreserve:
					n += copy(dst[n:limit], src[i:closeEnd])
				}
				i = closeEnd
				continue
			}
			if p.respectTagQuotes && c == '<' {
				inTag = true
			}
		} else if quote != 0 {
			if c == quote {
				quote = 0
			}
		} else if c == '"' || c == '\'' {
			quote = c
		} else if c == '>' {
			inTag = false
		}
		dst[n] = c
		n++
		i++
	}
	return dst[:n], stats
}

func trailingZeros64(x uint64) int {
	n := 0
	for x&1 == 0 {
		x >>= 1
		n++
	}
	return n
}

// LabelSequenceSpec configures a zero-allocation delimited label scanner.
type LabelSequenceSpec struct {
	Sep       byte // delimiter separating labels (e.g. '.' or '/')
	TrimOuter byte // optional leading/trailing byte to ignore before scanning (0 disables)
}

// LabelStats summarizes a delimited label sequence in a single pass.
type LabelStats struct {
	Count           int
	LongestStart    int
	LongestEnd      int
	SecondLastStart int
	SecondLastEnd   int
	HasEmpty        bool
	HasDoubleSep    bool
}

// LabelSequencePlan scans delimited label sequences without heap allocations.
type LabelSequencePlan struct {
	sep       byte
	trimOuter byte
}

// CompileLabelSequencePlan returns an immutable LabelSequencePlan.
func CompileLabelSequencePlan(spec LabelSequenceSpec) *LabelSequencePlan {
	return &LabelSequencePlan{sep: spec.Sep, trimOuter: spec.TrimOuter}
}

func (p *LabelSequencePlan) trimString(s string) string {
	if p.trimOuter == 0 {
		return s
	}
	start, end := 0, len(s)
	for start < end && s[start] == p.trimOuter {
		start++
	}
	for end > start && s[end-1] == p.trimOuter {
		end--
	}
	return s[start:end]
}

// ForEachString invokes fn for each label separated by p.sep without allocating.
// Iteration stops early when fn returns false.
func (p *LabelSequencePlan) ForEachString(s string, fn func(index int, label string, isLast bool) bool) {
	if p == nil {
		return
	}
	s = p.trimString(s)
	idx := 0
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == p.sep {
			isLast := i == len(s)
			if !fn(idx, s[start:i], isLast) {
				return
			}
			idx++
			start = i + 1
		}
	}
}

// ForEachBytes invokes fn for each label separated by p.sep without allocating.
func (p *LabelSequencePlan) ForEachBytes(b []byte, fn func(index int, label []byte, isLast bool) bool) {
	if p == nil {
		return
	}
	if p.trimOuter != 0 {
		start, end := 0, len(b)
		for start < end && b[start] == p.trimOuter {
			start++
		}
		for end > start && b[end-1] == p.trimOuter {
			end--
		}
		b = b[start:end]
	}
	idx := 0
	start := 0
	for {
		rel := bytes.IndexByte(b[start:], p.sep)
		if rel < 0 {
			fn(idx, b[start:], true)
			return
		}
		if !fn(idx, b[start:start+rel], false) {
			return
		}
		idx++
		start += rel + 1
	}
}

// InspectString computes label count, empty/double-separator flags, longest label,
// and second-to-last label bounds in a single zero-allocation pass.
func (p *LabelSequencePlan) InspectString(s string) LabelStats {
	var st LabelStats
	if p == nil {
		return st
	}
	rawStart := 0
	rawEnd := len(s)
	if p.trimOuter != 0 {
		for rawStart < rawEnd && s[rawStart] == p.trimOuter {
			rawStart++
		}
		for rawEnd > rawStart && s[rawEnd-1] == p.trimOuter {
			rawEnd--
		}
	}
	prevStart, prevEnd := rawStart, rawStart
	curStart := rawStart
	for i := rawStart; i <= rawEnd; i++ {
		if i == rawEnd || s[i] == p.sep {
			if i == curStart {
				st.HasEmpty = true
				if st.Count > 0 {
					st.HasDoubleSep = true
				}
			}
			if st.Count == 0 || (i-curStart) > (st.LongestEnd-st.LongestStart) {
				st.LongestStart = curStart
				st.LongestEnd = i
			}
			if st.Count > 0 {
				st.SecondLastStart = prevStart
				st.SecondLastEnd = prevEnd
			}
			prevStart, prevEnd = curStart, i
			st.Count++
			curStart = i + 1
		}
	}
	return st
}

// IsIPv4OrIPv6Literal reports whether h contains ':' (IPv6 form) or consists of
// exactly 4 nonempty all-ASCII-digit labels separated by '.'.
func IsIPv4OrIPv6Literal(h string) bool {
	if len(h) == 0 {
		return false
	}
	labels := 0
	labelLen := 0
	allDigits := true
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c == ':' {
			return true
		}
		if c == '.' {
			if labelLen == 0 {
				allDigits = false
			}
			labels++
			labelLen = 0
			continue
		}
		if c < '0' || c > '9' {
			allDigits = false
		}
		labelLen++
	}
	if labelLen == 0 {
		allDigits = false
	}
	labels++
	return allDigits && labels == 4
}
