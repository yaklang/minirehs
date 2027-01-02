package ragel

import "bytes"

// TagSpanEvalSpec declares caller-owned markup tag-span exclusion and sink
// rules evaluated over bounded track neighborhoods without exposing raw bytes.
type TagSpanEvalSpec struct {
	ExcludedTagPrefixes []string
	OpenTagMatcher      *LiteralMask
	OpenTagRejectMask   uint64
	ChildMatcher        *LiteralMask
	ChildRejectMask     uint64
	AttrPrefix          [2]byte // lowercase ASCII prefix before '=' (e.g. 'o','n')
	AttrMinLen          int
	AttrMaxLen          int
	BackLimit           int
	TailLimit           int
}

// EvalTagSpanNeighborhood inspects bounded tag neighborhoods around [lo1, hi1)
// and [lo2, hi2) on ctx's active track without exposing raw bytes.
func (c *ActionCtx) EvalTagSpanNeighborhood(
	lo1, hi1 int32, ok1 bool,
	lo2, hi2 int32, ok2 bool,
	spec *TagSpanEvalSpec,
) (closedTagOK, containerOK bool) {
	if c == nil || spec == nil {
		return false, false
	}
	seg := c.trackBuf
	if ok1 {
		closedTagOK = evalClosedTagSpan(seg, int(lo1), int(hi1), spec)
	}
	if ok2 {
		containerOK = evalContainerSpan(seg, int(lo2), int(hi2), spec)
	}
	return closedTagOK, containerOK
}

func evalAttrEventScan(buf []byte, spec *TagSpanEvalSpec, stopAtGT bool) bool {
	if spec.AttrPrefix[0] == 0 {
		return false
	}
	p0, p1 := asciiLowerLUT[spec.AttrPrefix[0]], asciiLowerLUT[spec.AttrPrefix[1]]
	for i := 1; i+4 < len(buf); i++ {
		if stopAtGT && buf[i] == '>' {
			break
		}
		prev := buf[i-1]
		if (prev <= ' ' || prev == '/' || prev == '"' || prev == '\'') &&
			asciiLowerLUT[buf[i]] == p0 && asciiLowerLUT[buf[i+1]] == p1 {
			eq := bytes.IndexByte(buf[i+2:], '=')
			if eq >= spec.AttrMinLen && eq <= spec.AttrMaxLen {
				return true
			}
		}
	}
	return false
}

func evalClosedTagSpan(seg []byte, s, e int, spec *TagSpanEvalSpec) bool {
	if s < 0 || e > len(seg) || e-s < 12 || seg[s] != '<' {
		return false
	}
	span := seg[s:e]
	for i := 0; i < len(spec.ExcludedTagPrefixes); i++ {
		if lineSliceHasPrefixFold(span, spec.ExcludedTagPrefixes[i]) {
			return false
		}
	}
	gt := bytes.IndexByte(span, '>')
	if gt <= 0 || gt >= len(span)-4 {
		return false
	}
	openTag := span[:gt+1]
	if bytes.IndexByte(openTag, '=') >= 0 && evalAttrEventScan(openTag, spec, false) {
		return false
	}
	if spec.OpenTagMatcher != nil && spec.OpenTagRejectMask != 0 {
		lo, _ := spec.OpenTagMatcher.Matches(openTag)
		if lo&spec.OpenTagRejectMask != 0 {
			return false
		}
	}
	return true
}

func evalContainerSpan(seg []byte, s, e int, spec *TagSpanEvalSpec) bool {
	if s < 3 || e > len(seg) || e-s < 6 {
		return false
	}
	if !(seg[s] == '"' || seg[s] == '\'') || seg[s+1] != '>' {
		return false
	}
	back := spec.BackLimit
	if back <= 0 {
		back = 240
	}
	openLt := -1
	minK := s - back
	if minK < 0 {
		minK = 0
	}
	for k := s - 1; k >= minK; k-- {
		if seg[k] == '>' {
			break
		}
		if seg[k] == '<' {
			openLt = k
			break
		}
	}
	if openLt < 0 {
		return false
	}
	tailLim := spec.TailLimit
	if tailLim <= 0 {
		tailLim = 160
	}
	tailEnd := e + tailLim
	if tailEnd > len(seg) {
		tailEnd = len(seg)
	}
	child := seg[s+2 : tailEnd]
	if spec.ChildMatcher != nil && spec.ChildRejectMask != 0 {
		lo, _ := spec.ChildMatcher.Matches(child)
		if lo&spec.ChildRejectMask != 0 {
			return false
		}
	}
	return !evalAttrEventScan(child, spec, true)
}
