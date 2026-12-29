package ragel

import "bytes"

// TemplateFrameKind classifies a bounded delimited template frame extracted from a track.
type TemplateFrameKind uint8

const (
	TemplateFrameNone TemplateFrameKind = iota
	TemplateFrameExpr
	TemplateFrameDoubleBrace
	TemplateFrameStmtTag
	TemplateFrameAngleHash
)

// TemplateFrameSpec configures bounded delimited template frame extraction.
type TemplateFrameSpec struct {
	MaxBytes int
	FoldPlan *FoldPlan
}

// TemplateFrameResult holds a bounded copy of an extracted template frame body.
// Fixed-size array storage avoids aliasing internal track buffers or heap allocation.
type TemplateFrameResult struct {
	Body      [512]byte
	Len       uint16
	Kind      TemplateFrameKind
	Converted bool
	Preproc   bool
}

// TemplateFramePlan extracts bounded delimited template frames directly inside Minirehs
// without embedding any domain or security policy.
type TemplateFramePlan struct {
	maxBytes int
	foldPlan *FoldPlan
}

// CompileTemplateFramePlan compiles a declarative TemplateFrameSpec.
func CompileTemplateFramePlan(spec TemplateFrameSpec) *TemplateFramePlan {
	p := &TemplateFramePlan{
		maxBytes: spec.MaxBytes,
		foldPlan: spec.FoldPlan,
	}
	if p.maxBytes <= 0 || p.maxBytes > 512 {
		p.maxBytes = 256
	}
	return p
}

// ExtractTrack extracts a bounded delimited template frame from ctx's active track.
// When folded is true, the optional FoldPlan is applied first if foldable bytes are present.
func (p *TemplateFramePlan) ExtractTrack(ctx *ActionCtx, folded bool) (TemplateFrameResult, bool) {
	if p == nil || ctx == nil {
		return TemplateFrameResult{}, false
	}
	return p.ExtractBytes(ctx.trackBuf, folded)
}

// ExtractBytes trims b, optionally applies FoldPlan when folded is true, and unwraps a template frame.
func (p *TemplateFramePlan) ExtractBytes(b []byte, folded bool) (TemplateFrameResult, bool) {
	if p == nil || len(b) > p.maxBytes {
		return TemplateFrameResult{}, false
	}
	b = sqlTrimScalar(b)
	if len(b) < 5 {
		return TemplateFrameResult{}, false
	}
	if b[0] < 0x80 {
		switch b[0] {
		case '{', '$', '#', '%', '*', '@', '<', '_', 'D':
		default:
			return TemplateFrameResult{}, false
		}
	}
	if !folded {
		return p.packFrame(b, false)
	}
	if p.foldPlan == nil || !teHasFoldableByte(b) {
		return TemplateFrameResult{}, false
	}
	var tmp [512]byte
	r := p.foldPlan.Apply(tmp[:p.maxBytes], b, nil)
	if r.Status != 0 || !r.Changed || r.Bytes == 0 {
		return TemplateFrameResult{}, false
	}
	return p.packFrame(sqlTrimScalar(tmp[:r.Bytes]), true)
}

// ExtractRawBytes unwraps a template frame directly from b without trimming or folding.
func (p *TemplateFramePlan) ExtractRawBytes(b []byte) (TemplateFrameResult, bool) {
	if p == nil || len(b) > p.maxBytes {
		return TemplateFrameResult{}, false
	}
	return p.packFrame(b, false)
}

func (p *TemplateFramePlan) packFrame(b []byte, converted bool) (TemplateFrameResult, bool) {
	body, kind, isPreproc, ok := unwrapTemplateFrame(b, converted)
	if !ok || len(body) > len(TemplateFrameResult{}.Body) {
		return TemplateFrameResult{}, false
	}
	var res TemplateFrameResult
	res.Len = uint16(copy(res.Body[:], body))
	res.Kind = kind
	res.Converted = converted
	res.Preproc = isPreproc
	return res, true
}

func unwrapTemplateFrame(b []byte, converted bool) (body []byte, kind TemplateFrameKind, isPreproc, ok bool) {
	if len(b) < 5 {
		return
	}
	n := len(b)
	if n >= 9 && b[0] == '_' && b[1] == '_' && b[n-2] == '_' && b[n-1] == '_' {
		inner := sqlTrimScalar(b[2 : n-2])
		if len(inner) >= 5 && (inner[0] == '$' || inner[0] == '*' || inner[0] == '@') && inner[1] == '{' && inner[len(inner)-1] == '}' {
			return sqlTrimScalar(inner[2 : len(inner)-1]), TemplateFrameExpr, true, true
		}
	}
	b0, b1 := b[0], b[1]
	switch {
	case b0 == '{' && b1 == '{':
		if b[n-2] == '}' && b[n-1] == '}' {
			return sqlTrimScalar(b[2 : n-2]), TemplateFrameDoubleBrace, false, true
		}
	case (b0 == '$' || b0 == '#' || b0 == '%' || b0 == '*' || b0 == '@') && b1 == '{':
		if b[n-1] == '}' {
			return sqlTrimScalar(b[2 : n-1]), TemplateFrameExpr, false, true
		}
	case converted && b0 == 'D' && b1 == '{':
		if b[n-1] == '}' {
			return sqlTrimScalar(b[2 : n-1]), TemplateFrameExpr, false, true
		}
	case b0 == '{' && b1 == '%':
		if converted && n >= 10 && lineSliceHasPrefixFold(b, "{%25") && sqlHasSuffixFold(b, "%25}") {
			inner := sqlTrimScalar(b[4 : n-4])
			if teIndexSub(inner, "%25}") < 0 {
				return inner, TemplateFrameStmtTag, false, true
			}
			return
		}
		if b[n-2] == '%' && b[n-1] == '}' {
			inner := sqlTrimScalar(b[2 : n-2])
			if teIndexSub(inner, "%}") < 0 {
				return inner, TemplateFrameStmtTag, false, true
			}
		}
	case b0 == '@' && b1 == '(':
		if b[n-1] == ')' {
			return sqlTrimScalar(b[2 : n-1]), TemplateFrameExpr, false, true
		}
	case b0 == '<' && b1 == '%':
		if b[n-2] == '%' && b[n-1] == '>' {
			if b[2] == '=' || b[2] == '-' {
				return sqlTrimScalar(b[3 : n-2]), TemplateFrameExpr, false, true
			}
			return sqlTrimScalar(b[2 : n-2]), TemplateFrameStmtTag, false, true
		}
	case b0 == '<' && b1 == '#':
		if b[n-1] == '>' && bytes.IndexByte(b[2:n-1], '>') < 0 {
			return b[2 : n-1], TemplateFrameAngleHash, false, true
		}
	}
	return
}

func teHasFoldableByte(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 || c == '\r' {
			return true
		}
	}
	return false
}

func teIndexSub(b []byte, sub string) int {
	if len(sub) == 0 || len(b) < len(sub) {
		return -1
	}
	first := sub[0]
	for i := 0; i+len(sub) <= len(b); i++ {
		if b[i] == first && taEqExact(b[i:i+len(sub)], sub) {
			return i
		}
	}
	return -1
}
