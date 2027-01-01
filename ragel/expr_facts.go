package ragel

import "bytes"

// BracketExprFacts reports generic `[...]` subscript expression normalization
// results (comment stripping, string concatenation, hex/unicode escape folding,
// and bracket-punctuation density).
type BracketExprFacts struct {
	WordClassBits   uint64
	HadComment      bool
	HadConcat       bool
	HadEscape       bool
	HasEmptyPair    bool // contains `[][]` / `[][`
	PunctDensityPct uint8
}

// EvalBracketExprOn inspects `[...]` subscript expressions over the requested view
// and classifies the folded identifier against words with zero heap allocations (cold <1% gated evaluator).
func EvalBracketExprOn(o RegionOutput, v ViewSpec, words *ASCIIClassifier) (BracketExprFacts, bool) {
	raw, _, _, _, ok := o.resolveView(v)
	if !ok {
		return BracketExprFacts{}, false
	}
	return EvalBracketExprBytes(raw, words)
}

// EvalBracketExprBytes inspects `[...]` subscript expressions over raw bytes
// and classifies the folded identifier against words with zero heap allocations.
func EvalBracketExprBytes(raw []byte, words *ASCIIClassifier) (BracketExprFacts, bool) {
	if len(raw) < 4 || len(raw) > 4096 {
		return BracketExprFacts{}, false
	}
	var out BracketExprFacts
	if len(raw) >= 24 {
		p := 0
		for _, c := range raw {
			if c == '[' || c == ']' || c == '(' || c == ')' || c == '!' || c == '+' {
				p++
			}
		}
		out.PunctDensityPct = uint8((p * 100) / len(raw))
		out.HasEmptyPair = bytes.Contains(raw, []byte("[]["))
	}
	if words == nil {
		return out, true
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '[' {
			continue
		}
		depth := 1
		j := i + 1
		for j < len(raw) && depth > 0 && j-i < 256 {
			if raw[j] == '[' {
				depth++
			} else if raw[j] == ']' {
				depth--
			}
			j++
		}
		if depth != 0 || j <= i+3 {
			continue
		}
		inner := raw[i+1 : j-1]
		var buf [128]byte
		nOut := 0
		var hadComment, hadConcat, hadEscape bool
		k := 0
		for k < len(inner) && nOut < len(buf) {
			c := inner[k]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				k++
				continue
			}
			if c == '+' {
				hadConcat = true
				k++
				continue
			}
			if c == '/' && k+1 < len(inner) && inner[k+1] == '*' {
				end := bytes.Index(inner[k+2:], []byte("*/"))
				if end < 0 {
					break
				}
				hadComment = true
				k += 2 + end + 2
				continue
			}
			if c == '/' {
				end := bytes.IndexByte(inner[k+1:], '/')
				if end > 0 && k+1+end+8 <= len(inner) && bytes.HasPrefix(inner[k+1+end+1:], []byte(".source")) {
					hadConcat = true
					for _, rc := range inner[k+1 : k+1+end] {
						if nOut < len(buf) {
							buf[nOut] = rc
							nOut++
						}
					}
					k += 1 + end + 8
					continue
				}
				break
			}
			if c == '\'' || c == '"' || c == '`' {
				q := c
				k++
				for k < len(inner) && inner[k] != q && nOut < len(buf) {
					if inner[k] == '\\' && k+1 < len(inner) {
						hadEscape = true
						nx := inner[k+1]
						if nx == 'x' && k+3 < len(inner) {
							a, b := ASCIIHexValue(inner[k+2]), ASCIIHexValue(inner[k+3])
							if (a | b) >= 0 {
								buf[nOut] = byte((a << 4) | b)
								nOut++
								k += 4
								continue
							}
						}
						if nx == 'u' && k+5 < len(inner) {
							a, b, d, e := ASCIIHexValue(inner[k+2]), ASCIIHexValue(inner[k+3]), ASCIIHexValue(inner[k+4]), ASCIIHexValue(inner[k+5])
							if (a | b | d | e) >= 0 {
								cp := (a << 12) | (b << 8) | (d << 4) | e
								if cp < 128 {
									buf[nOut] = byte(cp)
									nOut++
								}
								k += 6
								continue
							}
						}
						if nx == 'u' && k+3 < len(inner) && inner[k+2] == '{' {
							if cl := bytes.IndexByte(inner[k+3:], '}'); cl > 0 && cl <= 6 {
								val := 0
								okH := true
								for _, hc := range inner[k+3 : k+3+cl] {
									v := ASCIIHexValue(hc)
									if v < 0 {
										okH = false
										break
									}
									val = (val << 4) | v
								}
								if okH && val < 128 {
									buf[nOut] = byte(val)
									nOut++
								}
								k += 3 + cl + 1
								continue
							}
						}
						buf[nOut] = nx
						nOut++
						k += 2
						continue
					}
					buf[nOut] = inner[k]
					nOut++
					k++
				}
				if k < len(inner) && inner[k] == q {
					k++
				}
				continue
			}
			break
		}
		if nOut >= 2 {
			if cls := words.Classify(buf[:nOut]); cls != 0 {
				out.WordClassBits |= cls
				out.HadComment = out.HadComment || hadComment
				out.HadConcat = out.HadConcat || hadConcat
				out.HadEscape = out.HadEscape || hadEscape
			}
		}
	}
	return out, true
}

// SplitTailSpec configures generic prefix-separator-tail extraction & classification.
type SplitTailSpec struct {
	MaxBytes            int
	MinPrefixLen        int
	WordClassifier      *ASCIIClassifier
	PipeRightClassifier *ASCIIClassifier
	TailMask            *LiteralMask
	Percent             *PercentPlan
	DecodeForm          bool
	DecodeJSON          bool
}

// SplitTailFacts reports generic separator and first-word properties after a
// control delimiter or long identifier prefix.
type SplitTailFacts struct {
	PrefixLen         int
	HasControlSep     bool // \b, \v, \f, U+2028, U+2029
	HasShellSep       bool // ;, |, &
	HasLeadingNewline bool
	HasNUL            bool
	ControlWordBits   uint64
	TailWordBits      uint64
	TailWordExact     bool
	PipeLeftWordBits  uint64
	PipeRightWordBits uint64
	PipeHasUpperDashO bool
	TailMaskBits      uint64
}

// EvalOn inspects control-delimited tokens and identifier-padded tails (cold <1% gated evaluator).
func (spec *SplitTailSpec) EvalOn(o RegionOutput, v ViewSpec) (SplitTailFacts, bool) {
	if spec == nil {
		return SplitTailFacts{}, false
	}
	raw, _, _, _, ok := o.resolveView(v)
	if !ok {
		return SplitTailFacts{}, false
	}
	return spec.EvalBytes(raw)
}

// EvalBytes inspects control-delimited tokens and identifier-padded tails over raw bytes.
func (spec *SplitTailSpec) EvalBytes(raw []byte) (SplitTailFacts, bool) {
	if spec == nil {
		return SplitTailFacts{}, false
	}
	maxB := spec.MaxBytes
	if maxB <= 0 {
		maxB = 24576
	}
	if len(raw) < 4 || len(raw) > maxB {
		return SplitTailFacts{}, false
	}
	var out SplitTailFacts

	// 1. Control-byte / Unicode-line-sep delimited word scan
	if spec.WordClassifier != nil && len(raw) <= 6144 {
		for i := 0; i < len(raw); i++ {
			next := -1
			if raw[i] == '\b' || raw[i] == '\v' || raw[i] == '\f' {
				next = i + 1
			} else if i+2 < len(raw) && raw[i] == 0xe2 && raw[i+1] == 0x80 && (raw[i+2] == 0xa8 || raw[i+2] == 0xa9) {
				next = i + 3
			}
			if next < 0 {
				continue
			}
			out.HasControlSep = true
			for next < len(raw) && (raw[next] == ' ' || raw[next] == '\t') {
				next++
			}
			wEnd := next
			for wEnd < len(raw) && (isAlphaASCII(raw[wEnd]) || (raw[wEnd] >= '0' && raw[wEnd] <= '9') || raw[wEnd] == '_' || raw[wEnd] == '-' || raw[wEnd] == '/') {
				wEnd++
			}
			if wEnd > next {
				w := raw[next:wEnd]
				if sl := bytes.LastIndexByte(w, '/'); sl >= 0 {
					w = w[sl+1:]
				}
				out.ControlWordBits |= spec.WordClassifier.Classify(w)
			}
		}
	}

	// 2. Identifier/path prefix + optional decoded tail
	minPfx := spec.MinPrefixLen
	if minPfx <= 0 {
		minPfx = 256
	}
	if len(raw) >= minPfx {
		i := 0
		for i < len(raw) && (isAlphaASCII(raw[i]) || (raw[i] >= '0' && raw[i] <= '9') || raw[i] == '_' || raw[i] == '-' || raw[i] == '.' || (minPfx < 256 && raw[i] == '/')) {
			i++
		}
		out.PrefixLen = i
		if i >= minPfx && i < len(raw) && len(raw)-i <= 3072 {
			tail := raw[i:]
			var buf [3072]byte
			dec := tail
			if spec.DecodeForm && spec.Percent != nil && (bytes.IndexByte(tail, '%') >= 0 || bytes.IndexByte(tail, '+') >= 0) {
				if d, okD := spec.Percent.Decode(buf[:0], tail, nil); okD {
					dec = d
					if minPfx < 256 && bytes.IndexByte(dec, '%') >= 0 {
						var buf2 [3072]byte
						if d2, okD2 := spec.Percent.Decode(buf2[:0], dec, nil); okD2 && len(d2) < len(dec) {
							copy(buf[:len(d2)], d2)
							dec = buf[:len(d2)]
						}
					}
				} else {
					return out, true
				}
			} else if spec.DecodeJSON && bytes.IndexByte(tail, '\\') >= 0 {
				if d, _, okD := decodeJSONStringBody(tail, buf[:0], false); okD {
					dec = d
				} else {
					return out, true
				}
			}
			if bytes.IndexByte(dec, 0) >= 0 {
				out.HasNUL = true
				return out, true
			}
			if len(dec) > 0 && (dec[0] == '\n' || dec[0] == '\r') {
				out.HasLeadingNewline = true
			}
			if spec.TailMask != nil {
				lo, _ := spec.TailMask.Matches(dec)
				out.TailMaskBits = lo
			}
			trimmed := trimASCIISpace(dec)
			if len(trimmed) >= 3 && (trimmed[0] == ';' || trimmed[0] == '|' || trimmed[0] == '&') {
				out.HasShellSep = true
				rest := trimASCIISpace(trimmed[1:])
				if spec.WordClassifier != nil && len(rest) >= 2 && len(rest) <= 32 {
					if cls := spec.WordClassifier.Classify(rest); cls != 0 {
						out.TailWordBits = cls
						out.TailWordExact = true
					}
				}
				if pipe := bytes.IndexByte(rest, '|'); pipe > 4 {
					left := trimASCIISpace(rest[:pipe])
					right := trimASCIISpace(rest[pipe+1:])
					if sp := bytes.IndexByte(left, ' '); sp > 0 && spec.WordClassifier != nil {
						out.PipeLeftWordBits = spec.WordClassifier.Classify(left[:sp])
					}
					if spec.PipeRightClassifier != nil && len(right) <= 32 {
						out.PipeRightWordBits = spec.PipeRightClassifier.Classify(right)
					}
					out.PipeHasUpperDashO = hasUpperDashOFlag(left)
				}
			}
		}
	}
	return out, true
}

func hasUpperDashOFlag(b []byte) bool {
	for i := 0; i+3 < len(b); i++ {
		if b[i] == ' ' && b[i+1] == '-' && b[i+2] == 'O' {
			if b[i+3] == '-' || (b[i+3] == ' ' && i+4 < len(b) && b[i+4] == '-') {
				return true
			}
		}
	}
	return false
}

// NumericRelationFacts reports generic `<predecessor> <boolWord> <num> <op> <num>`
// matches (optionally after fullwidth folding and inline `/*...*/` stripping).
type NumericRelationFacts struct {
	Matched          bool
	WasFolded        bool
	HadInlineComment bool
	HadQuote         bool
	HadTrailComment  bool
	BoolWordBits     uint64
}

// EvalNumericRelationOn scans a view for `<predecessor> <boolWord> <num> <op> <num>` (cold <1% gated evaluator).
func EvalNumericRelationOn(o RegionOutput, v ViewSpec, boolWords *ASCIIClassifier, fold *FoldPlan) (NumericRelationFacts, bool) {
	if boolWords == nil {
		return NumericRelationFacts{}, false
	}
	raw, _, _, _, ok := o.resolveView(v)
	if !ok {
		return NumericRelationFacts{}, false
	}
	return evalNumericRelation(raw, boolWords, fold, o.delivery)
}

// EvalNumericRelationBytes scans raw bytes for `<predecessor> <boolWord> <num> <op> <num>`
// with stack-allocated folding scratch and zero heap allocations.
func EvalNumericRelationBytes(raw []byte, boolWords *ASCIIClassifier, fold *FoldPlan) (NumericRelationFacts, bool) {
	return evalNumericRelation(raw, boolWords, fold, nil)
}

func evalNumericRelation(raw []byte, boolWords *ASCIIClassifier, fold *FoldPlan, delivery *regionDelivery) (NumericRelationFacts, bool) {
	if boolWords == nil || len(raw) < 7 || len(raw) > 2048 {
		return NumericRelationFacts{}, false
	}
	var out NumericRelationFacts
	b := raw
	hasUniEsc := false
	for i := 0; i+1 < len(b); i++ {
		if b[i] == '\\' && b[i+1] == 'u' {
			hasUniEsc = true
			break
		}
	}
	var stackUnesc [2048]byte
	if hasUniEsc && len(b) <= 2048 {
		dst := stackUnesc[:0]
		if delivery != nil {
			if delivery.views == nil {
				delivery.views = new(regionViewCache)
			}
			dst = delivery.views.scalarBuf1[:0]
		}
		if dec, _, okJ := decodeJSONStringBody(b, dst, false); okJ && len(dec) < len(b) {
			b = dec
			out.WasFolded = true
		}
	}
	hasHigh := false
	for _, c := range b {
		if c >= 0x80 {
			hasHigh = true
			break
		}
	}
	var stackFold [2048]byte
	if hasHigh {
		foldDst := stackFold[:]
		if delivery != nil {
			if delivery.views == nil {
				delivery.views = new(regionViewCache)
			}
			foldDst = delivery.views.foldBuf[:]
		}
		folded := false
		if fold != nil {
			fr := fold.Apply(foldDst, b, nil)
			if fr.Status == 0 && fr.Bytes >= 7 && fr.Changed {
				b = foldDst[:fr.Bytes]
				out.WasFolded = true
				folded = true
			}
		}
		if !folded && len(b) <= len(foldDst) {
			if nF, changed := foldFullwidthASCIIBytes(b, foldDst); changed && nF >= 7 {
				b = foldDst[:nF]
				out.WasFolded = true
			}
		}
	}
	tb := trimASCIISpace(b)
	out.HadTrailComment = bytes.HasSuffix(tb, []byte("--")) || bytes.HasSuffix(tb, []byte("#"))

	var clean [2048]byte
	cn := 0
	for i := 0; i < len(b) && cn < len(clean); i++ {
		if b[i] == '\'' || b[i] == '"' {
			out.HadQuote = true
		}
		if b[i] == '-' && i+2 < len(b) && b[i+1] == '-' && b[i+2] == '"' {
			out.HadTrailComment = true
		}
		if b[i] == '/' && i+1 < len(b) && b[i+1] == '*' {
			out.HadInlineComment = true
			if end := bytes.Index(b[i+2:], []byte("*/")); end >= 0 {
				if cn > 0 && clean[cn-1] != ' ' {
					clean[cn] = ' '
					cn++
				}
				i += 2 + end + 1
				continue
			}
		}
		clean[cn] = b[i]
		cn++
	}
	s := trimASCIISpace(clean[:cn])
	for i := 0; i < len(s); i++ {
		if !isAlphaASCII(s[i]) || (i > 0 && isAlphaASCII(s[i-1])) {
			continue
		}
		j := i
		for j < len(s) && isAlphaASCII(s[j]) {
			j++
		}
		if j-i < 2 || j-i > 3 {
			i = j
			continue
		}
		bw := boolWords.Classify(s[i:j])
		if bw == 0 {
			i = j
			continue
		}
		p := i - 1
		for p >= 0 && (s[p] == ' ' || s[p] == '\t') {
			p--
		}
		if p < 0 || !((s[p] >= '0' && s[p] <= '9') || s[p] == '\'' || s[p] == '"' || s[p] == ')') {
			i = j
			continue
		}
		if (s[p] == '\'' || s[p] == '"') && p > 0 && s[p-1] == '\\' {
			i = j
			continue
		}
		k := j
		for k < len(s) && (s[k] == ' ' || s[k] == '\t' || s[k] == '(') {
			k++
		}
		n1 := k
		for k < len(s) && s[k] >= '0' && s[k] <= '9' {
			k++
		}
		if k == n1 || k-n1 > 18 {
			i = j
			continue
		}
		for k < len(s) && (s[k] == ' ' || s[k] == '\t') {
			k++
		}
		if k >= len(s) || !(s[k] == '=' || s[k] == '<' || s[k] == '>' || s[k] == '!') {
			i = j
			continue
		}
		op0 := s[k]
		k++
		if k < len(s) && (s[k] == '=' || s[k] == '>') {
			if op0 == '=' && s[k] == '=' {
				i = j
				continue
			}
			k++
		} else if op0 == '!' {
			i = j
			continue
		}
		for k < len(s) && (s[k] == ' ' || s[k] == '\t') {
			k++
		}
		n2 := k
		for k < len(s) && s[k] >= '0' && s[k] <= '9' {
			k++
		}
		if k > n2 && k-n2 <= 18 {
			out.Matched = true
			out.BoolWordBits |= bw
			return out, true
		}
		i = j
	}
	return out, true
}

// foldFullwidthASCIIBytes folds UTF-8 fullwidth ASCII (U+FF01..U+FF5E -> 0x21..0x7E)
// and ideographic space (U+3000 -> ' ') while preserving all other UTF-8 bytes.
// Reports changed=true only when an identifier, digit, quote, or comparison operator was folded.
func foldFullwidthASCIIBytes(src, dst []byte) (int, bool) {
	isSignificantFold := func(c byte) bool {
		return isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '=' || c == '<' || c == '>' || c == '\'' || c == '"'
	}
	n := 0
	changed := false
	for i := 0; i < len(src) && n < len(dst); {
		if i+2 < len(src) {
			b0, b1, b2 := src[i], src[i+1], src[i+2]
			if b0 == 0xef && b1 == 0xbc && b2 >= 0x81 && b2 <= 0xbf {
				fc := byte(b2 - 0x60)
				dst[n] = fc
				n++
				i += 3
				if isSignificantFold(fc) {
					changed = true
				}
				continue
			}
			if b0 == 0xef && b1 == 0xbd && b2 >= 0x80 && b2 <= 0x9e {
				fc := byte(b2 - 0x20)
				dst[n] = fc
				n++
				i += 3
				if isSignificantFold(fc) {
					changed = true
				}
				continue
			}
			if b0 == 0xe3 && b1 == 0x80 && b2 == 0x80 {
				dst[n] = ' '
				n++
				i += 3
				continue
			}
		}
		dst[n] = src[i]
		n++
		i++
	}
	return n, changed
}

// ArrowBindingFacts reports generic exact-case arrow-function parameter-to-call
// flow analysis (`outer(..., (p) => sink(p.x))` or `outer(..., sink('lit'))`).
type ArrowBindingFacts struct {
	OuterMaskBits    uint64
	SinkMaskBits     uint64
	HasStringLitArg  bool
	BoundParamToSink bool
}

// EvalArrowBindingOn checks exact-case arrow parameter binding into a caller-specified
// sink call (`sink(`) inside a view containing caller-specified outer calls (cold <1% gated evaluator).
func EvalArrowBindingOn(o RegionOutput, v ViewSpec, outerMask, sinkMask *LiteralMask, sinkCallPrefix []byte) (ArrowBindingFacts, bool) {
	raw, _, _, _, ok := o.resolveView(v)
	if !ok {
		return ArrowBindingFacts{}, false
	}
	return EvalArrowBindingBytes(raw, outerMask, sinkMask, sinkCallPrefix)
}

// EvalArrowBindingBytes checks exact-case arrow parameter binding over raw bytes.
func EvalArrowBindingBytes(raw []byte, outerMask, sinkMask *LiteralMask, sinkCallPrefix []byte) (ArrowBindingFacts, bool) {
	if len(raw) < 12 || len(raw) > 2048 {
		return ArrowBindingFacts{}, false
	}
	var out ArrowBindingFacts
	if outerMask != nil {
		lo, _ := outerMask.Matches(raw)
		out.OuterMaskBits = lo
	}
	if sinkMask != nil {
		lo, _ := sinkMask.Matches(raw)
		out.SinkMaskBits = lo
	}
	if len(sinkCallPrefix) == 0 {
		return out, true
	}
	sIdx := bytes.Index(raw, sinkCallPrefix)
	if sIdx < 0 {
		return out, true
	}
	arg := trimASCIISpace(raw[sIdx+len(sinkCallPrefix):])
	if len(arg) > 0 && (arg[0] == '\'' || arg[0] == '"') {
		out.HasStringLitArg = true
	}
	if arrow := bytes.Index(raw[:sIdx], []byte("=>")); arrow > 0 {
		head := raw[:arrow]
		// Check either single identifier before `=>` or parenthesized param list `(a, b) =>`
		pEnd := len(head)
		for pEnd > 0 && (head[pEnd-1] == ' ' || head[pEnd-1] == '\t') {
			pEnd--
		}
		if pEnd > 0 && head[pEnd-1] == ')' {
			if lp := bytes.LastIndexByte(head[:pEnd-1], '('); lp >= 0 {
				rem := head[lp+1 : pEnd-1]
				for len(rem) > 0 {
					p, next, _ := bytes.Cut(rem, []byte(","))
					p = trimASCIISpace(p)
					rem = next
					if len(p) > 0 && len(arg) > len(p) && bytes.Equal(arg[:len(p)], p) && (arg[len(p)] == ')' || arg[len(p)] == '.' || arg[len(p)] == '[') {
						out.BoundParamToSink = true
						break
					}
				}
			}
		} else {
			pStart := pEnd
			for pStart > 0 && (isAlphaASCII(head[pStart-1]) || (head[pStart-1] >= '0' && head[pStart-1] <= '9') || head[pStart-1] == '_') {
				pStart--
			}
			p := head[pStart:pEnd]
			if len(p) > 0 && len(arg) > len(p) && bytes.Equal(arg[:len(p)], p) && (arg[len(p)] == ')' || arg[len(p)] == '.' || arg[len(p)] == '[') {
				out.BoundParamToSink = true
			}
		}
	}
	return out, true
}
