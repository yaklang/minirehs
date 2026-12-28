package ragel

import (
	"bytes"
)

// RequestRecordViewFacts summarizes a RequestRecordPlan.ReadCapture run over
// a RegionOutput view without exposing input slices.
type RequestRecordViewFacts struct {
	Facts                RequestRecordFacts
	Capture              RecordHTTPCapture
	ViewLen              int
	HasLF                bool
	HasEscapedLF         bool
	ValidVersion         bool
	IsHTTP09             bool
	TargetStartsRoot     bool
	HeaderCount          int
	HasValidHost         bool
	HasChunkedTE         bool
	HasContentLength     bool
	HasDupCLConflict     bool
	HasNegativeCL        bool
	HasObsFold           bool
	HasDepthInfinity     bool
	HasSensitiveDest     bool
	HasDestScriptExt     bool
	HasMultipartUpload   bool
	HasSecondReqLine     bool
	MediaClass           Class
	PseudoMethodOK       bool
	PseudoPathRoot       bool
	PseudoForbiddenHdr   bool
	ClassifiedHdrBits    uint64
	DupClassifiedHdrBits uint64
	BodyJSONRuleHits     uint64
	BodyJSONDupDiff      uint64
	QueryKVRuleHits      uint64
	QueryKVAnomaly       bool
}

// RequestRecordEvalSpec supplies caller-owned role IDs and dictionaries for
// interpreting RequestRecordPlan fields inside ragel.
type RequestRecordEvalSpec struct {
	Plan              *RequestRecordPlan
	HostRole          Role
	ContentTypeRole   Role
	ContentLengthRole Role
	TransferEncRole   Role
	DepthRole         Role
	DestinationRole   Role
	ChunkedClass      Class
	MediaClassMask    Class
	MethodWords       *ASCIIClassifier
	SensitiveDestMask *LiteralMask
	DestExtMask       *LiteralMask
	ForbiddenH2Roles  *ASCIIClassifier
	ClassifiedHdrs    *ASCIIClassifier
	BodyJSONSpec      *JSONStructureSpec
	QueryKVSpec       *KVListSpec
}

func parseStrictNonNegInt(b []byte) (val int64, neg bool, ok bool) {
	b = trimASCIISpace(b)
	if len(b) == 0 || len(b) > 15 {
		return 0, false, false
	}
	i := 0
	if b[0] == '-' {
		neg = true
		i = 1
	} else if b[0] == '+' {
		i = 1
	}
	if i >= len(b) {
		return 0, false, false
	}
	var v int64
	for ; i < len(b); i++ {
		if b[i] < '0' || b[i] > '9' {
			return 0, false, false
		}
		v = v*10 + int64(b[i]-'0')
	}
	return v, neg, true
}

// EvalRequestRecordView runs RequestRecordPlan.ReadCapture over the selected view.
func (o RegionOutput) EvalRequestRecordView(v ViewSpec, mode RequestRecordMode, spec RequestRecordEvalSpec) (RequestRecordViewFacts, bool) {
	if spec.Plan == nil {
		return RequestRecordViewFacts{}, false
	}
	data, mask, tags, _, ok := o.resolveView(v)
	if !ok || len(data) < 14 {
		return RequestRecordViewFacts{}, false
	}
	var fields [40]RecordHTTPLine
	var members [12]RecordHTTPMember
	facts, capFacts := spec.Plan.ReadCapture(data, mode, fields[:], members[:])
	out := RequestRecordViewFacts{
		Facts:        facts,
		Capture:      capFacts,
		ViewLen:      len(data),
		HasLF:        mask[0]&(1<<'\n') != 0,
		HasEscapedLF: tags&ViewJSONTagEscapedLF != 0,
	}
	if mode == RequestLine {
		if facts.TargetStart >= 0 && facts.TargetStart < len(data) && data[facts.TargetStart] == '/' {
			out.TargetStartsRoot = true
		}
		if facts.Version < 0 {
			out.ValidVersion = true
		} else if facts.Version < facts.LineEnd && facts.LineEnd <= len(data) {
			ver := data[facts.Version:facts.LineEnd]
			if eqFoldASCIIBytes(ver, "http/0.9") {
				out.IsHTTP09 = true
			} else if eqFoldASCIIBytes(ver, "http/1.0") || eqFoldASCIIBytes(ver, "http/1.1") ||
				eqFoldASCIIBytes(ver, "http/2") || eqFoldASCIIBytes(ver, "http/2.0") || eqFoldASCIIBytes(ver, "http/3") {
				out.ValidVersion = true
			}
		}
	}
	var firstCL int64
	haveCL := false
	if facts.Headers >= 0 && facts.Lines >= facts.Headers && facts.Lines <= len(fields) {
		hdrs := fields[facts.Headers:facts.Lines]
		out.HeaderCount = len(hdrs)
		h2 := mode == RequestPseudo
		for i := range hdrs {
			h := &hdrs[i]
			if h.Empty() {
				continue
			}
			if h.Continuation && h.FoldContent {
				out.HasObsFold = true
			}
			if h2 && h.Delimiter == h.Start && h.PseudoStart > 0 && h.PseudoExact {
				end := h.ValueEnd
				if end < h.PseudoStart {
					end = h.PseudoStart
				}
				if end <= len(data) {
					val := data[h.PseudoStart:end]
					switch spec.Plan.PseudoName(h.PseudoID) {
					case "method":
						if spec.MethodWords != nil {
							out.PseudoMethodOK = spec.MethodWords.Classify(val) != 0
						}
					case "path":
						out.PseudoPathRoot = len(val) > 0 && val[0] == '/'
					}
				}
				continue
			}
			if h.NameStart == h.Start && h.NameEnd == h.Delimiter && h.ValueStart >= 0 && h.ValueEnd >= h.ValueStart && h.ValueEnd <= len(data) {
				name := data[h.NameStart:h.NameEnd]
				val := data[h.ValueStart:h.ValueEnd]
				if h2 && spec.ForbiddenH2Roles != nil && spec.ForbiddenH2Roles.Classify(name) != 0 {
					out.PseudoForbiddenHdr = true
				}
				if spec.ClassifiedHdrs != nil {
					if bits := spec.ClassifiedHdrs.Classify(name); bits != 0 {
						if out.ClassifiedHdrBits&bits != 0 {
							out.DupClassifiedHdrBits |= bits
						}
						out.ClassifiedHdrBits |= bits
					}
				}
				switch h.Role {
				case spec.HostRole:
					if len(val) >= 3 && bytes.IndexByte(val, ' ') < 0 {
						out.HasValidHost = true
					}
				case spec.ContentTypeRole:
					out.MediaClass |= h.ValueClass & spec.MediaClassMask
				case spec.ContentLengthRole:
					out.HasContentLength = true
					if cl, neg, okCL := parseStrictNonNegInt(val); okCL {
						if neg {
							out.HasNegativeCL = true
						} else if haveCL && cl != firstCL {
							out.HasDupCLConflict = true
						} else {
							haveCL = true
							firstCL = cl
						}
					}
				case spec.TransferEncRole:
					if h.ValueClass&spec.ChunkedClass != 0 || containsFoldASCIIBytes(val, "chunked") {
						out.HasChunkedTE = true
					}
				case spec.DepthRole:
					if eqFoldASCIIBytes(val, "infinity") {
						out.HasDepthInfinity = true
					}
				case spec.DestinationRole:
					if spec.SensitiveDestMask != nil {
						if lo, hi := spec.SensitiveDestMask.Matches(val); (lo | hi) != 0 {
							out.HasSensitiveDest = true
						}
					}
					if spec.DestExtMask != nil && len(val) >= 4 {
						path := val
						if q := bytes.IndexAny(path, "?#"); q >= 0 {
							path = path[:q]
						}
						if lo, _ := spec.DestExtMask.Terminal(path); lo != 0 {
							out.HasDestScriptExt = true
						}
					}
				}
			}
		}
	}
	if spec.QueryKVSpec != nil && facts.Query >= 0 && facts.TargetStart >= 0 && facts.TargetEnd > facts.TargetStart && facts.TargetEnd <= len(data) {
		qStart := facts.TargetStart + facts.Query + 1
		if qStart > facts.TargetStart && qStart < facts.TargetEnd {
			kv := evalKVListBytes(data[qStart:facts.TargetEnd], spec.QueryKVSpec, o.delivery)
			out.QueryKVRuleHits = kv.RuleHits
			out.QueryKVAnomaly = kv.HasMixedSubscript || kv.HasNormalizedKeyCollision || kv.HasNestedSepInValue
		}
	}
	if facts.Separated && facts.BodyStart > 0 && facts.BodyStart < len(data) {
		body := data[facts.BodyStart:]
		if spec.BodyJSONSpec != nil {
			bt := trimASCIISpace(body)
			if len(bt) >= 4 && (bt[0] == '{' || bt[0] == '[') {
				if jf, okJ := evalJSONStructureBytes(bt, spec.BodyJSONSpec, o.delivery); okJ {
					out.BodyJSONRuleHits = jf.RuleHits
					out.BodyJSONDupDiff = jf.DupValClassDiffRoleMask
				}
			}
		}
		if spec.QueryKVSpec != nil && out.QueryKVRuleHits == 0 && !out.QueryKVAnomaly && bytes.IndexByte(body, '=') > 0 && bytes.IndexByte(body, '\n') < 0 {
			kv := evalKVListBytes(trimASCIISpace(body), spec.QueryKVSpec, o.delivery)
			out.QueryKVRuleHits = kv.RuleHits
			out.QueryKVAnomaly = kv.HasMixedSubscript || kv.HasNormalizedKeyCollision || kv.HasNestedSepInValue
		}
		if spec.DestExtMask != nil {
			if idx := indexFoldASCIIBytes(body, "filename="); idx >= 0 {
				rest := body[idx+9:]
				if len(rest) > 0 && (rest[0] == '"' || rest[0] == '\'') {
					q := rest[0]
					if end := bytes.IndexByte(rest[1:], q); end > 0 && end <= 256 {
						fn := rest[1 : 1+end]
						if lo, hi := spec.DestExtMask.Matches(fn); (lo | hi) != 0 {
							out.HasMultipartUpload = true
						}
					}
				}
			}
		}
		if spec.MethodWords != nil {
			bt := trimASCIISpace(body)
			if sp := bytes.IndexByte(bt, ' '); sp >= 3 && sp <= 10 && spec.MethodWords.Classify(bt[:sp]) != 0 {
				if hasHTTPVersionToken(bt[sp:]) {
					out.HasSecondReqLine = true
				}
			}
		}
	}
	return out, true
}

// ScalarViewSpec configures a generic multi-layer peel & compiled dictionary
// scan over a RegionOutput without exposing input bytes or domain policy.
type ScalarViewSpec struct {
	MaxBytes          int
	AllowPercentPeel  int // 0..3 bounded percent-decode layers
	AllowPlusSpace    bool
	AllowHexEscape    bool
	AllowBase64Peel   bool
	AllowPaddedTail   bool
	StripNUL          bool
	Percent           *PercentPlan
	Escape            *EscapePlan
	Fold              *FoldPlan
	Literals          *LiteralMask
	PeeledLiterals    *LiteralMask
	Prefixes          *ASCIIClassifier
	Terminals         *LiteralMask
	BoolWords         *ASCIIClassifier // optional boolean keyword classifier for peeled numeric relations
	StripLeadingSlash bool
	SkipBaseLiterals  bool
}

// ScalarViewFacts reports compiled dictionary hits discovered on raw or peeled views.
type ScalarViewFacts struct {
	ViewLen              int
	PeeledLayers         uint8
	Base64Decoded        bool
	PaddedTail           bool
	HasNUL               bool
	HasCRLFHeader        bool
	HasPeeledNumRelation bool
	HasPeeledBracedArith bool
	LiteralHitsLo        uint64
	LiteralHitsHi        uint64
	PrefixHits           uint64
	TerminalHits         uint64
	ViewMask             [4]uint64
}

func evalScalarSliceMasked(out *ScalarViewFacts, spec *ScalarViewSpec, b []byte, mask *[4]uint64, layer uint8, allowPeeled bool) {
	if len(b) == 0 {
		return
	}
	if spec.Literals != nil {
		var lo, hi uint64
		if mask != nil {
			lo, hi = spec.Literals.MatchesMasked(b, mask)
		} else {
			lo, hi = spec.Literals.Matches(b)
		}
		if (lo | hi) != 0 {
			out.LiteralHitsLo |= lo
			out.LiteralHitsHi |= hi
			if layer > out.PeeledLayers {
				out.PeeledLayers = layer
			}
		}
	}
	if allowPeeled && spec.PeeledLiterals != nil {
		var lo, hi uint64
		if mask != nil {
			lo, hi = spec.PeeledLiterals.MatchesMasked(b, mask)
		} else {
			lo, hi = spec.PeeledLiterals.Matches(b)
		}
		if (lo | hi) != 0 {
			out.LiteralHitsLo |= lo
			out.LiteralHitsHi |= hi
			if layer > out.PeeledLayers {
				out.PeeledLayers = layer
			}
		}
	}
	if spec.Prefixes != nil {
		if bits, _ := spec.Prefixes.PrefixClasses(b); bits != 0 {
			out.PrefixHits |= bits
			if layer > out.PeeledLayers {
				out.PeeledLayers = layer
			}
		}
	}
	if spec.Terminals != nil && len(b) >= 3 && (mask == nil || mask[0]&(uint64(1)<<'.') != 0) {
		if lo, _ := spec.Terminals.Terminal(b[1:]); lo != 0 {
			out.TerminalHits |= lo
			if layer > out.PeeledLayers {
				out.PeeledLayers = layer
			}
		}
	}
}

func evalScalarSlice(out *ScalarViewFacts, spec *ScalarViewSpec, b []byte, layer uint8, allowPeeled bool) {
	evalScalarSliceMasked(out, spec, b, nil, layer, allowPeeled)
}

// EvalScalarView runs bounded transport peeling + compiled dictionary matching
// inside ragel on demand (intended exclusively for cold candidate fields).
func (o RegionOutput) EvalScalarView(v ViewSpec, spec ScalarViewSpec) (ScalarViewFacts, bool) {
	data, mask, _, _, ok := o.resolveView(v)
	if !ok || len(data) == 0 {
		return ScalarViewFacts{}, false
	}
	d := o.delivery
	if d == nil {
		return ScalarViewFacts{}, false
	}
	if d.views == nil {
		d.views = new(regionViewCache)
	}
	cache := d.views
	limit := spec.MaxBytes
	if limit <= 0 || limit > 24576 {
		limit = 24576
	}
	var out ScalarViewFacts
	out.ViewLen = len(data)
	out.ViewMask = mask
	out.HasNUL = mask[0]&1 != 0

	cur := data
	if len(cur) > limit {
		if spec.AllowPaddedTail {
			// Inspect bounded head + tail for oversized padded fields.
			evalScalarSlice(&out, &spec, cur[:min(4096, len(cur))], 0, false)
			tail := cur[max(0, len(cur)-4096):]
			evalScalarSlice(&out, &spec, tail, 0, false)
			if spec.Percent != nil && bytes.IndexByte(tail, '%') >= 0 {
				if dec, ok := spec.Percent.Decode(cache.scalarBuf1[:0], tail, nil); ok && len(dec) < len(tail) {
					out.PaddedTail = true
					evalScalarSlice(&out, &spec, dec, 1, true)
				}
			}
			return out, true
		}
		cur = cur[:limit]
	}

	var maskPtr *[4]uint64
	if (mask[0] | mask[1] | mask[2] | mask[3]) != 0 {
		maskPtr = &mask
	}
	if !spec.SkipBaseLiterals {
		evalScalarSliceMasked(&out, &spec, cur, maskPtr, 0, false)
	}

	// Optional Unicode/compatibility folding for high-byte or control-separated scalars.
	if spec.Fold != nil && len(cur) <= len(cache.foldBuf) &&
		(mask[2]|mask[3] != 0 || mask[0]&(1<<'\r'|1<<'\b') != 0) {
		fr := spec.Fold.Apply(cache.foldBuf[:], cur, nil)
		if fr.Status == 0 && fr.Bytes > 0 {
			evalScalarSlice(&out, &spec, cache.foldBuf[:fr.Bytes], 1, true)
		}
	}

	// Optional NUL stripping for NUL-split obfuscation payloads.
	if spec.StripNUL && bytes.IndexByte(cur, 0) >= 0 && len(cur) <= len(cache.scalarBuf1) {
		cn := 0
		for _, c := range cur {
			if c != 0 {
				cache.scalarBuf1[cn] = c
				cn++
			}
		}
		if cn >= 4 && cn < len(cur) {
			evalScalarSlice(&out, &spec, cache.scalarBuf1[:cn], 1, true)
		}
	}

	// Optional padded identifier prefix skip (`aaaa...;payload`).
	if spec.AllowPaddedTail && len(cur) >= 256 {
		i := 0
		for i < len(cur) && (isAlphaASCII(cur[i]) || (cur[i] >= '0' && cur[i] <= '9') || cur[i] == '_' || cur[i] == '-') {
			i++
		}
		if i >= 64 && i < len(cur)-2 {
			tail := cur[i:]
			if len(tail) <= len(cache.scalarBuf1) {
				out.PaddedTail = true
				if spec.SkipBaseLiterals {
					if spec.PeeledLiterals != nil {
						if lo, hi := spec.PeeledLiterals.Matches(tail); (lo | hi) != 0 {
							out.LiteralHitsLo |= lo
							out.LiteralHitsHi |= hi
							if out.PeeledLayers < 1 {
								out.PeeledLayers = 1
							}
						}
					}
					if spec.Prefixes != nil {
						if bits, _ := spec.Prefixes.PrefixClasses(tail); bits != 0 {
							out.PrefixHits |= bits
							if out.PeeledLayers < 1 {
								out.PeeledLayers = 1
							}
						}
					}
					if spec.Terminals != nil && len(tail) >= 3 {
						if lo, _ := spec.Terminals.Terminal(tail[1:]); lo != 0 {
							out.TerminalHits |= lo
							if out.PeeledLayers < 1 {
								out.PeeledLayers = 1
							}
						}
					}
				} else {
					evalScalarSlice(&out, &spec, tail, 1, true)
				}
				if spec.Percent != nil && bytes.IndexByte(tail, '%') >= 0 {
					if dec, ok := spec.Percent.Decode(cache.scalarBuf1[:0], tail, nil); ok && len(dec) < len(tail) {
						evalScalarSlice(&out, &spec, dec, 1, true)
					}
				}
			}
		}
	}

	tryB64Input := func(in []byte, baseLayer uint8, allowSlashStrip bool) {
		tryTok := func(tok []byte) {
			if len(tok) < 8 || len(tok) > len(cache.b64Buf) {
				return
			}
			// Base64 symbols A(0), B(1), E..H(4..7) always produce first byte <0x20
			// (excluding \t\r\n), which isPrintableTextSlice rejects immediately.
			c0 := tok[0]
			if c0 == 'A' || c0 == 'B' || (c0 >= 'E' && c0 <= 'H') {
				return
			}
			if bn := decodeCleanB64Prefix(tok, cache.b64Buf[:]); bn >= 6 {
				dec1 := cache.b64Buf[:bn]
				if !isPrintableTextSlice(dec1) {
					return
				}
				out.Base64Decoded = true
				evalScalarSlice(&out, &spec, dec1, baseLayer+1, true)
				evalPeeledSimpleForms(&out, &spec, dec1)
				if bn >= 8 && bn <= len(cache.foldBuf) {
					if bn2 := decodeCleanB64Prefix(dec1, cache.foldBuf[:]); bn2 >= 6 {
						dec2 := cache.foldBuf[:bn2]
						if isPrintableTextSlice(dec2) {
							evalScalarSlice(&out, &spec, dec2, baseLayer+2, true)
							evalPeeledSimpleForms(&out, &spec, dec2)
						}
					}
				}
			}
		}
		b64In := in
		if allowSlashStrip && spec.StripLeadingSlash && len(b64In) > 8 && b64In[0] == '/' {
			b64In = b64In[1:]
		}
		const nonTok0 = (1 << ' ') | (1 << '\t') | (1 << '\r') | (1 << '\n') | (1 << '<') | (1 << '>') | (1 << '&') | (1 << ';') | (1 << '"') | (1 << '\'')
		const nonTok1 = (1 << ('{' - 64)) | (1 << ('}' - 64))
		hasNonTok := false
		if baseLayer == 0 && maskPtr != nil {
			hasNonTok = (mask[0]&nonTok0)|(mask[1]&nonTok1) != 0
		} else {
			hasNonTok = bytes.ContainsAny(b64In, " \t\r\n<>&;\"'{}")
		}
		if !hasNonTok {
			tryTok(b64In)
		} else if (baseLayer != 0 || maskPtr == nil || mask[0]&(1<<'"') != 0) && bytes.IndexByte(b64In, '"') >= 0 {
			for q := 0; q < len(b64In); {
				s1 := bytes.IndexByte(b64In[q:], '"')
				if s1 < 0 {
					break
				}
				start := q + s1 + 1
				s2 := bytes.IndexByte(b64In[start:], '"')
				if s2 < 0 {
					break
				}
				tok := b64In[start : start+s2]
				if len(tok) >= 12 && len(tok) <= 512 {
					tryTok(tok)
				}
				q = start + s2 + 1
			}
		}
	}

	// Bounded multi-layer percent peeling (1..4 layers).
	if spec.AllowPercentPeel > 0 && spec.Percent != nil && bytes.IndexByte(cur, '%') >= 0 && len(cur) <= len(cache.scalarBuf1) {
		src := cur
		for layer := 1; layer <= spec.AllowPercentPeel && layer <= 4; layer++ {
			dst := cache.scalarBuf1[:0]
			if layer&1 == 0 {
				dst = cache.scalarBuf2[:0]
			}
			dec, ok := spec.Percent.Decode(dst, src, nil)
			if !ok || len(dec) >= len(src) {
				break
			}
			evalScalarSlice(&out, &spec, dec, uint8(layer), layer >= 2)
			if layer >= 2 {
				evalPeeledSimpleForms(&out, &spec, dec)
			}
			if spec.AllowBase64Peel && len(dec) >= 8 && len(dec) <= 6144 {
				tryB64Input(dec, uint8(layer), false)
			}
			if spec.Fold != nil && len(dec) <= len(cache.foldBuf) {
				hasHigh := false
				for _, c := range dec {
					if c >= 0x80 || c == '\r' || c == '\b' {
						hasHigh = true
						break
					}
				}
				if hasHigh {
					fr := spec.Fold.Apply(cache.foldBuf[:], dec, nil)
					if fr.Status == 0 && fr.Bytes > 0 {
						evalScalarSlice(&out, &spec, cache.foldBuf[:fr.Bytes], uint8(layer), true)
					}
				}
			}
			if bytes.IndexByte(dec, '%') < 0 {
				break
			}
			src = dec
		}
	}

	// Bounded hex/unicode escape decoding (`\xNN`, `\uNNNN`).
	if spec.AllowHexEscape && spec.Escape != nil && bytes.IndexByte(cur, '\\') >= 0 && len(cur) <= len(cache.scalarBuf1) {
		if dec, _, ok := spec.Escape.Decode(cache.scalarBuf1[:0], cur, nil); ok && len(dec) < len(cur) {
			evalScalarSlice(&out, &spec, dec, 1, true)
		}
	}

	// Bounded Base64 peel on pure Base64 tokens, path segments, or quoted Base64 tokens (up to 2 layers).
	if spec.AllowBase64Peel && len(cur) >= 8 && len(cur) <= 6144 {
		tryB64Input(cur, 0, true)
	}

	return out, true
}

func isPrintableTextSlice(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	printable := 0
	for _, c := range b {
		if (c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\r' || c == '\n' {
			printable++
		} else if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return printable*100 >= len(b)*85
}

func evalPeeledSimpleForms(out *ScalarViewFacts, spec *ScalarViewSpec, b []byte) {
	if !out.HasPeeledNumRelation && spec.BoolWords != nil && len(b) >= 7 && len(b) <= 512 {
		s := trimASCIISpace(b)
		for i := 0; i < len(s); i++ {
			if !isAlphaASCII(s[i]) || (i > 0 && isAlphaASCII(s[i-1])) {
				continue
			}
			j := i
			for j < len(s) && isAlphaASCII(s[j]) {
				j++
			}
			if j-i < 2 || j-i > 3 || spec.BoolWords.Classify(s[i:j]) == 0 {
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
			k := j
			for k < len(s) && (s[k] == ' ' || s[k] == '\t' || s[k] == '(') {
				k++
			}
			n1 := k
			for k < len(s) && s[k] >= '0' && s[k] <= '9' {
				k++
			}
			if k == n1 {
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
			k++
			if k < len(s) && (s[k] == '=' || s[k] == '>') {
				k++
			}
			for k < len(s) && (s[k] == ' ' || s[k] == '\t') {
				k++
			}
			n2 := k
			for k < len(s) && s[k] >= '0' && s[k] <= '9' {
				k++
			}
			if k > n2 {
				out.HasPeeledNumRelation = true
				break
			}
			i = j
		}
	}
	if !out.HasPeeledBracedArith && len(b) >= 7 && len(b) <= 256 {
		if open := bytes.Index(b, []byte("{{")); open >= 0 {
			if closeIdx := bytes.Index(b[open+2:], []byte("}}")); closeIdx >= 3 {
				inner := trimASCIISpace(b[open+2 : open+2+closeIdx])
				i := 0
				for i < len(inner) && inner[i] >= '0' && inner[i] <= '9' {
					i++
				}
				if i > 0 && i < len(inner) {
					for i < len(inner) && inner[i] == ' ' {
						i++
					}
					if i < len(inner) && (inner[i] == '*' || inner[i] == '+' || inner[i] == '-' || inner[i] == '/') {
						i++
						for i < len(inner) && inner[i] == ' ' {
							i++
						}
						d2 := i
						for i < len(inner) && inner[i] >= '0' && inner[i] <= '9' {
							i++
						}
						if i > d2 && i == len(inner) {
							out.HasPeeledBracedArith = true
						}
					}
				}
			}
		}
	}
}

func hasCRLFHeaderLine(b []byte) bool {
	idx := bytes.IndexAny(b, "\r\n")
	if idx < 0 || idx+4 >= len(b) {
		return false
	}
	rest := b[idx+1:]
	for len(rest) > 0 && (rest[0] == '\r' || rest[0] == '\n') {
		rest = rest[1:]
	}
	colon := bytes.IndexByte(rest, ':')
	if colon < 2 || colon > 48 {
		return false
	}
	for _, c := range rest[:colon] {
		if !(isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}
