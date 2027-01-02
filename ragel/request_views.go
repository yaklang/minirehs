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

// EvalOn runs RequestRecordPlan.ReadCapture over the selected view (cold <1% gated evaluator).
func (spec RequestRecordEvalSpec) EvalOn(o RegionOutput, v ViewSpec, mode RequestRecordMode) (RequestRecordViewFacts, bool) {
	if spec.Plan == nil {
		return RequestRecordViewFacts{}, false
	}
	data, mask, tags, _, ok := o.resolveView(v)
	if !ok || len(data) < 14 {
		return RequestRecordViewFacts{}, false
	}
	return spec.evalBytes(data, mask, tags&ViewJSONTagEscapedLF != 0, mode, o.delivery)
}

// EvalBytes runs RequestRecordPlan.ReadCapture over raw bytes using stack-allocated
// scratch with zero heap allocations.
func (spec RequestRecordEvalSpec) EvalBytes(data []byte, mask [4]uint64, escapedLF bool, mode RequestRecordMode) (RequestRecordViewFacts, bool) {
	if spec.Plan == nil || len(data) < 14 {
		return RequestRecordViewFacts{}, false
	}
	return spec.evalBytes(data, mask, escapedLF, mode, nil)
}

func (spec RequestRecordEvalSpec) evalBytes(data []byte, mask [4]uint64, escapedLF bool, mode RequestRecordMode, delivery *regionDelivery) (RequestRecordViewFacts, bool) {
	var fields [40]RecordHTTPLine
	var members [12]RecordHTTPMember
	facts, capFacts := spec.Plan.ReadCapture(data, mode, fields[:], members[:])
	out := RequestRecordViewFacts{
		Facts:        facts,
		Capture:      capFacts,
		ViewLen:      len(data),
		HasLF:        mask[0]&(1<<'\n') != 0,
		HasEscapedLF: escapedLF,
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
			kv := evalKVListBytes(data[qStart:facts.TargetEnd], spec.QueryKVSpec, delivery)
			out.QueryKVRuleHits = kv.RuleHits
			out.QueryKVAnomaly = kv.HasMixedSubscript || kv.HasNormalizedKeyCollision || kv.HasNestedSepInValue
		}
	}
	if facts.Separated && facts.BodyStart > 0 && facts.BodyStart < len(data) {
		body := data[facts.BodyStart:]
		if spec.BodyJSONSpec != nil {
			bt := trimASCIISpace(body)
			if len(bt) >= 4 && (bt[0] == '{' || bt[0] == '[') {
				var jf JSONStructureFacts
				var okJ bool
				if delivery != nil {
					var sc JSONStructureScratch
					jf, okJ = evalJSONStructureBytes(bt, spec.BodyJSONSpec, delivery, nil, &sc)
				} else {
					jf, okJ = EvalJSONStructureBytes(bt, spec.BodyJSONSpec)
				}
				if okJ {
					out.BodyJSONRuleHits = jf.RuleHits
					out.BodyJSONDupDiff = jf.DupValClassDiffRoleMask
				}
			}
		}
		if spec.QueryKVSpec != nil && out.QueryKVRuleHits == 0 && !out.QueryKVAnomaly && bytes.IndexByte(body, '=') > 0 && bytes.IndexByte(body, '\n') < 0 {
			kv := evalKVListBytes(trimASCIISpace(body), spec.QueryKVSpec, delivery)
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

func hasHTTPVersionToken(b []byte) bool {
	for i := 0; i+7 <= len(b); i++ {
		if b[i] == ' ' && hasPrefixFoldASCII(b[i+1:], "http/") && (b[i+6] == '1' || b[i+6] == '2') {
			return true
		}
	}
	return false
}
