package ragel

import "bytes"

// KVPairRule declares a caller-defined invariant evaluated over parsed k=v pairs.
// Minirehs sets bit (1 << OutBit) in KVListFacts.RuleHits whenever a pair matches.
type KVPairRule struct {
	KeyRole              uint64 // required key role bits (0 = any key)
	ValClassA            uint64 // required ValClassifier bits on entry (or first of duplicate pair)
	ValClassB            uint64 // when non-zero, requires duplicate same-key entry with ValClassB (symmetric)
	RequireAfterSemi     bool   // require ';' separator and non-first entry
	RequireBracketOrSemi bool   // require bracket subscript (e.g. k[]) or ';' / ',' separator
	MinNumericRatio      uint32 // when non-zero, require duplicate numeric values differing by >= MinNumericRatio x
	RequireDistinctVals  bool   // require duplicate values not equal (case-insensitive)
	OutBit               uint8  // output bit 0..63
}

// KVListSpec configures generic key=value list parsing (`&`, `;`, `,`, percent-escaped).
type KVListSpec struct {
	MaxBytes      int
	KeyVocab      *TextVocabulary
	KeyRoleByID   []uint64
	ValClassifier *ASCIIClassifier
	Percent       *PercentPlan
	Rules         []KVPairRule
	IsOuterList   bool
}

// KVListFacts reports generic structural properties of a key=value assignment list.
type KVListFacts struct {
	Count                     uint16
	HasAmp                    bool
	HasSemi                   bool
	HasComma                  bool
	HasDuplicateKey           bool
	HasMixedSubscript         bool // same base key mixes `k[name]` and `k[]`
	HasNormalizedKeyCollision bool // e.g. `k.` / `k ` / `k[` colliding with `k_` / `k`
	HasNestedSepInValue       bool // percent-decoded value repeats `&sameKey=`
	HasDupIntDiff             bool
	HasNegInt                 bool
	FromEscaped               bool
	DupRoleMask               uint64
	DupIntDiffRoleMask        uint64
	NegIntRoleMask            uint64
	RuleHits                  uint64
}

// EvalOn parses a delimited key=value list (`&`, `;`, `,`, or percent-escaped
// separators) and evaluates caller-declared KVPairRules with zero heap allocations (cold <1% gated evaluator).
func (spec *KVListSpec) EvalOn(o RegionOutput, v ViewSpec) (KVListFacts, bool) {
	if spec == nil {
		return KVListFacts{}, false
	}
	maxB := spec.MaxBytes
	if maxB <= 0 {
		maxB = 4096
	}
	raw, _, _, _, ok := o.resolveView(v)
	if !ok || len(raw) < 5 || len(raw) > maxB {
		return KVListFacts{}, false
	}
	return evalKVListBytes(raw, spec, o.delivery), true
}

func evalKVListBytes(raw []byte, spec *KVListSpec, d *regionDelivery) KVListFacts {
	if spec == nil || len(raw) < 5 {
		return KVListFacts{}
	}
	s := trimASCIISpace(raw)
	if len(s) < 5 || hasPrefixFoldASCII(s, "http://") || hasPrefixFoldASCII(s, "https://") || hasPrefixFoldASCII(s, "data:") {
		return KVListFacts{}
	}
	if bytes.IndexByte(s, '\n') >= 0 || bytes.IndexByte(s, '\r') >= 0 || bytes.IndexByte(s, '<') >= 0 {
		return KVListFacts{}
	}
	var out KVListFacts
	if !spec.IsOuterList && len(s) > 1 && s[0] == '?' && s[1] != '?' {
		s = s[1:]
	}
	keyRole := func(k []byte) uint64 {
		if spec.KeyVocab == nil || len(k) == 0 || len(k) > 64 {
			return 0
		}
		if br := bytes.IndexByte(k, '['); br > 0 {
			k = k[:br]
		}
		id := spec.KeyVocab.Exact(k)
		if id == 0 || int(id) >= len(spec.KeyRoleByID) {
			return 0
		}
		return spec.KeyRoleByID[id]
	}
	valClass := func(val []byte) uint64 {
		if spec.ValClassifier == nil || len(val) == 0 || len(val) > 64 {
			return 0
		}
		return spec.ValClassifier.Classify(val)
	}
	evalPairRules := func(role uint64, va, vb []byte, ca, cb uint64, bracketOrSep bool) {
		for _, r := range spec.Rules {
			minRatio := uint64(r.MinNumericRatio)
			if r.ValClassB == 0 && minRatio == 0 && !r.RequireDistinctVals {
				continue
			}
			if r.RequireBracketOrSemi && !bracketOrSep {
				continue
			}
			if r.KeyRole != 0 && role&r.KeyRole == 0 {
				continue
			}
			if minRatio > 0 {
				fa, okA := parsePosDec100(va)
				fb, okB := parsePosDec100(vb)
				mr := int64(minRatio)
				if okA && okB && fa > 0 && fb > 0 && (fa/fb >= mr || fb/fa >= mr) {
					out.RuleHits |= 1 << r.OutBit
				}
				continue
			}
			if r.RequireDistinctVals {
				if !eqFoldASCIISlices(va, vb) && (r.ValClassA == 0 || ca&r.ValClassA != 0 || cb&r.ValClassA != 0) {
					out.RuleHits |= 1 << r.OutBit
				}
				continue
			}
			if (ca&r.ValClassA != 0 && cb&r.ValClassB != 0) || (cb&r.ValClassA != 0 && ca&r.ValClassB != 0) {
				out.RuleHits |= 1 << r.OutBit
			}
		}
	}

	out.HasAmp = bytes.IndexByte(s, '&') >= 0
	out.HasSemi = bytes.IndexByte(s, ';') >= 0
	out.HasComma = bytes.IndexByte(s, ',') >= 0

	// 1. Single `k=v1,v2` comma-joined duplicate value check
	if !out.HasAmp && !out.HasSemi && bytes.IndexByte(s, '=') > 0 {
		k1, v1, _ := bytes.Cut(s, []byte("="))
		if spec.Percent != nil && len(v1) <= 512 && (bytes.IndexByte(v1, '%') >= 0 || bytes.IndexByte(v1, '+') >= 0) {
			var vb [512]byte
			if dec, okD := spec.Percent.Decode(vb[:0], v1, nil); okD {
				v1 = dec
			}
		}
		if cidx := bytes.IndexByte(v1, ','); cidx > 0 && bytes.IndexByte(v1[cidx+1:], ',') < 0 {
			va, vb := v1[:cidx], v1[cidx+1:]
			if r := keyRole(k1); r != 0 {
				evalPairRules(r, va, vb, valClass(va), valClass(vb), true)
			}
		}
	}

	// 2. Percent-escaped embedded `&sameKey=` separator check (up to 3 layers)
	if !out.HasAmp && spec.Percent != nil && len(s) <= 1024 && hasPctEncodedAmp(s) {
		var u1b, u2b, u3b [1024]byte
		if u1, ok1 := spec.Percent.Decode(u1b[:0], s, nil); ok1 && len(u1) < len(s) {
			u2 := u1
			if bytes.IndexByte(u1, '%') >= 0 {
				if d2, ok2 := spec.Percent.Decode(u2b[:0], u1, nil); ok2 && len(d2) < len(u1) {
					u2 = d2
				}
			}
			u3 := u2
			if bytes.IndexByte(u2, '%') >= 0 {
				if d3, ok3 := spec.Percent.Decode(u3b[:0], u2, nil); ok3 && len(d3) < len(u2) {
					u3 = d3
				}
			}
			for _, cand := range [3][]byte{u1, u2, u3} {
				if bytes.IndexByte(cand, '&') >= 0 && bytes.IndexByte(cand, '=') >= 0 {
					s0, rest, has := bytes.Cut(cand, []byte("&"))
					if has && bytes.IndexByte(rest, '&') < 0 {
						k0, v0, ok0 := bytes.Cut(s0, []byte("="))
						k1, v1, ok1 := bytes.Cut(rest, []byte("="))
						if ok0 && ok1 && len(k0) > 0 && eqFoldASCIISlices(k0, k1) && !bytes.Equal(v0, v1) {
							out.HasNestedSepInValue = true
							out.FromEscaped = true
							return out
						}
					}
				}
			}
		}
	}

	if !out.HasAmp && !out.HasSemi {
		return out
	}

	type kvSlot struct {
		key      []byte
		baseKey  []byte
		val      []byte
		role     uint64
		vc       uint64
		intVal   int64
		hasInt   bool
		subStyle uint8 // 0=scalar, 1=append([]), 2=numeric([0-9]), 3=named([name])
	}
	var slots [32]kvSlot
	nSlots := 0
	var decBuf [4096]byte
	decUsed := 0
	rem := s
	for len(rem) > 0 && nSlots < len(slots) {
		sep := bytes.IndexAny(rem, "&;")
		var seg []byte
		if sep < 0 {
			seg, rem = rem, nil
		} else {
			seg, rem = rem[:sep], rem[sep+1:]
		}
		k, val, okEq := bytes.Cut(seg, []byte("="))
		if !okEq || len(k) == 0 {
			continue
		}
		if spec.Percent != nil && (bytes.IndexByte(k, '%') >= 0 || bytes.IndexByte(k, '+') >= 0) && decUsed+len(k) <= len(decBuf) {
			if dk, okD := spec.Percent.Decode(decBuf[decUsed:decUsed], k, nil); okD {
				k = dk
				decUsed += len(dk)
			}
		}
		if spec.Percent != nil && (bytes.IndexByte(val, '%') >= 0 || bytes.IndexByte(val, '+') >= 0) && decUsed+len(val) <= len(decBuf) {
			if dv, okD := spec.Percent.Decode(decBuf[decUsed:decUsed], val, nil); okD {
				val = dv
				decUsed += len(dv)
			}
		}
		baseK := k
		var subStyle uint8
		if br := bytes.IndexByte(k, '['); br > 0 && k[len(k)-1] == ']' {
			baseK = k[:br]
			sub := k[br+1 : len(k)-1]
			if len(sub) == 0 {
				subStyle = 1
			} else {
				allDig := true
				for _, c := range sub {
					if c < '0' || c > '9' {
						allDig = false
						break
					}
				}
				if allDig {
					subStyle = 2
				} else {
					subStyle = 3
				}
			}
		}
		if bytes.IndexByte(val, '&') >= 0 && bytes.IndexByte(val, '=') >= 0 {
			_, afterAmp, _ := bytes.Cut(val, []byte("&"))
			if ik, _, okIK := bytes.Cut(afterAmp, []byte("=")); okIK && eqFoldASCIISlices(ik, baseK) {
				out.HasNestedSepInValue = true
				out.FromEscaped = true
			}
		}
		role := keyRole(baseK)
		vc := valClass(val)
		iv, neg, okInt := parseStrictNonNegInt(val)
		if okInt && neg {
			out.HasNegInt = true
			out.NegIntRoleMask |= role
		}
		// Single-entry rules
		for _, r := range spec.Rules {
			if r.ValClassB != 0 || r.MinNumericRatio != 0 || r.RequireDistinctVals {
				continue
			}
			if r.RequireAfterSemi && (!out.HasSemi || nSlots == 0) {
				continue
			}
			if (r.KeyRole == 0 || role&r.KeyRole != 0) && (r.ValClassA == 0 || vc&r.ValClassA != 0) {
				out.RuleHits |= 1 << r.OutBit
			}
		}
		for j := 0; j < nSlots; j++ {
			if eqFoldASCIISlices(slots[j].baseKey, baseK) {
				if eqFoldASCIISlices(slots[j].key, k) {
					out.HasDuplicateKey = true
					out.DupRoleMask |= role
					if okInt && slots[j].hasInt && slots[j].intVal != iv {
						out.HasDupIntDiff = true
						out.DupIntDiffRoleMask |= role
					}
					if role != 0 {
						evalPairRules(role, slots[j].val, val, slots[j].vc, vc, subStyle != 0 || out.HasSemi)
					}
				} else if (slots[j].subStyle == 1 && subStyle == 3) || (slots[j].subStyle == 3 && subStyle == 1) {
					out.HasMixedSubscript = true
				}
			} else if isNormalizedKeyCollision(slots[j].key, k) && !bytes.Equal(slots[j].val, val) {
				out.HasNormalizedKeyCollision = true
			}
		}
		slots[nSlots] = kvSlot{key: k, baseKey: baseK, val: val, role: role, vc: vc, intVal: iv, hasInt: okInt && !neg, subStyle: subStyle}
		nSlots++
	}
	out.Count = uint16(nSlots)
	return out
}

func isNormalizedKeyCollision(a, b []byte) bool {
	ta, tb := trimASCIISpace(a), trimASCIISpace(b)
	if len(ta) > 0 && len(ta) == len(tb) && eqFoldASCIISlices(ta, tb) && len(a) != len(b) {
		return true
	}
	if len(a) != len(b) || len(a) < 2 || len(a) > 32 {
		return false
	}
	diff := false
	for i := range a {
		ca, cb := asciiLowerLUT[a[i]], asciiLowerLUT[b[i]]
		if ca == cb {
			continue
		}
		na := ca == '.' || ca == ' ' || ca == '[' || ca == '_'
		nb := cb == '.' || cb == ' ' || cb == '[' || cb == '_'
		if na && nb {
			diff = true
			continue
		}
		return false
	}
	return diff
}

func parsePosDec100(v []byte) (int64, bool) {
	v = trimASCIISpace(v)
	if len(v) == 0 || len(v) > 16 {
		return 0, false
	}
	var whole, frac int64
	fracDigits := 0
	seenDot, seenDigit := false, false
	for _, c := range v {
		if c == '.' {
			if seenDot {
				return 0, false
			}
			seenDot = true
			continue
		}
		if c < '0' || c > '9' {
			return 0, false
		}
		seenDigit = true
		if !seenDot {
			whole = whole*10 + int64(c-'0')
		} else if fracDigits < 2 {
			frac = frac*10 + int64(c-'0')
			fracDigits++
		}
	}
	if !seenDigit {
		return 0, false
	}
	for fracDigits < 2 {
		frac *= 10
		fracDigits++
	}
	return whole*100 + frac, true
}

// DeclBlockSpec configures generic declaration/line-block parsing (`k: v`,
// `cmd arg1 arg2`, CSS `prop:val;...`, header lines).
type DeclBlockSpec struct {
	MaxBytes        int
	Delim           byte             // ':' for CSS/headers, ' ' for directive lines, 0 = auto ':'
	AllowEqFallback bool             // when Delim == ' ', also accept key=value lines
	SplitSemicolon  bool             // split on ';' in addition to line breaks
	KeyClassifier   *ASCIIClassifier // classifies declaration keys / directive names
	ValClassifier   *ASCIIClassifier // classifies declaration values
	ValMasks        [4]*LiteralMask  // optional substring masks evaluated over values
	LinePrefixClass *ASCIIClassifier // optional first-token classifier on line 1
	PairRules       []DeclPairRule
}

// DeclPairRule maps a (KeyClass, ValClass/ValMask, Separator) tuple to an output bit.
type DeclPairRule struct {
	KeyBits          uint64
	ValBits          uint64
	RejectValBits    uint64
	ValMaskIdx       int8 // -1 = unused, 0..3 = Spec.ValMasks[idx]
	ValMaskBits      uint64
	RequireStrongSep bool // require preceded by \r\n or U+2028/U+2029 (not bare \n or start)
	RequireAfterLine bool // require line index > 0
	OutBit           uint8
}

// DeclBlockFacts reports generic structural properties of a declaration/line block.
type DeclBlockFacts struct {
	EntryCount          uint16
	LineCount           uint16
	Line1HasColon       bool
	Line1HasEq          bool
	Line1StartsDashDash bool
	Line1PrefixBits     uint64
	HasCRLF             bool
	HasLF               bool
	HasUnicodeLineSep   bool
	KeyClassBits        uint64
	AfterBreakKeyBits   uint64
	AfterStrongKeyBits  uint64
	AfterStrongXPrefix  bool // `X-*:` header token immediately after \r\n or U+2028/U+2029
	DupConflictKeyBits  uint64
	MatchedPairBits     uint64
}

// EvalOn parses CSS/header/directive declaration blocks in one zero-alloc pass (cold <1% gated evaluator).
func (spec *DeclBlockSpec) EvalOn(o RegionOutput, v ViewSpec) (DeclBlockFacts, bool) {
	if spec == nil {
		return DeclBlockFacts{}, false
	}
	maxB := spec.MaxBytes
	if maxB <= 0 {
		maxB = 8192
	}
	raw, _, _, _, ok := o.resolveView(v)
	if !ok || len(raw) < 3 || len(raw) > maxB {
		return DeclBlockFacts{}, false
	}
	return evalDeclBlockBytes(raw, spec), true
}

func evalDeclBlockBytes(raw []byte, spec *DeclBlockSpec) DeclBlockFacts {
	var out DeclBlockFacts
	delim := spec.Delim
	if delim == 0 {
		delim = ':'
	}
	type seenKV struct {
		keyBits uint64
		val     []byte
	}
	var seen [16]seenKV
	nSeen := 0

	i, n := 0, len(raw)
	lineIdx := 0
	prevStrong := false
	for i < n {
		start := i
		strongAfter := false
		for i < n {
			c := raw[i]
			if c == '\r' && i+1 < n && raw[i+1] == '\n' {
				out.HasCRLF = true
				strongAfter = true
				break
			}
			if c == '\n' {
				out.HasLF = true
				break
			}
			if spec.SplitSemicolon && c == ';' {
				break
			}
			if i+2 < n && c == 0xe2 && raw[i+1] == 0x80 && (raw[i+2] == 0xa8 || raw[i+2] == 0xa9) {
				out.HasUnicodeLineSep = true
				strongAfter = true
				break
			}
			i++
		}
		seg := raw[start:i]
		// Advance past separator
		if i < n {
			if raw[i] == '\r' && i+1 < n && raw[i+1] == '\n' {
				i += 2
			} else if i+2 < n && raw[i] == 0xe2 && raw[i+1] == 0x80 && (raw[i+2] == 0xa8 || raw[i+2] == 0xa9) {
				i += 3
			} else {
				i++
			}
		}

		tseg := trimASCIISpace(seg)
		if lineIdx == 0 {
			out.Line1HasColon = bytes.IndexByte(tseg, ':') >= 0
			out.Line1HasEq = bytes.IndexByte(tseg, '=') >= 0
			out.Line1StartsDashDash = len(tseg) >= 2 && tseg[0] == '-' && tseg[1] == '-'
			if spec.LinePrefixClass != nil && len(tseg) > 0 {
				wEnd := 0
				for wEnd < len(tseg) && tseg[wEnd] != ' ' && tseg[wEnd] != '\t' && tseg[wEnd] != ':' && tseg[wEnd] != '=' && tseg[wEnd] != '/' {
					wEnd++
				}
				if wEnd > 0 && wEnd <= 32 {
					out.Line1PrefixBits = spec.LinePrefixClass.Classify(tseg[:wEnd])
				}
			}
		}
		if len(tseg) > 0 {
			out.LineCount++
			var k, val []byte
			var hasKV bool
			if delim == ' ' {
				sp := bytes.IndexAny(tseg, " \t")
				if sp > 0 {
					k, val, hasKV = tseg[:sp], trimASCIISpace(tseg[sp+1:]), true
				} else if spec.AllowEqFallback {
					if eq := bytes.IndexByte(tseg, '='); eq > 0 {
						k, val, hasKV = trimASCIISpace(tseg[:eq]), trimASCIISpace(tseg[eq+1:]), true
					}
				}
			} else {
				if idx := bytes.IndexByte(tseg, delim); idx > 0 {
					k, val, hasKV = trimASCIISpace(tseg[:idx]), trimASCIISpace(tseg[idx+1:]), true
				}
			}
			if hasKV && len(k) > 0 && len(k) <= 48 {
				out.EntryCount++
				var kBits, vBits uint64
				if spec.KeyClassifier != nil {
					kBits = spec.KeyClassifier.Classify(k)
				}
				if spec.ValClassifier != nil && len(val) > 0 && len(val) <= 64 {
					vBits = spec.ValClassifier.Classify(val)
				}
				out.KeyClassBits |= kBits
				if lineIdx > 0 {
					out.AfterBreakKeyBits |= kBits
					if prevStrong {
						out.AfterStrongKeyBits |= kBits
						if delim == ':' && len(k) >= 3 && hasPrefixFoldASCII(k, "x-") && isRFC7230Token(k) {
							out.AfterStrongXPrefix = true
						}
					}
				}
				if kBits != 0 {
					for sIdx := 0; sIdx < nSeen; sIdx++ {
						if seen[sIdx].keyBits == kBits && !bytes.Equal(seen[sIdx].val, val) {
							out.DupConflictKeyBits |= kBits
						}
					}
					if nSeen < len(seen) {
						seen[nSeen] = seenKV{keyBits: kBits, val: val}
						nSeen++
					}
				}
				for _, r := range spec.PairRules {
					if r.RequireAfterLine && lineIdx == 0 {
						continue
					}
					if r.RequireStrongSep && !prevStrong {
						continue
					}
					if r.KeyBits != 0 && kBits&r.KeyBits == 0 {
						continue
					}
					if r.ValBits != 0 && vBits&r.ValBits == 0 {
						continue
					}
					if r.RejectValBits != 0 && (len(val) == 0 || vBits&r.RejectValBits != 0) {
						continue
					}
					if r.ValMaskIdx >= 0 && int(r.ValMaskIdx) < len(spec.ValMasks) && spec.ValMasks[r.ValMaskIdx] != nil {
						lo, _ := spec.ValMasks[r.ValMaskIdx].Matches(val)
						if r.ValMaskBits == 0 {
							if lo == 0 {
								continue
							}
						} else if lo&r.ValMaskBits == 0 {
							continue
						}
					}
					out.MatchedPairBits |= 1 << r.OutBit
				}
			}
		}
		prevStrong = strongAfter
		lineIdx++
	}
	return out
}

func hasPctEncodedAmp(b []byte) bool {
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && b[i+1] == '2' {
			if b[i+2] == '6' || (b[i+2] == '5' && ((i+4 < len(b) && b[i+3] == '2' && b[i+4] == '6') ||
				(i+6 < len(b) && b[i+3] == '2' && b[i+4] == '5' && b[i+5] == '2' && b[i+6] == '6'))) {
				return true
			}
		}
	}
	return false
}

func isRFC7230Token(b []byte) bool {
	if len(b) == 0 || !isAlphaASCII(b[0]) {
		return false
	}
	for _, c := range b {
		if !(isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}
