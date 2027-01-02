package ragel

import "bytes"

// JSONPairRule declares a caller-defined structural match rule over JSON
// key/value pairs evaluated during EvalJSONStructure. Minirehs sets bit
// (1 << OutBit) in RuleHits (and RuleEscapedHits if from an escaped key/value).
type JSONPairRule struct {
	KeyRole             uint64 // required key role bit (0 = any)
	ParentRole          uint64 // required enclosing object/array owner role bit (0 = any)
	ValClassBits        uint64 // required ValClassifier bits (0 = any)
	ValMaskIdx          int8   // -1 = unused, 0..3 = Spec.ValMasks[idx]
	RequireInArray      bool   // match elements inside an array owned by KeyRole
	RequireEscapedKey   bool   // match only when JSON key contained escape sequences
	RequireEscapedVal   bool   // match only when JSON string value contained escape sequences
	RequireNonPublicRef bool   // match string values whose ReferencePlan IP authority is non-public
	RequireInnerDollar  bool   // match escaped JSON string containing `{"$...":...}`
	RequireInnerBreakKV bool   // match escaped JSON string containing line-break + `Header:`
	OutBit              uint8  // output bit 0..63
}

// JSONStructureSpec configures generic zero-alloc JSON container inspection.
type JSONStructureSpec struct {
	MaxBytes           int
	KeyVocab           *TextVocabulary
	KeyRoleByID        []uint64
	ValClassifier      *ASCIIClassifier
	ValMasks           [4]*LiteralMask
	Fold               *FoldPlan
	Reference          *ReferencePlan
	ArrayConflictRoles uint64
	ArrayConflictPair  [2]uint64
	Rules              []JSONPairRule
}

// JSONStructureFacts reports purely structural JSON properties and caller rule hits.
type JSONStructureFacts struct {
	Valid                   bool
	DepthExceeded           bool
	HasDuplicateKey         bool
	HasTrailingBytes        bool
	HasEscapedKey           bool
	TupleNegInt             bool
	TupleKeyIntDiff         bool
	KeyRoleMask             uint64
	EscapedKeyRoleMask      uint64
	DupKeyRoleMask          uint64
	DupValClassDiffRoleMask uint64 // same role had 2 different ValClass values in same object/array
	DupIntDiffRoleMask      uint64
	NegIntRoleMask          uint64
	RuleHits                uint64
	RuleEscapedHits         uint64
}

// EvalJSONStructure walks a JSON object/array in one zero-alloc pass and emits
// generic structural facts plus caller-declared JSONPairRule bitmasks.
func (o RegionOutput) EvalJSONStructure(v ViewSpec, spec *JSONStructureSpec) (JSONStructureFacts, bool) {
	if spec == nil {
		return JSONStructureFacts{}, false
	}
	maxB := spec.MaxBytes
	if maxB <= 0 {
		maxB = 8192
	}
	raw, _, _, _, ok := o.resolveView(v)
	if !ok || len(raw) < 2 || len(raw) > maxB {
		return JSONStructureFacts{}, false
	}
	var sc JSONStructureScratch
	return evalJSONStructureBytes(raw, spec, o.delivery, nil, &sc)
}

type jsonScopeState struct {
	kind          byte
	ownerRole     uint64
	curKeyRole    uint64
	curKeyEscaped bool
	curKeyLo      int
	curKeyHi      int
	seenHash      [16]uint64
	seenRole      [16]uint64
	seenValClass  [16]uint64
	seenInt       [16]int64
	seenHasInt    [16]bool
	seenCount     int
	arrValOr      uint64
	arrValFirst   uint64
	arrHasFirst   bool
	tupleIdx      int
	tupleKeyHash  uint64
	tupleHasInt   bool
	tupleIntVal   int64
	childTupleKH  uint64
	childTupleInt int64
	childTupleOK  bool
}

// JSONStructureScratch holds reusable workspace buffers for EvalJSONStructureBytesScratch
// so callers avoid ~22 KB of per-call stack zeroing on repeated JSON evaluations.
type JSONStructureScratch struct {
	foldBuf [2048]byte
	valBuf  [8192]byte
	stack   [24]jsonScopeState
}

// EvalJSONStructureBytes walks a JSON object/array byte slice in one zero-alloc
// pass and emits generic structural facts plus caller-declared JSONPairRule bitmasks.
func EvalJSONStructureBytes(raw []byte, spec *JSONStructureSpec) (JSONStructureFacts, bool) {
	if spec == nil {
		return JSONStructureFacts{}, false
	}
	maxB := spec.MaxBytes
	if maxB <= 0 {
		maxB = 8192
	}
	if len(raw) < 2 || len(raw) > maxB {
		return JSONStructureFacts{}, false
	}
	var sc JSONStructureScratch
	return evalJSONStructureBytes(raw, spec, nil, nil, &sc)
}

// EvalJSONStructureBytesScratch is the zero-stack-zeroing variant of EvalJSONStructureBytes
// using caller-owned scratch and an optional precomputed byte-presence mask for O(1) ValMask skipping.
func EvalJSONStructureBytesScratch(raw []byte, spec *JSONStructureSpec, mask *[4]uint64, sc *JSONStructureScratch) (JSONStructureFacts, bool) {
	if spec == nil {
		return JSONStructureFacts{}, false
	}
	maxB := spec.MaxBytes
	if maxB <= 0 {
		maxB = 8192
	}
	if len(raw) < 2 || len(raw) > maxB {
		return JSONStructureFacts{}, false
	}
	if sc == nil {
		var tmp JSONStructureScratch
		sc = &tmp
	}
	return evalJSONStructureBytes(raw, spec, nil, mask, sc)
}

func evalJSONStructureBytes(raw []byte, spec *JSONStructureSpec, d *regionDelivery, mask *[4]uint64, scratch *JSONStructureScratch) (JSONStructureFacts, bool) {
	b := trimASCIISpace(raw)
	if len(b) < 2 {
		return JSONStructureFacts{}, false
	}
	foldedFullwidth := false
	if b[0] == 0xef && len(b) >= 6 && b[1] == 0xbd && b[2] == 0x9b && spec.Fold != nil && len(b) <= 2048 {
		var foldDst []byte
		if d != nil {
			if d.views == nil {
				d.views = new(regionViewCache)
			}
			foldDst = d.views.foldBuf[:]
		} else {
			foldDst = scratch.foldBuf[:]
		}
		if foldDst != nil {
			fr := spec.Fold.Apply(foldDst, b, nil)
			if fr.Status == 0 && fr.Bytes >= 2 {
				b = trimASCIISpace(foldDst[:fr.Bytes])
				foldedFullwidth = true
			}
		}
	}
	if b[0] != '{' && b[0] != '[' {
		return JSONStructureFacts{}, false
	}

	var out JSONStructureFacts
	stack := &scratch.stack
	depth := 0
	valMaskPossible := ^uint32(0)
	if mask != nil && !foldedFullwidth && len(spec.ValMasks) <= 32 {
		var pm uint32
		for j, vm := range spec.ValMasks {
			if vm != nil && vm.Possible(mask) {
				pm |= 1 << uint(j)
			}
		}
		valMaskPossible = pm
	}

	keyRole := func(k []byte, escaped bool) uint64 {
		if spec.KeyVocab == nil || len(k) < 2 || len(k) > 128 {
			return 0
		}
		var id uint16
		if escaped {
			id = spec.KeyVocab.Lookup(k).ID
		} else {
			id = spec.KeyVocab.Exact(k)
		}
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
	matchMask := func(val []byte, idx int8, valEsc bool) bool {
		if idx < 0 || int(idx) >= len(spec.ValMasks) || spec.ValMasks[idx] == nil || len(val) == 0 {
			return false
		}
		if !valEsc && valMaskPossible&(1<<uint(idx)) == 0 {
			return false
		}
		lo, hi := spec.ValMasks[idx].Matches(val)
		return (lo | hi) != 0
	}
	evalRules := func(key, parent, vc uint64, valView []byte, isStr, inArray, keyEsc, valEsc bool) {
		for _, r := range spec.Rules {
			if r.RequireInArray != inArray {
				continue
			}
			if r.KeyRole != 0 && key&r.KeyRole == 0 {
				continue
			}
			if r.ParentRole != 0 && parent&r.ParentRole == 0 {
				continue
			}
			if r.RequireEscapedKey && !keyEsc {
				continue
			}
			if r.RequireEscapedVal && !valEsc {
				continue
			}
			if r.ValClassBits != 0 && vc&r.ValClassBits == 0 {
				continue
			}
			if r.ValMaskIdx >= 0 && (!isStr || !matchMask(valView, r.ValMaskIdx, valEsc)) {
				continue
			}
			if r.RequireNonPublicRef {
				if !isStr || spec.Reference == nil {
					continue
				}
				rf := spec.Reference.Read(valView)
				if rf.Status != 0 || rf.Dirty || rf.Start < 0 || rf.End <= rf.Start || rf.End > len(valView) {
					continue
				}
				auth := valView[rf.Start:rf.End]
				if rf.At >= rf.Start && rf.At < rf.End {
					auth = valView[rf.At+1 : rf.End]
				}
				ip := classifyIPAuthorityBytes(auth)
				if !ip.Valid || ip.Scope == IPScopePublic || ip.Scope == IPScopeNone {
					continue
				}
				if ip.Scope == IPScopeLoopback && !ip.HasPort && !ip.Obfuscated && rf.End >= len(valView) {
					continue
				}
			}
			if r.RequireInnerDollar {
				if !isStr || !valEsc {
					continue
				}
				tv := trimASCIISpace(valView)
				if len(tv) < 9 || tv[0] != '{' || tv[len(tv)-1] != '}' || !bytes.Contains(tv, []byte(`"$`)) || bytes.IndexByte(tv, ':') <= 3 {
					continue
				}
			}
			if r.RequireInnerBreakKV {
				if !isStr || !valEsc || !hasBreakColonToken(valView) {
					continue
				}
			}
			out.RuleHits |= 1 << r.OutBit
			if keyEsc || valEsc {
				out.RuleEscapedHits |= 1 << r.OutBit
			}
		}
	}

	i, n := 0, len(b)
	expectKey := false
	for i < n {
		c := b[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c == '{' || c == '[' {
			if depth+1 >= len(stack) {
				out.DepthExceeded = true
				break
			}
			var owner uint64
			if depth > 0 {
				p := &stack[depth]
				owner = p.curKeyRole
				if p.kind == '[' {
					owner = p.ownerRole
				}
				if p.kind == '{' {
					evalRules(p.curKeyRole, p.ownerRole, 0, nil, false, false, p.curKeyEscaped, false)
				}
			}
			depth++
			st := &stack[depth]
			st.kind = c
			st.ownerRole = owner
			st.curKeyRole = 0
			st.curKeyEscaped = false
			st.curKeyLo = 0
			st.curKeyHi = 0
			st.seenCount = 0
			st.arrValOr = 0
			st.arrValFirst = 0
			st.arrHasFirst = false
			st.tupleIdx = 0
			st.tupleKeyHash = 0
			st.tupleHasInt = false
			st.tupleIntVal = 0
			st.childTupleKH = 0
			st.childTupleInt = 0
			st.childTupleOK = false
			expectKey = (c == '{')
			i++
			continue
		}
		if c == '}' || c == ']' {
			if depth == 0 {
				break
			}
			cur := &stack[depth]
			if cur.kind == '[' && cur.tupleHasInt && depth > 1 {
				par := &stack[depth-1]
				if par.childTupleOK && par.childTupleKH == cur.tupleKeyHash && par.childTupleInt != cur.tupleIntVal {
					out.TupleKeyIntDiff = true
				}
				par.childTupleKH, par.childTupleInt, par.childTupleOK = cur.tupleKeyHash, cur.tupleIntVal, true
			}
			depth--
			i++
			if depth == 0 {
				out.Valid = true
				for i < n && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n') {
					i++
				}
				out.HasTrailingBytes = i < n
				break
			}
			expectKey = false
			continue
		}
		if c == ',' {
			if depth > 0 && stack[depth].kind == '{' {
				expectKey = true
			}
			i++
			continue
		}
		if c == ':' {
			expectKey = false
			i++
			continue
		}
		if depth == 0 {
			break
		}
		// Read scalar token
		tokStart := i
		isStr, tokEsc := false, false
		if c == '"' {
			isStr = true
			i++
			for i < n {
				if b[i] == '\\' && i+1 < n {
					tokEsc = true
					i += 2
					continue
				}
				if b[i] == '"' {
					i++
					break
				}
				i++
			}
		} else {
			for i < n && b[i] != ',' && b[i] != '}' && b[i] != ']' && b[i] != ' ' && b[i] != '\t' && b[i] != '\r' && b[i] != '\n' {
				i++
			}
		}
		tokEnd := i
		if tokEnd <= tokStart {
			break
		}
		sc := &stack[depth]
		if sc.kind == '{' && expectKey && isStr && tokEnd-tokStart >= 2 {
			kInner := b[tokStart+1 : tokEnd-1]
			kr := keyRole(kInner, tokEsc)
			sc.curKeyRole = kr
			sc.curKeyEscaped = tokEsc
			sc.curKeyLo, sc.curKeyHi = tokStart+1, tokEnd-1
			out.KeyRoleMask |= kr
			if tokEsc {
				out.HasEscapedKey = true
				out.EscapedKeyRoleMask |= kr
			}
			expectKey = false
			continue
		}
		valRaw := b[tokStart:tokEnd]
		valInner := valRaw
		if isStr && len(valRaw) >= 2 {
			valInner = valRaw[1 : len(valRaw)-1]
		}
		valView := valInner
		if isStr && tokEsc && len(valInner) <= 8192 {
			var dst []byte
			if d != nil {
				if d.views == nil {
					d.views = new(regionViewCache)
				}
				dst = d.views.scalarBuf1[:0]
			} else {
				dst = scratch.valBuf[:0]
			}
			if dst != nil {
				if dec, _, okD := decodeJSONStringBody(valInner, dst, false); okD {
					valView = dec
				}
			}
		}
		vc := valClass(trimASCIISpace(valView))
		iv, neg, okInt := parseStrictNonNegInt(valView)
		if sc.kind == '[' {
			if sc.tupleIdx == 0 && isStr {
				sc.tupleKeyHash = fnv1a64LowerBytes(trimASCIISpace(valView))
			} else if sc.tupleIdx == 1 && sc.tupleKeyHash != 0 && okInt {
				if neg {
					out.TupleNegInt = true
				}
				sc.tupleHasInt, sc.tupleIntVal = true, iv
			}
			sc.tupleIdx++
			owner := sc.ownerRole
			if owner != 0 && vc != 0 && spec.ArrayConflictRoles&owner != 0 {
				sc.arrValOr |= vc
				if p0, p1 := spec.ArrayConflictPair[0], spec.ArrayConflictPair[1]; p0 != 0 && p1 != 0 &&
					sc.arrValOr&p0 != 0 && sc.arrValOr&p1 != 0 {
					out.DupValClassDiffRoleMask |= owner
				}
			}
			evalRules(owner, 0, vc, valView, isStr, true, false, tokEsc)
		} else {
			key := sc.curKeyRole
			if okInt && neg {
				out.NegIntRoleMask |= key
			}
			kh := fnv1a64LowerBytes(b[sc.curKeyLo:sc.curKeyHi])
			for idx := 0; idx < sc.seenCount; idx++ {
				if sc.seenHash[idx] == kh {
					out.HasDuplicateKey = true
					out.DupKeyRoleMask |= key
					if vc != 0 && sc.seenValClass[idx] != 0 && sc.seenValClass[idx] != vc {
						out.DupValClassDiffRoleMask |= key
					}
					if okInt && !neg && sc.seenHasInt[idx] && sc.seenInt[idx] != iv {
						out.DupIntDiffRoleMask |= key
					}
					break
				}
			}
			if sc.seenCount < len(sc.seenHash) {
				sc.seenHash[sc.seenCount] = kh
				sc.seenRole[sc.seenCount] = key
				sc.seenValClass[sc.seenCount] = vc
				sc.seenInt[sc.seenCount] = iv
				sc.seenHasInt[sc.seenCount] = okInt && !neg
				sc.seenCount++
			}
			evalRules(key, sc.ownerRole, vc, valView, isStr, false, sc.curKeyEscaped, tokEsc)
		}
	}
	return out, true
}

func hasBreakColonToken(b []byte) bool {
	for i := 0; i < len(b); i++ {
		var next int
		if b[i] == '\n' {
			next = i + 1
		} else if b[i] == '\r' && i+1 < len(b) && b[i+1] == '\n' {
			next = i + 2
		} else if i+2 < len(b) && b[i] == 0xe2 && b[i+1] == 0x80 && (b[i+2] == 0xa8 || b[i+2] == 0xa9) {
			next = i + 3
		} else {
			continue
		}
		if next >= len(b) || !isAlphaASCII(b[next]) {
			continue
		}
		j := next
		for j < len(b) && (isAlphaASCII(b[j]) || (b[j] >= '0' && b[j] <= '9') || b[j] == '-') {
			j++
		}
		if j-next >= 2 && j-next <= 40 && j < len(b) && b[j] == ':' {
			return true
		}
	}
	return false
}
