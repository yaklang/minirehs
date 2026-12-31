package ragel

import "unicode/utf8"

// PercentOptions describes one transport layer. Literal and escaped plus
// signs are independent. Reject is a set of forbidden output bytes.
// PreserveEscapedNUL leaves %00 as three bytes without affecting raw NULs.
type PercentOptions struct {
	Reject             [4]uint64
	PlusAsSpace        bool
	EscapedPlusAsSpace bool
	PreserveEscapedNUL bool
	AllowMalformed     bool
	RequireUTF8        bool
}

// PercentPlan is immutable. It uses the same hex alphabet as the stream
// decoder. Its separate output is useful when a consumer needs original
// case, or exactly one layer of a multi-layer input.
type PercentPlan struct {
	literal, escaped [256]uint16
	options          PercentOptions
}

const (
	percentReject = 256 + iota
	percentEscape
	percentKeep
)

// CompilePercentPlan resolves the output alphabet and byte actions once.
func CompilePercentPlan(o PercentOptions) *PercentPlan {
	p := &PercentPlan{options: o}
	emit := func(c byte) uint16 {
		if o.Reject[c>>6]&(uint64(1)<<(c&63)) != 0 {
			return percentReject
		}
		return uint16(c)
	}
	for i := range p.literal {
		c := byte(i)
		p.literal[i], p.escaped[i] = emit(c), emit(c)
	}
	p.literal['%'] = percentEscape
	if o.PlusAsSpace {
		p.literal['+'] = emit(' ')
	}
	if o.EscapedPlusAsSpace {
		p.escaped['+'] = emit(' ')
	}
	if o.PreserveEscapedNUL && emit('%') != percentReject && emit('0') != percentReject {
		p.escaped[0] = percentKeep
	} else if o.PreserveEscapedNUL {
		p.escaped[0] = percentReject
	}
	return p
}

// Decode appends one decoded layer to dst without growing its capacity.
// A non-nil seen accumulates the exact case-sensitive output mask, excluding
// the existing prefix. On failure the partial result must not be used.
// The buffers must be disjoint or dst must be src[:0].
func (p *PercentPlan) Decode(dst, src []byte, seen *[4]uint64) ([]byte, bool) {
	return p.decode(dst, src, seen, nil, nil)
}

type percentTrace struct {
	literalPlus, escapedPlus, malformed, rawNUL, escapedNUL bool
}

func (p *PercentPlan) decode(dst, src []byte, seen *[4]uint64, trace *percentTrace, observer *LexicalCursor) ([]byte, bool) {
	if p == nil {
		return nil, false
	}
	n := len(dst)
	out := dst[:cap(dst)]
	high := byte(0)
	for i := 0; i < len(src); i++ {
		x := p.literal[src[i]]
		if trace != nil {
			switch src[i] {
			case '+':
				trace.literalPlus = true
			case 0:
				trace.rawNUL = true
			}
		}
		if x == percentEscape {
			if i+2 < len(src) && (syntaxBytes[src[i+1]].hex|syntaxBytes[src[i+2]].hex) < 16 {
				code := syntaxBytes[src[i+1]].hex<<4 | syntaxBytes[src[i+2]].hex
				x = p.escaped[code]
				if trace != nil {
					switch code {
					case '+':
						trace.escapedPlus = true
					case 0:
						trace.escapedNUL = true
					}
				}
				i += 2
			} else if p.options.AllowMalformed {
				x = p.escaped['%']
				if trace != nil {
					trace.malformed = true
				}
			} else {
				return out[:n], false
			}
		}
		if x >= percentReject {
			if x != percentKeep || len(out)-n < 3 {
				return out[:n], false
			}

			out[n], out[n+1], out[n+2] = '%', '0', '0'
			if observer != nil {
				observer.Push('%')
				observer.Push('0')
				observer.Push('0')
			}
			if seen != nil {
				seen[0] |= 1<<'%' | 1<<'0'
			}
			n += 3
			continue
		}
		if n == len(out) {
			return out[:n], false
		}
		c := byte(x)
		out[n] = c
		if observer != nil {
			observer.Push(c)
		}
		high |= c
		n++
		if seen != nil {
			seen[c>>6] |= uint64(1) << (c & 63)
		}
	}
	ok := !p.options.RequireUTF8 || high < 128 && len(dst) == 0 || utf8.Valid(out[:n])
	return out[:n], ok
}

// Borrow returns a read-only view only when the current normalized track
// already has the exact spelling required by this plan. False means the
// separate case-preserving or layer-limited view is still needed. The
// returned slice is valid only for the current Scratch epoch.
func (p *PercentPlan) Borrow(sc *Scratch) ([]byte, bool) {
	if !p.foldAligned(sc) || sc.Stats.URLDecodedUpper || sc.Stats.RawByteMask[1]&0x07fffffe != 0 {
		return nil, false
	}
	s := &sc.Stats
	for i, b := range s.NormByteMask {
		if p.options.Reject[i]&b != 0 {
			return nil, false
		}
	}
	return sc.NormBytes(), true
}

// FoldedLiteralFacts returns the passive literal matches for a successful
// full-field Decode of size n in this Scratch epoch. Only the ASCII-folded
// spelling is shared. The caller must still validate Decode and use its own
// case-preserving bytes and mask for any case-sensitive operation. Neither
// partial fields nor subsequent decoding layers are eligible.
func (p *PercentPlan) FoldedLiteralFacts(sc *Scratch, n int) (uint64, bool) {
	return p.FoldedProjection(sc, n).Bits()
}

func (p *PercentPlan) foldAligned(sc *Scratch) bool {
	if sc == nil || p == nil {
		return false
	}
	s := &sc.Stats
	if !s.SingleLayerURL || !s.HasDecoded || s.NormLen <= 0 ||
		s.RawByteMask[0]&(1<<'%') == 0 || s.NormByteMask == ([4]uint64{}) ||
		s.NormHighBytes != 0 || s.HighBytes != 0 ||
		s.RawByteMask[0]&1 != 0 || s.NormByteMask[0]&(1|1<<'%') != 0 ||
		s.BytesTotal-s.NormLen != 2*(s.URLEncBytes/3) || s.URLEncBytes < 3 ||
		s.NullBytes != 0 || s.Backslashes != 0 || s.CommentHits != 0 || s.HexUniEsc != 0 || s.HTMLEntCount != 0 ||
		s.QueryPlusDecoded != p.options.PlusAsSpace && s.RawByteMask[0]&(1<<'+') != 0 ||
		p.options.EscapedPlusAsSpace && s.NormByteMask[0]&(1<<'+') != 0 {
		return false
	}
	return true
}

// PercentProjection records one immutable, case-preserving layer of one
// field. It borrows either the completed stream or the caller's storage.
// Discard it before reusing either buffer, including on a failed decode.
type PercentProjection struct {
	words               *LexicalCursor
	plan                *PercentPlan
	data                []byte
	mask                [4]uint64
	ok, valid, expanded bool
	trace               percentTrace
	source              FieldOrigin
}

// Project decodes once for several consumers with different acceptance
// criteria. sc, if present, must be the completed scan of the entire src.
// storage must be disjoint from src and have capacity for len(src) bytes.
func (p *PercentPlan) Project(storage, src []byte, sc *Scratch) PercentProjection {
	return p.ProjectLexical(storage, src, sc, nil, nil)
}

// ProjectLexical subscribes a caller-owned cursor to actual decoding.
// A compatible completed lane can satisfy both jobs without additional
// decoding. The subscriber is borrowed for the projection lifetime.
func (p *PercentPlan) ProjectLexical(storage, src []byte, sc *Scratch, plan *LexicalPlan, x *LexicalCursor) PercentProjection {
	if (plan == nil) != (x == nil) {
		return PercentProjection{}
	}
	if p == nil || cap(storage) < len(src) {
		return PercentProjection{}
	}
	v := PercentProjection{plan: p}
	if sc != nil && sc.Stats.BytesTotal == len(src) {
		if b, ok := p.Borrow(sc); ok {
			v.data, v.mask, v.ok, v.valid = b, sc.Stats.NormByteMask, true, true
			v.trace.literalPlus = sc.Stats.RawByteMask[0]&(1<<'+') != 0
			// A normalized space does not distinguish %2B from another
			// folded separator. Never infer a different plus policy from it.
			v.trace.escapedPlus = p.options.EscapedPlusAsSpace || v.mask[0]&(1<<'+') != 0
			return v
		}
	}
	if x != nil {
		x.Reset(plan)
		v.words = x
	}
	v.data, v.ok = p.decode(storage[:0], src, &v.mask, &v.trace, x)
	v.valid = v.ok && (p.options.RequireUTF8 || v.mask[2]|v.mask[3] == 0 || utf8.Valid(v.data))
	return v
}

// ProjectField additionally binds the immutable source for delivery to a
// field reducer. Release the projection before reusing the input, storage
// or Scratch. Project is sufficient for standalone decoding.
func (p *PercentPlan) ProjectField(storage, src []byte, sc *Scratch) PercentProjection {
	return p.ProjectFieldLexical(storage, src, sc, nil, nil)
}

// ProjectBound shares a committed layer only with the source interval
// supplied by the framer. A subspan or an independent input does not borrow
// its provenance, even if it has the same width and spelling.
func (p *PercentPlan) ProjectBound(storage, src []byte, sc *Scratch, id FieldOrigin) PercentProjection {
	v := p.Project(storage, src, sc)
	if v.ok && id.Owns(src) {
		v.source = id
	}
	return v
}

// EvalOn projects an active delivered RegionOutput using p without exposing its slice (cold <1% gated evaluator).
func (p *PercentPlan) EvalOn(o RegionOutput, storage []byte) PercentProjection {
	if WorkEnabled {
		countRegionEval()
	}
	raw := o.activeRaw()
	if p == nil || raw == nil {
		return PercentProjection{}
	}
	return p.ProjectBound(storage, raw, o.lane, o.origin)
}

// ProjectFieldLexical retains identity for form consumers in addition to
// emitting lexical facts. It borrows src under the same rules as ProjectField.
func (p *PercentPlan) ProjectFieldLexical(storage, src []byte, sc *Scratch, plan *LexicalPlan, x *LexicalCursor) PercentProjection {
	v := p.ProjectLexical(storage, src, sc, plan, x)
	if v.ok {
		v.source = IdentifyField(src)
	}
	return v
}

// FormSpelling is the exact, one-layer printable spelling of a single
// immutable field. Its zero value has no authority over a decoder.
type FormSpelling struct {
	origin   FieldOrigin
	value    []byte
	delivery *regionDelivery
	lease    uint64
}

// FormSpelling accepts a URI projection only when both plus interpretations
// agree. Invalid escapes, controls and Unicode retain the incremental decoder
// and its independent error, transform and output-budget accounting.
func (v *PercentProjection) FormSpelling(src []byte) FormSpelling {
	if v == nil || v.plan == nil || !v.ok || v.expanded || len(src) == 0 ||
		!v.source.Owns(src) ||
		v.trace.malformed || v.trace.escapedNUL || v.trace.rawNUL ||
		v.mask[0]&0xffffffff != 0 || v.mask[1]>>63 != 0 || v.mask[2]|v.mask[3] != 0 {
		return FormSpelling{}
	}
	opt := v.plan.options
	if !opt.PlusAsSpace && v.trace.literalPlus || opt.EscapedPlusAsSpace && v.trace.escapedPlus {
		return FormSpelling{}
	}
	return FormSpelling{origin: v.source, value: v.data}
}

// CommittedForm borrows a complete, printable form spelling from the
// declared percent producer. An identity view needs no transport symbols.
// Its origin is a capability-free interval identifier, never a byte slice.
func CommittedForm(f RegionFacts) FormSpelling {
	sc, d := f.current(), f.delivery
	if sc == nil || d == nil || f.width != len(d.activeData) || f.width <= 0 ||
		sc.Stats.BytesTotal != f.width || sc.rawTrack.prog == nil || sc.Stats.FastScalarCertified || sc.Stats.ZeroSignalCertified {
		return FormSpelling{}
	}
	p := &sc.rawTrack.prog.viewTerms
	z := &sc.percentTerms
	if p.percent == nil || !p.percent.options.PlusAsSpace || p.percent.options.EscapedPlusAsSpace ||
		p.pctLimit < f.width || !z.sealed || !z.active || z.invalid || z.next != 0 || z.utf8 != 0 || len(z.data) != z.prefix+z.emitted ||
		z.mask[0]&0xffffffff != 0 || z.mask[1]>>63 != 0 || z.mask[2]|z.mask[3] != 0 {
		return FormSpelling{}
	}
	return FormSpelling{origin: IdentifyField(d.activeData), value: z.data, delivery: d, lease: d.lease}
}

// Valid checks the lifetime as well as the availability of a committed layer.
func (f FormSpelling) Valid() bool {
	return len(f.value) > 0 && (f.delivery == nil || f.lease == f.delivery.lease && f.origin.Owns(f.delivery.activeData))
}

// Read returns a read-only view, its exact mask, acceptance, and whether
// the result is conclusive. A conclusive rejection can be shared as well.
// A different spelling or a less restrictive consumer may require a new
// projection. In particular, preserving %00 must never expose a NUL to
// a consumer that rejects it.
func (v *PercentProjection) Read(p *PercentPlan) (data []byte, mask [4]uint64, ok, known bool) {
	if v == nil || v.plan == nil || p == nil {
		return
	}
	a, b := v.plan.options, p.options
	if v.expanded {
		a.PreserveEscapedNUL = true
	}
	if v.plan != p || v.expanded {
		if !v.ok {
			// Reuse a conclusive rejection only when the proposed view
			// imposes every original constraint on the same spelling.
			if a.PlusAsSpace == b.PlusAsSpace && a.EscapedPlusAsSpace == b.EscapedPlusAsSpace &&
				a.Reject == b.Reject && a.AllowMalformed == b.AllowMalformed && (!a.RequireUTF8 || b.RequireUTF8) &&
				(a.PreserveEscapedNUL == b.PreserveEscapedNUL || a.PreserveEscapedNUL && b.Reject[0]&1 != 0 && a.Reject[0]&(1<<'%'|1<<'0') == 0) {
				known = true
			}
			return
		}
		t := &v.trace
		if t.malformed && !b.AllowMalformed || t.rawNUL && b.Reject[0]&1 != 0 {
			known = true
			return
		}
		if a.PlusAsSpace != b.PlusAsSpace && t.literalPlus || a.EscapedPlusAsSpace != b.EscapedPlusAsSpace && t.escapedPlus {
			return
		}
		if t.escapedNUL && a.PreserveEscapedNUL != b.PreserveEscapedNUL {
			if !b.PreserveEscapedNUL && b.Reject[0]&1 != 0 ||
				b.PreserveEscapedNUL && b.Reject[0]&(1<<'%'|1<<'0') != 0 {
				known = true
			}
			return
		}
		if a.Reject != b.Reject {
			for i, word := range v.mask {
				if word&b.Reject[i] != 0 {
					known = true
					return
				}
			}
		}
	}
	known = true
	if !v.ok || b.RequireUTF8 && !v.valid {
		return
	}
	return v.data[:len(v.data):len(v.data)], v.mask, true, true
}

// ExpandNUL derives a spelling that preserves %00 from an already
// decoded layer. Raw NULs must not be confused with escaped ones. The
// input remains read-only. Storage must not overlap the projection.
func (v *PercentProjection) ExpandNUL(storage []byte) PercentProjection {
	return v.ExpandNULWithLexicon(storage, nil, nil)
}

// ExpandNULWithLexicon produces the new spelling and its requested facts
// together. Neither facts nor offsets of the shorter parent are valid.
func (v *PercentProjection) ExpandNULWithLexicon(storage []byte, p *LexicalPlan, x *LexicalCursor) PercentProjection {
	if (p == nil) != (x == nil) || x != nil && v != nil && v.words == x {
		return PercentProjection{}
	}
	if v == nil || !v.ok || v.trace.rawNUL || !v.trace.escapedNUL || v.plan.options.PreserveEscapedNUL {
		return PercentProjection{}
	}
	if x != nil {
		x.Reset(p)
	}
	dst := storage[:cap(storage)]
	n := 0
	for _, c := range v.data {
		if c == 0 {
			if len(dst)-n < 3 {
				return PercentProjection{}
			}
			dst[n], dst[n+1], dst[n+2] = '%', '0', '0'
			if x != nil {
				x.Push('%')
				x.Push('0')
				x.Push('0')
			}
			n += 3
		} else {
			if n == len(dst) {
				return PercentProjection{}
			}
			dst[n] = c
			if x != nil {
				x.Push(c)
			}
			n++
		}
	}
	out := *v
	out.data = dst[:n:n]
	out.mask[0] = out.mask[0]&^1 | 1<<'%' | 1<<'0'
	out.expanded = true
	out.words = x
	return out
}

// ReadInto extends Read with caller-owned scratch for a derived spelling.
// A consumer that folds both literal and escaped pluses to spaces can
// start with any committed layer. No inverse mapping is inferred. The
// destination must be disjoint from the original spelling and projection.
// As with Read, an unknown result requires an independent view.
func (v *PercentProjection) ReadInto(p *PercentPlan, dst []byte) (data []byte, mask [4]uint64, ok, known bool) {
	if data, mask, ok, known = v.Read(p); known || v == nil || p == nil || !v.ok ||
		!p.options.PlusAsSpace || !p.options.EscapedPlusAsSpace ||
		v.mask[0]&(1<<'+') == 0 {
		return
	}
	// Recheck acceptance for the transformed mask, including constraints
	// on escaped NULs, malformed spelling, UTF-8 and the new space byte.
	mapped := *v
	mapped.trace.literalPlus, mapped.trace.escapedPlus = false, false
	mapped.mask[0] = mapped.mask[0]&^(1<<'+') | 1<<' '
	_, mask, ok, known = mapped.Read(p)
	if !ok {
		return
	}
	if len(v.data) > cap(dst) {
		return nil, [4]uint64{}, false, false
	}
	data = dst[:len(v.data):len(v.data)]
	for i, b := range v.data {
		if b == '+' {
			b = ' '
		}
		data[i] = b
	}
	return
}

// AlignedRecord certifies a full normalized JSON structure for the first
// case-preserving layer of the same field. The index and the decoder
// must be owned by this invocation. Subspans and nested layers cannot
// borrow the parent record. Callers still interpret each view separately.
func (p *PercentPlan) AlignedRecord(sc *Scratch, width int, record *JSONRecordIndex) bool {
	return record.FoldStable() && record.start == 0 && record.size == width &&
		sc != nil && sc.Stats.NormLen == width && p.foldAligned(sc)
}

// PercentTrackSpan identifies a half-open byte range [Start, End) on a track.
type PercentTrackSpan struct {
	Start, End uint16
}

// PercentTrackCaseSpec declares case-sensitivity constraints verified against
// the single-layer percent-decoded wire spelling of ctx's raw input when its
// length matches ctx's active normalized track.
type PercentTrackCaseSpec struct {
	MaxRawBytes     int
	MaxTrackBytes   int
	UpperStart      int
	UpperEnd        int
	UpperStopByte   byte
	UpperMinLen     int
	UpperMaxLen     int
	UpperExtraByte  byte
	AllowMixedSpans [4]PercentTrackSpan
	AllowMixedCount int
}

// EvalTrackCase replays a single-layer percent decode of ctx's raw input using p
// on a stack buffer, verifies length equality with ctx's active track, and checks
// exact-case vs uppercase-key vs mixed-case spans without exposing raw bytes.
func (p *PercentPlan) EvalTrackCase(ctx *ActionCtx, spec PercentTrackCaseSpec) bool {
	if p == nil || ctx == nil {
		return false
	}
	maxRaw := spec.MaxRawBytes
	if maxRaw <= 0 || maxRaw > 1536 {
		maxRaw = 1536
	}
	maxTrack := spec.MaxTrackBytes
	if maxTrack <= 0 || maxTrack > 512 {
		maxTrack = 512
	}
	if len(ctx.raw) == 0 || len(ctx.raw) > maxRaw || len(ctx.trackBuf) == 0 || len(ctx.trackBuf) > maxTrack {
		return false
	}
	var buf [1536]byte
	var mask [4]uint64
	dec, ok := p.Decode(buf[:0:maxTrack], ctx.raw, &mask)
	if !ok || len(dec) != len(ctx.trackBuf) {
		return false
	}
	track := ctx.trackBuf
	uLo, uHi := spec.UpperStart, spec.UpperEnd
	if uLo < 0 || uHi <= uLo || uHi > len(dec) {
		return false
	}
	stopPos := uHi
	if spec.UpperStopByte != 0 {
		found := false
		for i := uLo; i < uHi; i++ {
			if dec[i] == spec.UpperStopByte {
				stopPos = i
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	keyLen := stopPos - uLo
	if (spec.UpperMinLen > 0 && keyLen < spec.UpperMinLen) || (spec.UpperMaxLen > 0 && keyLen > spec.UpperMaxLen) {
		return false
	}
	for i := uLo; i < stopPos; i++ {
		c := dec[i]
		if !(c >= 'A' && c <= 'Z') && (spec.UpperExtraByte == 0 || c != spec.UpperExtraByte) {
			return false
		}
	}
	nMix := spec.AllowMixedCount
	if nMix > len(spec.AllowMixedSpans) {
		nMix = len(spec.AllowMixedSpans)
	}
	for i := 0; i < len(dec); i++ {
		d, t := dec[i], track[i]
		if d == t {
			continue
		}
		if d == '\t' && t == ' ' {
			continue
		}
		if d >= 'A' && d <= 'Z' && d+32 == t {
			if i >= uLo && i < stopPos {
				continue
			}
			allowed := false
			for k := 0; k < nMix; k++ {
				sp := spec.AllowMixedSpans[k]
				if i >= int(sp.Start) && i < int(sp.End) {
					allowed = true
					break
				}
			}
			if allowed {
				continue
			}
		}
		return false
	}
	return true
}
