package ragel

import (
	"bytes"
	"encoding/base64"
	"io"

	"github.com/klauspost/compress/flate"
)

// WireFormatBits identifies generic binary/text wire serialization containers
// detected during EvalWireFormat without making any security judgment.
type WireFormatBits uint32

const (
	WireFmtJava WireFormatBits = 1 << iota
	WireFmtDotNet
	WireFmtPHP
	WireFmtPHPArray
	WireFmtPickle
	WireFmtRuby
	WireFmtHessian
	WireFmtXML
	WireFmtYAML
	WireFmtCompactJWS
	WireFmtCompressed
	WireFmtBase64Wrapped
	WireFmtHexWrapped
)

// CompactJWSFacts reports purely structural RFC 7515 Compact JWS header fields.
type CompactJWSFacts struct {
	ValidStructure  bool
	EmptySignature  bool
	AlgIsNone       bool
	HasKeyID        bool
	HasRemoteKeyURL bool
	KeyIDMaskBits   uint64
	URLMaskBits     uint64
	SampleMaskBits  uint64
}

// AuthorityDiffFacts reports RFC 3986 multi-authority / IP-scope properties on
// an embedded URL without attaching any security verdict.
type AuthorityDiffFacts struct {
	HasMultiAuthority bool
	HostIPScope       IPScope
	HostObfuscated    bool
}

// WireFormatMaskSlot indices for caller-supplied LiteralMasks evaluated over
// decoded/decompressed container payloads.
const WireFormatMaxMasks = 14

// WireFormatSpec configures purely generic wire-format container probing and
// caller-supplied dictionary matching. Each Masks[i] is gated by MaskFormatGate[i]
// (when non-zero, Masks[i] is only evaluated if that format bit matched, avoiding
// unnecessary scans on plain fields).
type WireFormatSpec struct {
	Masks          [WireFormatMaxMasks]*LiteralMask
	MaskFormatGate [WireFormatMaxMasks]WireFormatBits
	JWSKeyIDMask   *LiteralMask
	JWSURLMask     *LiteralMask
	JWSSampleMask  *LiteralMask
	Reference      *ReferencePlan
	MaxBytes       int
	MaxDecompBytes int
}

// WireFormatPlan is the compiled, immutable plan for EvalWireFormat.
type WireFormatPlan struct {
	spec WireFormatSpec
}

func CompileWireFormatPlan(spec WireFormatSpec) (*WireFormatPlan, error) {
	if spec.MaxBytes <= 0 {
		spec.MaxBytes = 16384
	}
	if spec.MaxDecompBytes <= 0 || spec.MaxDecompBytes > 16384 {
		spec.MaxDecompBytes = 16384
	}
	return &WireFormatPlan{spec: spec}, nil
}

// WireFormatFacts holds purely structural wire-format findings and caller mask hits.
type WireFormatFacts struct {
	Formats   WireFormatBits
	Layer     uint8
	MaskHits  [WireFormatMaxMasks][2]uint64
	JWS       CompactJWSFacts
	Authority AuthorityDiffFacts
}

type wireFormatMemo struct {
	valid     [2]bool
	authValid [2]bool
	plan      [2]*WireFormatPlan
	facts     [2]WireFormatFacts
}

func (m *wireFormatMemo) reset() {
	m.valid = [2]bool{}
	m.authValid = [2]bool{}
}

// EvalWireFormat probes binary/text wire serialization containers (Java/PHP/
// Pickle/Ruby/.NET/XML/YAML/CompactJWS/Gzip/Zlib/Base64/Hex) with zero steady-state
// heap allocations and matches caller-declared LiteralMasks over unpacked payloads.
func (o RegionOutput) EvalWireFormat(tr TrackKind, p *WireFormatPlan, checkAuthority bool) (WireFormatFacts, bool) {
	if p == nil || (tr != TrackRaw && tr != TrackDecoded) {
		return WireFormatFacts{}, false
	}
	d := o.delivery
	if d == nil {
		return WireFormatFacts{}, false
	}
	if d.views == nil {
		d.views = new(regionViewCache)
	}
	slot := 0
	if tr == TrackDecoded {
		slot = 1
	}
	m := &d.views.wire
	hit := m.valid[slot] && m.plan[slot] == p
	if hit && (!checkAuthority || m.authValid[slot]) {
		return m.facts[slot], true
	}
	data, m0, m1 := o.wireTrack(tr, p.spec.MaxBytes)
	if data == nil {
		return WireFormatFacts{}, false
	}
	if hit {
		p.evalAuthorityDiff(trimASCIISpace(data), len(data), m0, &d.references[slot], &m.facts[slot])
		m.authValid[slot] = true
		return m.facts[slot], true
	}
	var out WireFormatFacts
	p.evalAllMasked(data, m0, m1, d.views, checkAuthority, &d.references[slot], &out)
	m.valid[slot], m.authValid[slot], m.plan[slot] = true, checkAuthority, p
	m.facts[slot] = out
	return out, true
}

// resolveView has already checked the committed width and obtained the
// mask for this exact spelling. Keep the fallback for partial outputs.
func (o RegionOutput) wireTrack(tr TrackKind, limit int) ([]byte, uint64, uint64) {
	vk := ViewRaw
	if tr == TrackDecoded {
		vk = ViewDecoded
	}
	data, mask, _, _, ok := o.resolveView(ViewSpec{Kind: vk, MaxBytes: limit})
	if !ok || len(data) < 4 {
		return nil, 0, 0
	}
	if limit == 0 { // A zero-value (uncompiled) plan inspects an empty prefix.
		return data[:0], 0, 0
	}
	if o.lane.Stats.BytesTotal != o.width {
		m0, m1 := asciiMask2(data)
		return data, m0, m1
	}
	if tr != TrackRaw && tr != TrackDecoded {
		mask = o.lane.Stats.NormByteMask
	}
	return data, mask[0], mask[1]
}

// EvalAuthorityDiff evaluates only the RFC 3986 authority-differential step
// of a WireFormatPlan without running binary/serialization/dictionary probes.
func (o RegionOutput) EvalAuthorityDiff(tr TrackKind, p *WireFormatPlan) (AuthorityDiffFacts, bool) {
	if p == nil || p.spec.Reference == nil || (tr != TrackRaw && tr != TrackDecoded) {
		return AuthorityDiffFacts{}, false
	}
	d := o.delivery
	if d == nil {
		return AuthorityDiffFacts{}, false
	}
	slot := 0
	if tr == TrackDecoded {
		slot = 1
	}
	if d.views != nil && d.views.wire.valid[slot] && d.views.wire.authValid[slot] && d.views.wire.plan[slot] == p {
		return d.views.wire.facts[slot].Authority, true
	}
	data, m0, _ := o.wireTrack(tr, p.spec.MaxBytes)
	if data == nil {
		return AuthorityDiffFacts{}, false
	}
	var out WireFormatFacts
	p.evalAuthorityDiff(trimASCIISpace(data), len(data), m0, &d.references[slot], &out)
	return out.Authority, true
}

// EvalWireFormatView evaluates the WireFormatPlan over an explicit ViewSpec
// (such as ViewJSON for JSON-escaped wire payloads) without heap allocation.
func (o RegionOutput) EvalWireFormatView(v ViewSpec, p *WireFormatPlan, checkAuthority bool) (WireFormatFacts, bool) {
	if p == nil || o.delivery == nil {
		return WireFormatFacts{}, false
	}
	if o.delivery.views == nil {
		o.delivery.views = new(regionViewCache)
	}
	data, _, _, _, ok := o.resolveView(v)
	if !ok || len(data) < 4 {
		return WireFormatFacts{}, false
	}
	if len(data) > p.spec.MaxBytes {
		data = data[:p.spec.MaxBytes]
	}
	var out WireFormatFacts
	m0, m1 := asciiMask2(data)
	p.evalAllMasked(data, m0, m1, o.delivery.views, checkAuthority, nil, &out)
	return out, true
}

func (p *WireFormatPlan) evalAuthorityDiff(tb []byte, width int, m0 uint64, memo *referenceViewMemo, out *WireFormatFacts) {
	if len(tb) != width {
		memo = nil
	}
	if p.spec.Reference != nil && len(tb) >= 4 && m0&(uint64(1)<<':') != 0 && bytes.IndexByte(tb, ':') >= 2 {
		rf := memo.read(p.spec.Reference, tb)
		if rf.Status == 0 && !rf.Dirty && rf.Start >= 0 && rf.End > rf.Start && rf.End <= len(tb) {
			auth := tb[rf.Start:rf.End]
			if rf.At >= rf.Start && rf.At < rf.End {
				out.Authority.HasMultiAuthority = true
				auth = tb[rf.At+1 : rf.End]
			}
			ip := classifyIPAuthorityBytes(auth)
			if ip.Valid {
				out.Authority.HostIPScope = ip.Scope
				out.Authority.HostObfuscated = ip.Obfuscated
			}
		}
	}
}

func (p *WireFormatPlan) matchGatedMasksMasked(b []byte, formats WireFormatBits, mask *[4]uint64, out *WireFormatFacts) {
	for i := 0; i < WireFormatMaxMasks; i++ {
		m := p.spec.Masks[i]
		if m == nil {
			continue
		}
		gate := p.spec.MaskFormatGate[i]
		if gate != 0 && formats&gate == 0 {
			continue
		}
		var lo, hi uint64
		if mask != nil {
			lo, hi = m.MatchesMasked(b, mask)
		} else {
			lo, hi = m.Matches(b)
		}
		out.MaskHits[i][0] |= lo
		out.MaskHits[i][1] |= hi
	}
}

func (p *WireFormatPlan) matchGatedMasks(b []byte, formats WireFormatBits, forceAll bool, out *WireFormatFacts) {
	for i := 0; i < WireFormatMaxMasks; i++ {
		m := p.spec.Masks[i]
		if m == nil {
			continue
		}
		gate := p.spec.MaskFormatGate[i]
		if !forceAll && gate != 0 && formats&gate == 0 {
			continue
		}
		lo, hi := m.Matches(b)
		out.MaskHits[i][0] |= lo
		out.MaskHits[i][1] |= hi
	}
}

func asciiMask2(b []byte) (m0, m1 uint64) {
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c < 64 {
			m0 |= uint64(1) << c
		} else if c < 128 {
			m1 |= uint64(1) << (c - 64)
		}
	}
	return
}

func (p *WireFormatPlan) evalAllMasked(sample []byte, m0, m1 uint64, cache *regionViewCache, checkAuthority bool, memo *referenceViewMemo, out *WireFormatFacts) {
	tb := trimASCIISpace(sample)
	if len(tb) < 4 {
		return
	}

	// 1. Detect text/wire container formats first (O(1) prefix/delimiter checks).
	if isPHPSerializedObject(tb) {
		out.Formats |= WireFmtPHP
	} else if isPHPSerializedArray(tb) {
		out.Formats |= WireFmtPHPArray
	} else if m0&(uint64(1)<<':'|uint64(1)<<'"') == (uint64(1)<<':'|uint64(1)<<'"') &&
		m0&(uint64(0x3ff)<<'0') != 0 &&
		m1&(uint64(1)<<('{'-64)) != 0 &&
		hasEmbeddedPHPObject(tb) {
		out.Formats |= WireFmtPHP
	}
	if tb[0] == '<' && m0&(uint64(1)<<'>') != 0 && bytes.IndexByte(tb, '>') > 2 {
		out.Formats |= WireFmtXML
	} else if tb[0] == '<' && (hasPrefixFoldASCII(tb, "<?xml") || hasPrefixFoldASCII(tb, "<!doctype")) {
		out.Formats |= WireFmtXML
	}
	if m0&(uint64(1)<<'!') != 0 && (bytes.Index(tb, []byte("!!")) >= 0 || bytes.Index(tb, []byte("!ruby/")) >= 0) {
		out.Formats |= WireFmtYAML
	}
	if (tb[0] == 'c' || tb[0] == '(') && m0&(uint64(1)<<'\n') != 0 {
		out.Formats |= WireFmtPickle
	}

	// 2. Compact JWS (`eyJ<hdr>.<payload>.<sig>`)
	const eyJMask1 = (uint64(1) << ('e' - 64)) | (uint64(1) << ('y' - 64)) | (uint64(1) << ('J' - 64))
	if m0&(uint64(1)<<'.') != 0 && m1&eyJMask1 == eyJMask1 && bytes.IndexByte(tb, '.') > 6 {
		if pos := bytes.Index(tb, []byte("eyJ")); pos >= 0 {
			p.evalCompactJWSAt(tb, pos, cache, out)
		}
	}

	// 3. Binary / Base64 / Hex / Gzip / Zlib containers
	p.evalBinaryMasked(tb, m0, m1, cache, out)

	// 4. Match ONLY masks whose format gate is satisfied (or ungated slots).
	mask4 := [4]uint64{m0, m1, ^uint64(0), ^uint64(0)}
	if m0|m1 != 0 {
		p.matchGatedMasksMasked(tb, out.Formats, &mask4, out)
	} else {
		p.matchGatedMasks(tb, out.Formats, false, out)
	}

	// 5. Optional RFC 3986 authority differential
	if checkAuthority {
		p.evalAuthorityDiff(tb, len(sample), m0, memo, out)
	}
}

func (p *WireFormatPlan) evalCompactJWSAt(sample []byte, pos int, cache *regionViewCache, out *WireFormatFacts) {
	tok := sample[pos:]
	var dotPos [3]int
	dots, end := 0, 0
	for end < len(tok) {
		c := tok[end]
		if c == '.' {
			if dots < 3 {
				dotPos[dots] = end
			}
			dots++
			end++
			continue
		}
		if isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '=' {
			end++
			continue
		}
		break
	}
	if dots != 2 || dotPos[0] < 8 || dotPos[1] <= dotPos[0]+4 {
		return
	}
	hdrPart := tok[:dotPos[0]]
	payloadPart := tok[dotPos[0]+1 : dotPos[1]]
	if !bytes.HasPrefix(payloadPart, []byte("eyJ")) {
		return
	}
	if len(hdrPart) > 1024 {
		return
	}
	if cache != nil {
		p.evalCompactJWSBuf(sample, tok, dotPos, end, cache.b64Buf[:1024], cache.b64Buf[1024:2048], cache.b64Buf[2048:3072], out)
		return
	}
	var decBuf [1024]byte
	var lowerBuf [1024]byte
	var payBuf [1024]byte
	p.evalCompactJWSBuf(sample, tok, dotPos, end, decBuf[:], lowerBuf[:], payBuf[:], out)
}

func (p *WireFormatPlan) evalCompactJWSBuf(sample, tok []byte, dotPos [3]int, end int, decBuf, lowerBuf, payBuf []byte, out *WireFormatFacts) {
	hdrPart := tok[:dotPos[0]]
	sigPart := tok[dotPos[1]+1 : end]
	n, err := base64.RawURLEncoding.Decode(decBuf, bytes.TrimRight(hdrPart, "="))
	if err != nil || n < 6 {
		return
	}
	hdr := decBuf[:n]
	if hdr[0] != '{' || hdr[n-1] != '}' {
		return
	}
	for i := 0; i < n; i++ {
		c := hdr[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		lowerBuf[i] = c
	}
	lowerHdr := lowerBuf[:n]
	algIdx := bytes.Index(lowerHdr, []byte(`"alg"`))
	if algIdx < 0 {
		return
	}
	algVal := trimASCIISpace(extractJSONStringValue(hdr[algIdx+5:]))
	if len(algVal) == 0 {
		return
	}
	out.Formats |= WireFmtCompactJWS
	out.JWS.ValidStructure = true
	out.JWS.EmptySignature = len(sigPart) == 0
	if eqFoldASCIIBytes(algVal, "none") {
		out.JWS.AlgIsNone = true
	}
	if idx := bytes.Index(lowerHdr, []byte(`"kid"`)); idx >= 0 {
		out.JWS.HasKeyID = true
		if val := extractJSONStringValue(hdr[idx+5:]); len(val) > 0 && p.spec.JWSKeyIDMask != nil {
			lo, _ := p.spec.JWSKeyIDMask.Matches(val)
			out.JWS.KeyIDMaskBits |= lo
		}
	}
	for _, key := range [...]string{`"jku"`, `"x5u"`} {
		if idx := bytes.Index(lowerHdr, []byte(key)); idx >= 0 {
			out.JWS.HasRemoteKeyURL = true
			if val := extractJSONStringValue(hdr[idx+len(key):]); len(val) > 0 && p.spec.JWSURLMask != nil {
				lo, _ := p.spec.JWSURLMask.Matches(val)
				out.JWS.URLMaskBits |= lo
			}
		}
	}
	if p.spec.JWSSampleMask != nil && (out.JWS.EmptySignature || out.JWS.AlgIsNone || out.JWS.HasKeyID || out.JWS.HasRemoteKeyURL) {
		lo, _ := p.spec.JWSSampleMask.Matches(sample)
		out.JWS.SampleMaskBits |= lo
		payPart := tok[dotPos[0]+1 : dotPos[1]]
		if len(payPart) >= 4 && len(payPart) <= 1024 {
			if pn, err := base64.RawURLEncoding.Decode(payBuf, bytes.TrimRight(payPart, "=")); err == nil && pn > 0 {
				plo, _ := p.spec.JWSSampleMask.Matches(payBuf[:pn])
				out.JWS.SampleMaskBits |= plo
			}
		}
	}
}

type wireB64Prefix struct {
	text []byte
	m0   uint64
	m1   uint64
}

var wireEmbeddedB64Prefixes = func() [9]wireB64Prefix {
	raw := [9]string{"rO0AB", "H4sI", "eJx", "Tzo", "YTo", "gASV", "BAh", "/wEP", "/wEY"}
	var out [9]wireB64Prefix
	for i, s := range raw {
		b := []byte(s)
		m0, m1 := asciiMask2(b)
		out[i] = wireB64Prefix{text: b, m0: m0, m1: m1}
	}
	return out
}()

func (p *WireFormatPlan) evalBinaryMasked(sample []byte, m0, m1 uint64, cache *regionViewCache, out *WireFormatFacts) {
	p.inspectBinary(sample, 0, cache, out)
	if len(sample) >= 8 {
		c0 := sample[0] | 32
		if c0 == 'a' || c0 == '\\' || c0 == ' ' || c0 == '\t' {
			if hn := decodeSpacedHexPrefix(sample, cache.hexBuf[:]); hn >= 4 &&
				cache.hexBuf[0] == 0xac && cache.hexBuf[1] == 0xed && cache.hexBuf[2] == 0x00 && cache.hexBuf[3] == 0x05 {
				out.Formats |= WireFmtHexWrapped | WireFmtJava
				p.inspectBinary(cache.hexBuf[:hn], 1, cache, out)
			}
		}
	}
	// Base64-encoded binary container prefixes (Java/Gzip/Zlib/PHP/Pickle/Ruby/.NET),
	// gated in O(1) by exact-case ASCII presence bitmasks and Base64 token boundaries.
	embeddedDecoded := false
	if len(sample) >= 12 {
		for i := range wireEmbeddedB64Prefixes {
			pfx := &wireEmbeddedB64Prefixes[i]
			if (m0&pfx.m0) != pfx.m0 || (m1&pfx.m1) != pfx.m1 {
				continue
			}
			for searchPos := 0; searchPos+12 <= len(sample); {
				rel := bytes.Index(sample[searchPos:], pfx.text)
				if rel < 0 {
					break
				}
				idx := searchPos + rel
				searchPos = idx + 1
				if idx > 0 && pfx.text[0] != '/' {
					pb := sample[idx-1]
					if isAlphaASCII(pb) || (pb >= '0' && pb <= '9') || pb == '+' || pb == '/' || pb == '-' || pb == '_' {
						if !(idx >= 3 && sample[idx-3] == '%' && ASCIIHexValue(sample[idx-2]) >= 0 && ASCIIHexValue(pb) >= 0) {
							continue
						}
					}
				}
				if len(sample)-idx < 12 {
					break
				}
				end := idx
				for end < len(sample) && end-idx < len(cache.b64Buf) {
					c := sample[end]
					if isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' || c == '-' || c == '_' {
						end++
						continue
					}
					break
				}
				if bn := decodeCleanB64Prefix(sample[idx:end], cache.b64Buf[:]); bn >= 4 {
					prevFmt := out.Formats
					p.inspectBinary(cache.b64Buf[:bn], 1, cache, out)
					if out.Formats != prevFmt {
						out.Formats |= WireFmtBase64Wrapped
						embeddedDecoded = true
						break
					}
				}
			}
		}
	}
	const wfB64SpaceM0 = uint64(0x3ff<<'0') | (1 << '+') | (1 << '-') | (1 << '/') | (1 << '=') | (1 << ' ') | (1 << '\t') | (1 << '\r') | (1 << '\n')
	const wfB64SpaceM1 = uint64(0x3ffffff<<('A'-64)) | uint64(0x3ffffff<<('a'-64)) | (1 << ('_' - 64))
	if !embeddedDecoded && len(sample) >= 8 && len(sample) <= len(cache.b64Buf) && (out.Formats&(WireFmtXML|WireFmtYAML|WireFmtCompactJWS) == 0) &&
		(m0&^wfB64SpaceM0)|(m1&^wfB64SpaceM1) == 0 {
		if bn := decodeCleanB64Prefix(sample, cache.b64Buf[:]); bn >= 4 {
			prevFmt := out.Formats
			p.inspectBinary(cache.b64Buf[:bn], 1, cache, out)
			if out.Formats != prevFmt {
				out.Formats |= WireFmtBase64Wrapped
			}
		}
	}
}

func (p *WireFormatPlan) inspectBinary(b []byte, layer uint8, cache *regionViewCache, out *WireFormatFacts) {
	if len(b) < 4 {
		return
	}
	// Decompress Gzip / Zlib using pooled readers (zero steady-state heap allocs).
	if layer < 2 && isPlausibleCompressedHeader(b) {
		out.Formats |= WireFmtCompressed
		if dec := decompressBoundedPooled(b, cache, p.spec.MaxDecompBytes); len(dec) >= 4 {
			p.inspectBinary(dec, layer+1, cache, out)
			return
		}
	}
	if layer > out.Layer {
		out.Layer = layer
	}
	switch {
	case b[0] == 0xac && b[1] == 0xed && b[2] == 0x00 && b[3] == 0x05:
		out.Formats |= WireFmtJava
	case b[0] == 0x00 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00 && len(b) >= 17 && b[4] == 0xff && b[5] == 0xff && b[6] == 0xff && b[7] == 0xff:
		out.Formats |= WireFmtDotNet
	case b[0] == 0xff && b[1] == 0x01 && len(b) >= 8:
		out.Formats |= WireFmtDotNet
	case b[0] == 0x80 && b[1] >= 0x02 && b[1] <= 0x05:
		out.Formats |= WireFmtPickle
	case b[0] == 0x04 && b[1] == 0x08 && len(b) >= 4 && isRubyMarshalTag(b[2]):
		out.Formats |= WireFmtRuby
	case (b[0] == 'H' || b[0] == 'C' || b[0] == 'c') && b[1] == 0x02 && b[2] == 0x00 && len(b) >= 12:
		out.Formats |= WireFmtHessian
	case isPHPSerializedObject(b):
		out.Formats |= WireFmtPHP
	case isPHPSerializedArray(b):
		out.Formats |= WireFmtPHPArray
	}
	if layer > 0 && out.Formats != 0 {
		p.matchGatedMasks(b, out.Formats, false, out)
	}
}

func isRubyMarshalTag(c byte) bool {
	switch c {
	case 'o', 'u', 'U', 'c', '[', '{', 'I', 'e', 'S', ':', '/', 'C', 'l', '"':
		return true
	}
	return false
}

func isPHPSerializedObject(b []byte) bool {
	if len(b) < 8 || (b[0] != 'O' && b[0] != 'o' && b[0] != 'C' && b[0] != 'c') || b[1] != ':' {
		return false
	}
	i := 2
	if i < len(b) && b[i] == '+' {
		i++
	}
	dStart := i
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		i++
	}
	return i > dStart && i+3 < len(b) && b[i] == ':' && b[i+1] == '"'
}

func hasEmbeddedPHPObject(b []byte) bool {
	for pos := 1; pos+7 <= len(b); {
		rel := bytes.IndexByte(b[pos:], ':')
		if rel < 0 {
			return false
		}
		colon := pos + rel
		pos = colon + 1
		i := colon - 1
		if i+8 > len(b) {
			return false
		}
		c := b[i]
		if (c == 'O' || c == 'o' || c == 'C' || c == 'c') &&
			(i == 0 || b[i-1] == '{' || b[i-1] == ';' || b[i-1] == '"' || b[i-1] == '\'' || b[i-1] == ' ' || b[i-1] == '=') {
			if isPHPSerializedObject(b[i:]) {
				return true
			}
		}
	}
	return false
}

func isPHPSerializedArray(b []byte) bool {
	if len(b) < 6 || b[0] != 'a' || b[1] != ':' {
		return false
	}
	i := 2
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		i++
	}
	return i > 2 && i+2 < len(b) && b[i] == ':' && b[i+1] == '{' && bytes.IndexByte(b[i+2:], '}') >= 0
}

func extractJSONStringValue(b []byte) []byte {
	i := 0
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == ':') {
		i++
	}
	if i >= len(b) || b[i] != '"' {
		return nil
	}
	i++
	start := i
	for i < len(b) && b[i] != '"' {
		if b[i] == '\\' && i+1 < len(b) {
			i += 2
			continue
		}
		i++
	}
	if i >= len(b) {
		return nil
	}
	return b[start:i]
}

func isPlausibleCompressedHeader(b []byte) bool {
	if len(b) >= 18 && b[0] == 0x1f && b[1] == 0x8b && b[2] == 0x08 && (b[3]&0xe0) == 0 {
		return true
	}
	if len(b) >= 10 && b[0] == 0x78 && (b[1] == 0x9c || b[1] == 0xda || b[1] == 0x01) {
		btype := (b[2] >> 1) & 3
		if btype == 3 {
			return false
		}
		if btype == 0 {
			if len(b) < 7 {
				return false
			}
			ln := uint16(b[3]) | (uint16(b[4]) << 8)
			nln := uint16(b[5]) | (uint16(b[6]) << 8)
			if ln != ^nln {
				return false
			}
		}
		return true
	}
	return false
}

func decompressBoundedPooled(b []byte, cache *regionViewCache, limit int) []byte {
	if cache == nil || limit <= 0 {
		return nil
	}
	if limit > len(cache.decompBuf) {
		limit = len(cache.decompBuf)
	}
	var r io.Reader
	isGzip := len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
	if isGzip {
		cache.br.Reset(b)
		if err := cache.gzipR.Reset(&cache.br); err != nil {
			cache.br.Reset(nil)
			return nil
		}
		cache.gzipR.Multistream(false)
		r = &cache.gzipR
	} else {
		if len(b) < 3 {
			return nil
		}
		cache.br.Reset(b[2:])
		if cache.flateR == nil {
			cache.flateR = flate.NewReader(&cache.br)
		} else if zr, ok := cache.flateR.(flate.Resetter); !ok || zr.Reset(&cache.br, nil) != nil {
			cache.br.Reset(nil)
			return nil
		}
		r = cache.flateR
	}
	total := 0
	for total < limit {
		n, err := r.Read(cache.decompBuf[total:limit])
		total += n
		if err != nil || n == 0 {
			break
		}
	}
	if isGzip {
		_ = cache.gzipR.Close()
	} else if cache.flateR != nil {
		_ = cache.flateR.Close()
	}
	cache.br.Reset(nil)
	return cache.decompBuf[:total]
}

func decodeSpacedHexPrefix(src, dst []byte) int {
	n := 0
	for i := 0; i < len(src) && n < len(dst); {
		if src[i] == ' ' || src[i] == ':' || src[i] == '-' || src[i] == '\t' {
			i++
			continue
		}
		if src[i] == '\\' && i+3 < len(src) && (src[i+1] == 'x' || src[i+1] == 'X') {
			hi, lo := ASCIIHexValue(src[i+2]), ASCIIHexValue(src[i+3])
			if (hi | lo) < 0 {
				break
			}
			dst[n] = byte((hi << 4) | lo)
			n++
			i += 4
			continue
		}
		if i+1 >= len(src) {
			break
		}
		hi, lo := ASCIIHexValue(src[i]), ASCIIHexValue(src[i+1])
		if (hi | lo) < 0 {
			break
		}
		dst[n] = byte((hi << 4) | lo)
		n++
		i += 2
	}
	return n
}

func decodeCleanB64Prefix(src, dst []byte) int {
	clean := trimASCIISpace(src)
	if len(clean) < 8 || len(clean) > len(dst) {
		return 0
	}
	// Quick alphabet validation
	hasURL, hasStd := false, false
	for _, c := range clean {
		if isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '=' {
			continue
		}
		if c == '+' || c == '/' {
			hasStd = true
			continue
		}
		if c == '-' || c == '_' {
			hasURL = true
			continue
		}
		return 0
	}
	if hasURL && hasStd {
		return 0
	}
	enc := base64.StdEncoding
	if hasURL {
		enc = base64.RawURLEncoding
		clean = bytes.TrimRight(clean, "=")
		if len(clean) < 8 || len(clean)&3 == 1 {
			return 0
		}
	} else if len(clean)&3 != 0 {
		enc = base64.RawStdEncoding
		clean = bytes.TrimRight(clean, "=")
		if len(clean) < 8 || len(clean)&3 == 1 {
			return 0
		}
	}
	n, err := enc.Decode(dst, clean)
	if err != nil || n < 4 {
		return 0
	}
	return n
}
