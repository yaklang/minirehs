package ragel

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"io"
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
	Formats     WireFormatBits
	Layer       uint8
	MaskHits    [WireFormatMaxMasks][2]uint64
	JWS         CompactJWSFacts
	Authority   AuthorityDiffFacts
}

type wireFormatMemo struct {
	valid [2]bool
	plan  [2]*WireFormatPlan
	facts [2]WireFormatFacts
}

func (m *wireFormatMemo) reset() {
	m.valid = [2]bool{}
}

// EvalWireFormat probes binary/text wire serialization containers (Java/PHP/
// Pickle/Ruby/.NET/XML/YAML/CompactJWS/Gzip/Zlib/Base64/Hex) with zero steady-state
// heap allocations and matches caller-declared LiteralMasks over unpacked payloads.
func (o RegionOutput) EvalWireFormat(tr TrackKind, p *WireFormatPlan, checkAuthority bool) (WireFormatFacts, bool) {
	if p == nil {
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
	if !checkAuthority && d.views.wire.valid[slot] && d.views.wire.plan[slot] == p {
		return d.views.wire.facts[slot], true
	}
	vk := ViewRaw
	if tr == TrackDecoded {
		vk = ViewDecoded
	}
	data, _, _, _, ok := o.resolveView(ViewSpec{Kind: vk, MaxBytes: p.spec.MaxBytes})
	if !ok || len(data) < 4 {
		return WireFormatFacts{}, false
	}
	if len(data) > p.spec.MaxBytes {
		data = data[:p.spec.MaxBytes]
	}
	var out WireFormatFacts
	p.evalAll(data, d.views, checkAuthority, &out)
	if !checkAuthority {
		d.views.wire.valid[slot] = true
		d.views.wire.plan[slot] = p
		d.views.wire.facts[slot] = out
	}
	return out, true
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
	p.evalAll(data, o.delivery.views, checkAuthority, &out)
	return out, true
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

func (p *WireFormatPlan) evalAll(sample []byte, cache *regionViewCache, checkAuthority bool, out *WireFormatFacts) {
	tb := trimASCIISpace(sample)
	if len(tb) < 4 {
		return
	}

	// 1. Detect text/wire container formats first (O(1) prefix/delimiter checks).
	if isPHPSerializedObject(tb) {
		out.Formats |= WireFmtPHP
	} else if isPHPSerializedArray(tb) {
		out.Formats |= WireFmtPHPArray
	} else if bytes.IndexByte(tb, ':') > 0 && bytes.IndexByte(tb, '"') > 0 && bytes.IndexByte(tb, '{') > 0 && hasEmbeddedPHPObject(tb) {
		out.Formats |= WireFmtPHP
	}
	if tb[0] == '<' && bytes.IndexByte(tb, '>') > 2 {
		out.Formats |= WireFmtXML
	} else if hasPrefixFoldASCII(tb, "<?xml") || hasPrefixFoldASCII(tb, "<!doctype") {
		out.Formats |= WireFmtXML
	}
	if bytes.IndexByte(tb, '!') >= 0 && (bytes.Index(tb, []byte("!!")) >= 0 || bytes.Index(tb, []byte("!ruby/")) >= 0) {
		out.Formats |= WireFmtYAML
	}
	if (tb[0] == 'c' || tb[0] == '(') && bytes.IndexByte(tb, '\n') > 1 {
		out.Formats |= WireFmtPickle
	}

	// 2. Compact JWS (`eyJ<hdr>.<payload>.<sig>`)
	if bytes.IndexByte(tb, '.') > 6 && bytes.Index(tb, []byte("eyJ")) >= 0 {
		p.evalCompactJWS(tb, out)
	}

	// 3. Binary / Base64 / Hex / Gzip / Zlib containers
	p.evalBinary(tb, cache, out)

	// 4. Match ONLY masks whose format gate is satisfied (or ungated slots).
	p.matchGatedMasks(tb, out.Formats, false, out)

	// 5. Optional RFC 3986 authority differential
	if checkAuthority && p.spec.Reference != nil && bytes.IndexByte(tb, ':') >= 2 {
		rf := p.spec.Reference.Read(tb)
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

func (p *WireFormatPlan) evalCompactJWS(sample []byte, out *WireFormatFacts) {
	pos := bytes.Index(sample, []byte("eyJ"))
	if pos < 0 {
		return
	}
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
	sigPart := tok[dotPos[1]+1 : end]
	if len(hdrPart) > 1024 {
		return
	}
	var decBuf [1024]byte
	n, err := base64.RawURLEncoding.Decode(decBuf[:], bytes.TrimRight(hdrPart, "="))
	if err != nil || n < 6 {
		return
	}
	hdr := decBuf[:n]
	if hdr[0] != '{' || hdr[n-1] != '}' {
		return
	}
	var lowerBuf [1024]byte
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
	if p.spec.JWSSampleMask != nil {
		lo, _ := p.spec.JWSSampleMask.Matches(sample)
		out.JWS.SampleMaskBits |= lo
		payPart := tok[dotPos[0]+1 : dotPos[1]]
		if len(payPart) >= 4 && len(payPart) <= 1024 {
			var payBuf [1024]byte
			if pn, err := base64.RawURLEncoding.Decode(payBuf[:], bytes.TrimRight(payPart, "=")); err == nil && pn > 0 {
				plo, _ := p.spec.JWSSampleMask.Matches(payBuf[:pn])
				out.JWS.SampleMaskBits |= plo
			}
		}
	}
}

func (p *WireFormatPlan) evalBinary(sample []byte, cache *regionViewCache, out *WireFormatFacts) {
	p.inspectBinary(sample, 0, cache, out)
	if len(sample) >= 8 {
		if hn := decodeSpacedHexPrefix(sample, cache.hexBuf[:]); hn >= 4 &&
			cache.hexBuf[0] == 0xac && cache.hexBuf[1] == 0xed && cache.hexBuf[2] == 0x00 && cache.hexBuf[3] == 0x05 {
			out.Formats |= WireFmtHexWrapped | WireFmtJava
			p.inspectBinary(cache.hexBuf[:hn], 1, cache, out)
		}
	}
	// Base64-encoded binary container prefixes (Java/Gzip/Zlib/PHP/Pickle/Ruby/.NET),
	// including when embedded inside a surrounding structured parameter.
	embeddedDecoded := false
	for _, pfx := range [...][]byte{
		[]byte("rO0AB"), []byte("H4sI"), []byte("eJx"),
		[]byte("Tzo"), []byte("YTo"), []byte("gASV"),
		[]byte("BAh"), []byte("/wEP"), []byte("/wEY"),
	} {
		if idx := bytes.Index(sample, pfx); idx >= 0 && len(sample)-idx >= 12 {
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
				}
			}
		}
	}
	if !embeddedDecoded && len(sample) >= 8 && len(sample) <= len(cache.b64Buf) && (out.Formats&(WireFmtXML|WireFmtYAML|WireFmtCompactJWS) == 0) {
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
	if layer < 2 && ((b[0] == 0x1f && b[1] == 0x8b) || (b[0] == 0x78 && (b[1] == 0x9c || b[1] == 0xda || b[1] == 0x01))) {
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
	for i := 0; i+8 <= len(b); i++ {
		if (b[i] == 'O' || b[i] == 'o' || b[i] == 'C' || b[i] == 'c') && b[i+1] == ':' &&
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

func decompressBoundedPooled(b []byte, cache *regionViewCache, limit int) []byte {
	if cache == nil || limit <= 0 {
		return nil
	}
	if limit > len(cache.decompBuf) {
		limit = len(cache.decompBuf)
	}
	cache.br.Reset(b)
	var r io.Reader
	if b[0] == 0x1f && b[1] == 0x8b {
		if cache.gzipR == nil {
			gr, err := gzip.NewReader(&cache.br)
			if err != nil {
				return nil
			}
			cache.gzipR = gr
		} else if err := cache.gzipR.Reset(&cache.br); err != nil {
			return nil
		}
		r = cache.gzipR
	} else {
		if cache.zlibR == nil {
			zr, err := zlib.NewReader(&cache.br)
			if err != nil {
				return nil
			}
			cache.zlibR = zr
		} else if zr, ok := cache.zlibR.(zlib.Resetter); !ok || zr.Reset(&cache.br, nil) != nil {
			return nil
		}
		r = cache.zlibR
	}
	total := 0
	for total < limit {
		n, err := r.Read(cache.decompBuf[total:limit])
		total += n
		if err != nil {
			break
		}
	}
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
	hasURL := false
	for _, c := range clean {
		if isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '=' {
			continue
		}
		if c == '+' || c == '/' {
			continue
		}
		if c == '-' || c == '_' {
			hasURL = true
			continue
		}
		return 0
	}
	enc := base64.StdEncoding
	if hasURL {
		enc = base64.RawURLEncoding
		clean = bytes.TrimRight(clean, "=")
	} else if len(clean)%4 != 0 {
		enc = base64.RawStdEncoding
		clean = bytes.TrimRight(clean, "=")
	}
	n, err := enc.Decode(dst, clean)
	if err != nil || n < 4 {
		return 0
	}
	return n
}
