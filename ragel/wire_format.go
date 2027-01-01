package ragel

import (
	"bytes"
	"encoding/base64"
	"io"
	"sync"

	"github.com/klauspost/compress/flate"
	"github.com/klauspost/compress/gzip"
)

// WireFormatBits is a caller-defined bitmask of matched structural container
// slots plus generic RFC framing flags (CompactJWS, Compressed, Base64Wrapped,
// HexWrapped). Minirehs itself attaches no vendor or security semantics to
// WireFmtSlot0..WireFmtSlot8; callers declare all container signatures via
// WireContainerSpec.
type WireFormatBits uint32

const (
	WireFmtSlot0 WireFormatBits = 1 << iota
	WireFmtSlot1
	WireFmtSlot2
	WireFmtSlot3
	WireFmtSlot4
	WireFmtSlot5
	WireFmtSlot6
	WireFmtSlot7
	WireFmtSlot8
	WireFmtCompactJWS
	WireFmtCompressed
	WireFmtBase64Wrapped
	WireFmtHexWrapped
)

// Compatibility bit aliases retained for existing callers migrating to
// WireFmtSlot0..WireFmtSlot8. All container signatures are supplied by the
// caller through WireFormatSpec.Containers or WireFormatPlan.WithContainers.
const (
	WireFmtJava     = WireFmtSlot0
	WireFmtDotNet   = WireFmtSlot1
	WireFmtPHP      = WireFmtSlot2
	WireFmtPHPArray = WireFmtSlot3
	WireFmtPickle   = WireFmtSlot4
	WireFmtRuby     = WireFmtSlot5
	WireFmtHessian  = WireFmtSlot6
	WireFmtXML      = WireFmtSlot7
	WireFmtYAML     = WireFmtSlot8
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

// WireBinaryRule declaratively matches a binary framing header in raw,
// hex-decoded, Base64-decoded, or decompressed byte streams.
type WireBinaryRule struct {
	Format    WireFormatBits
	MinLen    int
	LeadSet   [4]uint64 // optional allowed byte-0 bitset when non-zero
	PrefixOff int       // byte offset for Prefix (0 default; e.g. 1 with LeadSet)
	Prefix    []byte    // exact bytes required at PrefixOff
	ByteAt    int       // optional additional byte offset (>0) to constrain
	ByteMin   byte      // inclusive range lower bound at ByteAt when ByteMax > 0
	ByteMax   byte      // inclusive range upper bound at ByteAt when ByteMax > 0
	ByteSet   [4]uint64 // optional allowed bitset at ByteAt when non-zero
	SubOffset int       // optional secondary fixed-sequence offset (>0)
	SubBytes  []byte    // exact bytes required at SubOffset
}

// WireHexRule declaratively matches a spaced/escaped hexadecimal prefix and
// delegates the decoded binary payload to binary/container inspection.
type WireHexRule struct {
	Format        WireFormatBits
	MinLen        int
	LeadSet       [4]uint64 // allowed raw byte-0 set (after ASCII trim)
	DecodedPrefix []byte    // required decoded leading bytes
}

// WireTextRuleKind selects a purely structural text-container recognizer.
type WireTextRuleKind uint8

const (
	// WireTextColonLenQuoted matches `<lead>:<[+]digits>:"` at offset 0 (len>=8).
	WireTextColonLenQuoted WireTextRuleKind = iota + 1
	// WireTextColonLenBraced matches `<lead>:<digits>:{...}` at offset 0 (len>=6).
	WireTextColonLenBraced
	// WireTextEmbeddedColonLenQuoted scans for `<lead>:<[+]digits>:"` preceded
	// by offset 0 or a byte in PreBoundarySet, gated by `:`, `"`, digit, and
	// optional NeedByte presence bits.
	WireTextEmbeddedColonLenQuoted
	// WireTextAngleMarkup matches `<...>` (closing `>` after index 2) or `<`
	// followed by any ASCII case-folded prefix in FoldPrefixes.
	WireTextAngleMarkup
	// WireTextMarkerSet matches when NeedByte is present in the ASCII mask and
	// any literal in Markers occurs in the trimmed sample.
	WireTextMarkerSet
	// WireTextLeadWithByte matches when byte 0 is in LeadSet and NeedByte is
	// present in the ASCII mask.
	WireTextLeadWithByte
)

// WireTextRule declaratively configures one structural text container check.
type WireTextRule struct {
	Kind           WireTextRuleKind
	Format         WireFormatBits
	SkipIfFormats  WireFormatBits // skip this rule if any of these bits are already set
	CheckUnpacked  bool           // also evaluate after hex/Base64/compression unpacking
	AllowPlus      bool           // allow optional '+' before digits in ColonLenQuoted
	NeedByte       byte           // required ASCII byte in presence mask (when non-zero)
	LeadSet        [4]uint64      // allowed leading byte set
	PreBoundarySet [4]uint64      // allowed preceding boundary byte set (embedded scan)
	FoldPrefixes   []string       // lowercase ASCII prefixes for AngleMarkup
	Markers        []string       // exact substring markers for MarkerSet
}

// WireContainerSpec declaratively defines all caller-supplied binary, hex,
// Base64-embedded, and text wire container recognizers.
type WireContainerSpec struct {
	BinaryRules           []WireBinaryRule
	HexRules              []WireHexRule
	TextRules             []WireTextRule
	EncodedPrefixes       []string       // exact-case Base64 token prefixes to probe inside text
	SkipPureBase64Formats WireFormatBits // skip whole-buffer Base64 decode when any of these bits matched
	EnableCompactJWS      bool           // enable RFC 7515 Compact JWS structural inspection
}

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
	Containers     WireContainerSpec
	MaxBytes       int
	MaxDecompBytes int
}

type compiledBinaryRule struct {
	format       WireFormatBits
	minLen       int
	hasLeadSet   bool
	leadSet      [4]uint64
	prefixOff    int
	prefix       []byte
	byteAt       int
	hasByteRange bool
	byteMin      byte
	byteMax      byte
	hasByteSet   bool
	byteSet      [4]uint64
	subOffset    int
	subBytes     []byte
}

type compiledHexRule struct {
	format        WireFormatBits
	minLen        int
	leadSet       [4]uint64
	decodedPrefix []byte
}

type compiledTextRule struct {
	kind           WireTextRuleKind
	format         WireFormatBits
	skipIfFormats  WireFormatBits
	checkUnpacked  bool
	allowPlus      bool
	needByte       byte
	leadSet        [4]uint64
	preBoundarySet [4]uint64
	foldPrefixes   []string
	markers        [][]byte
}

type wireB64Prefix struct{ text []byte }

// WireFormatPlan is an immutable descriptor for ObserveContainers.
type WireFormatPlan struct {
	spec            WireFormatSpec
	binaryRules     []compiledBinaryRule
	hexRules        []compiledHexRule
	textRules       []compiledTextRule
	b64Prefixes     []wireB64Prefix
	skipPureB64Mask WireFormatBits
	jwsEnabled      bool
	soloOnce        sync.Once
	soloEnv         *envelopeProgram
	soloAC          acDFA
}

// RFC 7515 §3.1 / RFC 8259: 3-byte Base64URL opening of a JSON object whose
// first member starts with an ASCII lowercase key (e.g. `{"alg"`).
var (
	rfc7515ObjPrefix = []byte(base64.RawURLEncoding.EncodeToString([]byte(`{"a`))[:3])
)

func CompileWireFormatPlan(spec WireFormatSpec) (*WireFormatPlan, error) {
	if spec.MaxBytes <= 0 {
		spec.MaxBytes = 16384
	}
	if spec.MaxDecompBytes <= 0 || spec.MaxDecompBytes > 16384 {
		spec.MaxDecompBytes = 16384
	}
	p := &WireFormatPlan{
		spec:            spec,
		skipPureB64Mask: spec.Containers.SkipPureBase64Formats | WireFmtCompactJWS,
		jwsEnabled:      spec.Containers.EnableCompactJWS || spec.JWSKeyIDMask != nil || spec.JWSURLMask != nil || spec.JWSSampleMask != nil,
	}
	if len(spec.Containers.BinaryRules) > 0 {
		p.binaryRules = make([]compiledBinaryRule, 0, len(spec.Containers.BinaryRules))
		for _, r := range spec.Containers.BinaryRules {
			if r.Format == 0 {
				continue
			}
			minLen := r.MinLen
			if minLen < 4 {
				minLen = 4
			}
			var pfx []byte
			if len(r.Prefix) > 0 {
				pfx = append([]byte(nil), r.Prefix...)
			}
			var sub []byte
			if len(r.SubBytes) > 0 {
				sub = append([]byte(nil), r.SubBytes...)
			}
			p.binaryRules = append(p.binaryRules, compiledBinaryRule{
				format:       r.Format,
				minLen:       minLen,
				hasLeadSet:   (r.LeadSet[0] | r.LeadSet[1] | r.LeadSet[2] | r.LeadSet[3]) != 0,
				leadSet:      r.LeadSet,
				prefixOff:    r.PrefixOff,
				prefix:       pfx,
				byteAt:       r.ByteAt,
				hasByteRange: r.ByteMax > 0 && r.ByteMin <= r.ByteMax,
				byteMin:      r.ByteMin,
				byteMax:      r.ByteMax,
				hasByteSet:   (r.ByteSet[0] | r.ByteSet[1] | r.ByteSet[2] | r.ByteSet[3]) != 0,
				byteSet:      r.ByteSet,
				subOffset:    r.SubOffset,
				subBytes:     sub,
			})
		}
	}
	if len(spec.Containers.HexRules) > 0 {
		p.hexRules = make([]compiledHexRule, 0, len(spec.Containers.HexRules))
		for _, r := range spec.Containers.HexRules {
			if r.Format == 0 || len(r.DecodedPrefix) == 0 {
				continue
			}
			minLen := r.MinLen
			if minLen < len(r.DecodedPrefix)*2 {
				minLen = len(r.DecodedPrefix) * 2
			}
			p.hexRules = append(p.hexRules, compiledHexRule{
				format:        r.Format,
				minLen:        minLen,
				leadSet:       r.LeadSet,
				decodedPrefix: append([]byte(nil), r.DecodedPrefix...),
			})
		}
	}
	if len(spec.Containers.TextRules) > 0 {
		p.textRules = make([]compiledTextRule, 0, len(spec.Containers.TextRules))
		for _, r := range spec.Containers.TextRules {
			if r.Format == 0 || r.Kind == 0 {
				continue
			}
			cr := compiledTextRule{
				kind:           r.Kind,
				format:         r.Format,
				skipIfFormats:  r.SkipIfFormats,
				checkUnpacked:  r.CheckUnpacked,
				allowPlus:      r.AllowPlus,
				needByte:       r.NeedByte,
				leadSet:        r.LeadSet,
				preBoundarySet: r.PreBoundarySet,
			}
			if len(r.FoldPrefixes) > 0 {
				cr.foldPrefixes = append([]string(nil), r.FoldPrefixes...)
			}
			if len(r.Markers) > 0 {
				cr.markers = make([][]byte, len(r.Markers))
				for i, m := range r.Markers {
					cr.markers[i] = []byte(m)
				}
			}
			p.textRules = append(p.textRules, cr)

		}
	}
	if len(spec.Containers.EncodedPrefixes) > 0 {
		p.b64Prefixes = make([]wireB64Prefix, 0, len(spec.Containers.EncodedPrefixes))
		for _, s := range spec.Containers.EncodedPrefixes {
			if len(s) == 0 {
				continue
			}
			p.b64Prefixes = append(p.b64Prefixes, wireB64Prefix{text: []byte(s)})
		}
	}
	return p, nil
}

// WithContainers returns a new immutable WireFormatPlan keeping all masks,
// format gates, JWS masks, reference plan, and limits from p while binding the
// supplied declarative WireContainerSpec.
func (p *WireFormatPlan) WithContainers(c WireContainerSpec) *WireFormatPlan {
	var spec WireFormatSpec
	if p != nil {
		spec = p.spec
	}
	spec.Containers = c
	next, err := CompileWireFormatPlan(spec)
	if err != nil {
		return p
	}
	return next
}

// WireFormatFacts holds purely structural wire-format findings and caller mask hits.
type WireFormatFacts struct {
	Formats   WireFormatBits
	Layer     uint8
	MaskHits  [WireFormatMaxMasks][2]uint64
	JWS       CompactJWSFacts
	Authority AuthorityDiffFacts
}

func asciiMaskHas(m0, m1 uint64, b byte) bool {
	if b < 64 {
		return m0&(uint64(1)<<b) != 0
	}
	if b < 128 {
		return m1&(uint64(1)<<(b-64)) != 0
	}
	return false
}

func byteInMask4(mask *[4]uint64, b byte) bool {
	return mask[b>>6]&(uint64(1)<<(b&63)) != 0
}

func headerMatches(b []byte, r *compiledBinaryRule) bool {
	if r.hasLeadSet && !byteInMask4(&r.leadSet, b[0]) {
		return false
	}
	if len(r.prefix) > 0 {
		if r.prefixOff+len(r.prefix) > len(b) || !bytes.Equal(b[r.prefixOff:r.prefixOff+len(r.prefix)], r.prefix) {
			return false
		}
	}
	if r.byteAt > 0 {
		if r.byteAt >= len(b) {
			return false
		}
		c := b[r.byteAt]
		if r.hasByteRange && (c < r.byteMin || c > r.byteMax) {
			return false
		}
		if r.hasByteSet && !byteInMask4(&r.byteSet, c) {
			return false
		}
	}
	if len(r.subBytes) > 0 {
		if r.subOffset+len(r.subBytes) > len(b) || !bytes.Equal(b[r.subOffset:r.subOffset+len(r.subBytes)], r.subBytes) {
			return false
		}
	}
	return true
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

type envelopeInflater struct {
	decompBuf [16384]byte
	br        bytes.Reader
	gzipR     gzip.Reader
	flateR    io.ReadCloser
}

func decompressBoundedPooled(b []byte, cache *envelopeInflater, limit int) []byte {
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
