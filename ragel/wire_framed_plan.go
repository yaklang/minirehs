package ragel

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// OffsetCheck asserts an exact byte slice at a fixed byte offset within a container.
type OffsetCheck struct {
	Offset int
	Bytes  []byte
}

// BinaryEnvelopeRule declares structural envelope bounds for one binary container format.
type BinaryEnvelopeRule struct {
	ID                int
	MinLen            int
	Prefix            []byte
	Suffix            []byte
	OffsetChecks      []OffsetCheck
	HasLEUint32Len    bool
	LEUint32LenOffset int
	LEUint32LenDelta  int
}

// BinaryEnvelopeSpec configures a compiled BinaryEnvelopePlan.
type BinaryEnvelopeSpec struct {
	Rules []BinaryEnvelopeRule
}

// BinaryEnvelopePlan verifies fixed binary container framing (magic prefix, trailer
// suffix, interior magic checks, and optional little-endian payload length) in O(1).
type BinaryEnvelopePlan struct {
	rules   []BinaryEnvelopeRule
	byFirst [256][]int
	anyLead []int
}

// CompileBinaryEnvelopePlan snapshots and indexes caller-declared binary envelope rules.
func CompileBinaryEnvelopePlan(spec BinaryEnvelopeSpec) (*BinaryEnvelopePlan, error) {
	if len(spec.Rules) == 0 || len(spec.Rules) > 64 {
		return nil, errors.New("ragel: invalid binary envelope rule count")
	}
	p := &BinaryEnvelopePlan{
		rules: make([]BinaryEnvelopeRule, len(spec.Rules)),
	}
	for i, r := range spec.Rules {
		cp := BinaryEnvelopeRule{
			ID:                r.ID,
			MinLen:            r.MinLen,
			HasLEUint32Len:    r.HasLEUint32Len,
			LEUint32LenOffset: r.LEUint32LenOffset,
			LEUint32LenDelta:  r.LEUint32LenDelta,
		}
		if len(r.Prefix) > 0 {
			cp.Prefix = append([]byte(nil), r.Prefix...)
		}
		if len(r.Suffix) > 0 {
			cp.Suffix = append([]byte(nil), r.Suffix...)
		}
		if len(r.OffsetChecks) > 0 {
			cp.OffsetChecks = make([]OffsetCheck, len(r.OffsetChecks))
			for j, chk := range r.OffsetChecks {
				if chk.Offset < 0 || len(chk.Bytes) == 0 {
					return nil, errors.New("ragel: invalid binary envelope offset check")
				}
				cp.OffsetChecks[j] = OffsetCheck{
					Offset: chk.Offset,
					Bytes:  append([]byte(nil), chk.Bytes...),
				}
			}
		}
		if cp.HasLEUint32Len && cp.LEUint32LenOffset < 0 {
			return nil, errors.New("ragel: negative length offset in binary envelope rule")
		}
		p.rules[i] = cp
		if len(cp.Prefix) > 0 {
			p.byFirst[cp.Prefix[0]] = append(p.byFirst[cp.Prefix[0]], i)
		} else {
			p.anyLead = append(p.anyLead, i)
		}
	}
	return p, nil
}

func matchBinaryEnvelopeRule(r *BinaryEnvelopeRule, b []byte) bool {
	if len(b) < r.MinLen || len(b) < len(r.Prefix) || len(b) < len(r.Suffix) {
		return false
	}
	if len(r.Prefix) > 0 && !bytes.Equal(b[:len(r.Prefix)], r.Prefix) {
		return false
	}
	if len(r.Suffix) > 0 && !bytes.Equal(b[len(b)-len(r.Suffix):], r.Suffix) {
		return false
	}
	if r.HasLEUint32Len {
		off := r.LEUint32LenOffset
		if off+4 > len(b) || len(b) < r.LEUint32LenDelta {
			return false
		}
		if uint64(binary.LittleEndian.Uint32(b[off:off+4])) != uint64(len(b)-r.LEUint32LenDelta) {
			return false
		}
	}
	for _, chk := range r.OffsetChecks {
		if chk.Offset+len(chk.Bytes) > len(b) || !bytes.Equal(b[chk.Offset:chk.Offset+len(chk.Bytes)], chk.Bytes) {
			return false
		}
	}
	return true
}

// Match returns the first matching rule ID, or (0, false) when b matches no envelope.
func (p *BinaryEnvelopePlan) Match(b []byte) (int, bool) {
	if p == nil || len(b) == 0 {
		return 0, false
	}
	for _, idx := range p.byFirst[b[0]] {
		if matchBinaryEnvelopeRule(&p.rules[idx], b) {
			return p.rules[idx].ID, true
		}
	}
	for _, idx := range p.anyLead {
		if matchBinaryEnvelopeRule(&p.rules[idx], b) {
			return p.rules[idx].ID, true
		}
	}
	return 0, false
}

// WireBannerSpec declares protocol banner prefixes, interior markers, suffixes,
// and counted frame delimiters for single-pass wire stream classification.
type WireBannerSpec struct {
	Prefixes      []BytePattern
	Markers       []BytePattern
	Suffixes      []BytePattern
	CountedFrames []BytePattern
}

// WireBannerFacts reports the bitmasks and counted-frame total produced by Evaluate.
type WireBannerFacts struct {
	PrefixMask uint64
	MarkerMask uint64
	SuffixMask uint64
	FrameCount int
}

// WireBannerPlan is a compiled, zero-allocation wire banner and frame classifier.
type WireBannerPlan struct {
	prefixes *BytePatternPlan
	markers  *BytePatternPlan
	suffixes *BytePatternPlan
	frames   *BytePatternPlan
}

// CompileWireBannerPlan compiles all configured wire banner, marker, suffix,
// and frame-delimiter pattern groups.
func CompileWireBannerPlan(spec WireBannerSpec) (*WireBannerPlan, error) {
	p := &WireBannerPlan{}
	var err error
	if len(spec.Prefixes) > 0 {
		p.prefixes, err = CompileBytePatternPlan(BytePatternSpec{Patterns: spec.Prefixes})
		if err != nil {
			return nil, err
		}
	}
	if len(spec.Markers) > 0 {
		p.markers, err = CompileBytePatternPlan(BytePatternSpec{Patterns: spec.Markers})
		if err != nil {
			return nil, err
		}
	}
	if len(spec.Suffixes) > 0 {
		p.suffixes, err = CompileBytePatternPlan(BytePatternSpec{Patterns: spec.Suffixes})
		if err != nil {
			return nil, err
		}
	}
	if len(spec.CountedFrames) > 0 {
		p.frames, err = CompileBytePatternPlan(BytePatternSpec{Patterns: spec.CountedFrames})
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Evaluate inspects up to maxBytes of b (all of b when maxBytes <= 0) without
// allocating and returns all matched prefix, marker, suffix, and frame counts.
func (p *WireBannerPlan) Evaluate(b []byte, maxBytes int) WireBannerFacts {
	var f WireBannerFacts
	if p == nil || len(b) == 0 {
		return f
	}
	if maxBytes > 0 && len(b) > maxBytes {
		b = b[:maxBytes]
	}
	if p.prefixes != nil {
		f.PrefixMask = p.prefixes.MatchPrefix(b)
	}
	if p.markers != nil {
		f.MarkerMask = p.markers.Scan(b)
	}
	if p.suffixes != nil {
		f.SuffixMask = p.suffixes.MatchSuffix(b)
	}
	if p.frames != nil {
		f.FrameCount = p.frames.CountTotal(b)
	}
	return f
}

// MatchPrefix evaluates only the compiled prefix table against b.
func (p *WireBannerPlan) MatchPrefix(b []byte) uint64 {
	if p == nil || p.prefixes == nil {
		return 0
	}
	return p.prefixes.MatchPrefix(b)
}

// MatchSuffix evaluates only the compiled suffix table against b.
func (p *WireBannerPlan) MatchSuffix(b []byte) uint64 {
	if p == nil || p.suffixes == nil {
		return 0
	}
	return p.suffixes.MatchSuffix(b)
}
