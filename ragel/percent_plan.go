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
	if p == nil {
		return nil, false
	}
	n := len(dst)
	out := dst[:cap(dst)]
	high := byte(0)
	for i := 0; i < len(src); i++ {
		x := p.literal[src[i]]
		if x == percentEscape {
			if i+2 < len(src) && (syntaxBytes[src[i+1]].hex|syntaxBytes[src[i+2]].hex) < 16 {
				x = p.escaped[syntaxBytes[src[i+1]].hex<<4|syntaxBytes[src[i+2]].hex]
				i += 2
			} else if p.options.AllowMalformed {
				x = p.escaped['%']
			} else {
				return out[:n], false
			}
		}
		if x >= percentReject {
			if x != percentKeep || len(out)-n < 3 {
				return out[:n], false
			}
			out[n], out[n+1], out[n+2] = '%', '0', '0'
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
	if sc == nil || p == nil {
		return nil, false
	}
	s := &sc.Stats
	if !s.SingleLayerURL || !s.HasDecoded || s.NormLen <= 0 || s.URLDecodedUpper ||
		s.RawByteMask[0]&(1<<'%') == 0 || s.NormByteMask == ([4]uint64{}) ||
		s.RawByteMask[1]&0x07fffffe != 0 || s.NormHighBytes != 0 || s.HighBytes != 0 ||
		s.RawByteMask[0]&1 != 0 || s.NormByteMask[0]&(1|1<<'%') != 0 ||
		s.BytesTotal-s.NormLen != 2*(s.URLEncBytes/3) || s.URLEncBytes < 3 ||
		s.NullBytes != 0 || s.Backslashes != 0 || s.CommentHits != 0 || s.HexUniEsc != 0 || s.HTMLEntCount != 0 ||
		s.QueryPlusDecoded != p.options.PlusAsSpace && s.RawByteMask[0]&(1<<'+') != 0 ||
		p.options.EscapedPlusAsSpace && s.NormByteMask[0]&(1<<'+') != 0 {
		return nil, false
	}
	for i, b := range s.NormByteMask {
		if p.options.Reject[i]&b != 0 {
			return nil, false
		}
	}
	return sc.NormBytes(), true
}
