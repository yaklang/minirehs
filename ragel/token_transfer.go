package ragel

import (
	"bytes"
	"errors"
)

// TransferSpec declares optional name=value framing for a bounded field.
// The name alphabet excludes '=', '%' and '+'. This permits reuse of the
// transport markers in the whole-field byte mask after removing the name.
// Reject restricts the decoded bytes, including the first three in a
// complete Base64 quartet. A leading hex byte can select a separate track.
type TransferSpec struct {
	KeyFirst, KeyRest     string
	MaxName, MinAssigned  int
	MaxPercent, MaxBase64 int
	Reject                [4]uint64
	HexLead               string
}

type TransferPlan struct {
	first, rest, hex                 [256]bool
	ok                               [256]bool
	firstOutput                      [64]bool
	maxName, minValue, maxPct, max64 int
	reject                           [4]uint64
}

func CompileTransferPlan(s TransferSpec) (*TransferPlan, error) {
	if s.MaxName < 0 || s.MinAssigned < 0 || s.MaxPercent < 0 || s.MaxBase64 < 0 ||
		s.MaxName > 0 && (s.MinAssigned == 0 || len(s.KeyFirst) == 0) {
		return nil, errors.New("ragel: invalid transfer limits")
	}
	p := &TransferPlan{maxName: s.MaxName, minValue: s.MinAssigned, maxPct: s.MaxPercent, max64: s.MaxBase64, reject: s.Reject}
	for i := range p.ok {
		p.ok[i] = s.Reject[i>>6]&(uint64(1)<<(i&63)) == 0
	}
	for i, ok := range p.ok {
		if ok {
			p.firstOutput[i>>2] = true
		}
	}
	for i := 0; i < len(s.HexLead); i++ {
		p.hex[s.HexLead[i]] = true
	}
	for _, set := range []struct {
		chars string
		dst   *[256]bool
	}{{s.KeyFirst, &p.first}, {s.KeyRest, &p.rest}} {
		for i := 0; i < len(set.chars); i++ {
			c := set.chars[i]
			if c == '=' || c == '%' || c == '+' {
				return nil, errors.New("ragel: transport marker in transfer name alphabet")
			}
			set.dst[c] = true
		}
	}
	return p, nil
}

// TransferKind describes the next projection, never a verdict.
type TransferKind uint8

const (
	NoTransfer TransferKind = iota
	PercentTransfer
	Base64Transfer
	HexTransfer
)

// TransferToken borrows an immutable, complete input. Only the first
// quartet or octet is committed during selection. Decode must still
// succeed before a caller treats the token as the requested encoding.
type TransferToken struct {
	body     []byte
	lead     [3]byte
	alphabet uint8
	kind     TransferKind
	start    int
}

func (t TransferToken) Kind() TransferKind     { return t.kind }
func (t TransferToken) Span() (start, end int) { return t.start, t.start + len(t.body) }
func (t TransferToken) Bytes() []byte          { return t.body }

// Allows accepts a complete output projection. Letter-case folding in
// the mask is only valid for a case-independent reject set.
func (p *TransferPlan) Allows(seen *[4]uint64) bool {
	return p != nil && seen != nil && (seen[0]&p.reject[0]|seen[1]&p.reject[1]|seen[2]&p.reject[2]|seen[3]&p.reject[3]) == 0
}

// Hex checks only the bounded prefix. An empty HexLead declines it.
func (p *TransferPlan) Hex(src []byte) TransferToken {
	if p == nil || len(src) < 2 || len(src)%2 != 0 {
		return TransferToken{}
	}
	h, ok := escapeOctet(src)
	if !ok || !p.hex[h] {
		return TransferToken{}
	}
	return TransferToken{body: src, lead: [3]byte{byte(h)}, kind: HexTransfer}
}

// tokenSextets combines the sextet and the two disjoint alphabet tags.
// A mixed URL and standard alphabet sets both tags. Bit 8 marks invalid.
var tokenSextets = func() (a [256]uint16) {
	for i := range a {
		a[i] = 256
	}
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	for i := 0; i < len(alpha); i++ {
		a[alpha[i]] = uint16(i)
	}
	a['+'], a['/'], a['-'], a['_'] = 64+62, 64+63, 128+62, 128+63
	return
}()

func (p *TransferPlan) base64(src []byte, start int) TransferToken {
	if len(src) < 4 || len(src) > p.max64 || len(src)&3 == 1 {
		return TransferToken{}
	}
	x := tokenSextets[src[0]]
	// All four possibilities for byte zero may be excluded.
	if x >= 256 || !p.firstOutput[x&63] {
		return TransferToken{}
	}
	y, z, w := tokenSextets[src[1]], tokenSextets[src[2]], tokenSextets[src[3]]
	flags := (x | y | z | w) &^ 63
	if flags >= 192 {
		return TransferToken{}
	}
	a, b, c := byte(x<<2|(y&63)>>4), byte(y<<4|(z&63)>>2), byte(z<<6|w&63)
	if !p.ok[a] || !p.ok[b] || !p.ok[c] {
		return TransferToken{}
	}
	return TransferToken{body: src, start: start, kind: Base64Transfer, alphabet: uint8(flags), lead: [3]byte{a, b, c}}
}

// Base64 starts a strict raw or padded token with at least one whole
// unpadded quartet. CR and LF are not part of either alphabet.
func (p *TransferPlan) Base64(src []byte) TransferToken {
	if p == nil {
		return TransferToken{}
	}
	return p.base64(src, 0)
}

func transferMarker(src []byte, mask *[4]uint64, c byte) bool {
	if mask != nil {
		return mask[c>>6]&(uint64(1)<<(c&63)) != 0
	}
	return bytes.IndexByte(src, c) >= 0
}

// Field selects a transform for either a value or an assignment. An
// optional mask must describe this exact source (ASCII fold is allowed).
// A producer can therefore bypass all marker searches on plain tokens.
func (p *TransferPlan) Field(src []byte, mask *[4]uint64) TransferToken {
	return p.field(src, mask, true)
}

// MayField is a prefix hint. A possible name need not be validated until
// the transform is requested. It must not be used to accept a spelling.
func (p *TransferPlan) MayField(src []byte, mask *[4]uint64) bool {
	return p.field(src, mask, false).kind != NoTransfer
}

func (p *TransferPlan) field(src []byte, mask *[4]uint64, strict bool) TransferToken {
	if p == nil || len(src) == 0 {
		return TransferToken{}
	}
	start := 0
	if p.maxName > 0 && len(src) > p.minValue && p.first[src[0]] && (mask == nil || mask[0]&(1<<'=') != 0) {
		// Compare at most maxName bytes. Base64 suffix padding alone
		// cannot introduce another field.
		n := min(len(src)-p.minValue-1, p.maxName)
		if n > 0 {
			i := bytes.IndexByte(src[1:n+1], '=')
			if i >= 0 && src[i+2] != '=' {
				start = i + 2
				if strict {
					for _, c := range src[1 : i+1] {
						if !p.rest[c] {
							start = 0
							break
						}
					}
				}
			}
		}
	}
	b := src[start:]
	if transferMarker(b, mask, '%') {
		if len(b) > p.maxPct || transferMarker(b, mask, '+') {
			return TransferToken{}
		}
		return TransferToken{body: b, kind: PercentTransfer, start: start}
	}
	return p.base64(b, start)
}

// TransferFacts describes an exact output, independent of the input
// alphabet. A failed projection retains only its committed prefix.
// HexLetter refers to the input, HexOnly to the decoded bytes.
type TransferFacts struct {
	Mask               [4]uint64
	Status             GrammarStatus
	Written            int
	HexLetter, HexOnly bool
}

// RadixReader consumes one isolated hex or Base64 spelling. The output
// buffer is borrowed only during each call. Consecutive calls supply
// consecutive storage, not a second copy of a committed input prefix.
type RadixReader struct {
	f                   TransferFacts
	kind                TransferKind
	value               uint32
	used, alphabet, pad uint8
	closed              bool
	rawOnly, skipCRLF   bool
}

func (r *RadixReader) Reset(kind TransferKind) {
	*r = RadixReader{kind: kind, f: TransferFacts{HexOnly: true, Status: Partial}}
	if kind != Base64Transfer && kind != HexTransfer {
		r.f.Status = Invalid
	}
}

func (r *RadixReader) emit(b byte, dst []byte, n *int) bool {
	if *n == len(dst) {
		r.f.Status |= Overflow
		return false
	}
	dst[*n] = b
	(*n)++
	r.f.Mask[b>>6] |= 1 << (b & 63)
	r.f.HexOnly = r.f.HexOnly && isHexByte(b)
	return true
}

// Feed returns the number of newly written bytes and the cumulative
// facts. A short destination exhausts the field budget permanently.
// A new field always requires Reset.
func (r *RadixReader) Feed(src, dst []byte, final bool) (n int, facts TransferFacts) {
	if r.closed || r.kind == NoTransfer {
		return 0, TransferFacts{Status: Invalid}
	}
	r.f.Status &^= Partial | Pending
	if r.f.Status == 0 {
		if r.kind == HexTransfer {
			for _, c := range src {
				x := syntaxBytes[c].hex
				if x >= 16 {
					r.f.Status |= Invalid
					break
				}
				r.f.HexLetter = r.f.HexLetter || x >= 10
				if r.used == 0 {
					r.value, r.used = uint32(x)<<4, 1
					continue
				}
				if !r.emit(byte(r.value)|x, dst, &n) {
					break
				}
				r.used = 0
			}
			if final && r.f.Status == 0 && r.used != 0 {
				r.f.Status |= Invalid
			}
		} else {
			for _, c := range src {
				if r.skipCRLF && (c == '\r' || c == '\n') {
					continue
				}
				if c == '=' {
					if r.rawOnly || r.used < 2 || r.used+r.pad >= 4 {
						r.f.Status |= Invalid
						break
					}
					r.pad++
					continue
				}
				x := tokenSextets[c]
				r.alphabet |= uint8(x) & 192
				if x >= 256 || r.alphabet == 192 || r.pad != 0 {
					r.f.Status |= Invalid
					break
				}
				r.value = r.value<<6 | uint32(x&63)
				r.used++
				if r.used == 4 {
					if !r.emit(byte(r.value>>16), dst, &n) || !r.emit(byte(r.value>>8), dst, &n) || !r.emit(byte(r.value), dst, &n) {
						break
					}
					r.value, r.used = 0, 0
				}
			}
			if final && r.f.Status == 0 {
				if r.used == 1 || r.pad != 0 && r.used+r.pad != 4 {
					r.f.Status |= Invalid
				} else if r.used == 2 {
					if r.value&15 != 0 {
						r.f.Status |= Invalid
					} else {
						r.emit(byte(r.value>>4), dst, &n)
					}
				} else if r.used == 3 {
					if r.value&3 != 0 {
						r.f.Status |= Invalid
					} else if r.emit(byte(r.value>>10), dst, &n) {
						r.emit(byte(r.value>>2), dst, &n)
					}
				}
			}
		}
	}
	r.f.Written += n
	r.closed = final
	if !final && r.f.Status == 0 {
		r.f.Status |= Partial
		if r.used != 0 {
			r.f.Status |= Pending
		}
	}
	return n, r.f
}

// Decode completes the selected Base64 or hex layer. PercentTransfer
// uses the caller's PercentPlan, which owns its own plus and NUL policy.
func (t TransferToken) Decode(dst []byte) TransferFacts {
	var r RadixReader
	r.Reset(t.kind)
	r.f.Status &^= Partial
	switch t.kind {
	case HexTransfer:
		r.f.HexLetter = t.lead[0]>>4 >= 10 || t.lead[0]&15 >= 10
		if !r.emit(t.lead[0], dst, &r.f.Written) {
			return r.f
		}
		_, f := r.Feed(t.body[2:], dst[1:], true)
		return f
	case Base64Transfer:
		r.alphabet = t.alphabet
		for _, c := range t.lead {
			if !r.emit(c, dst, &r.f.Written) {
				return r.f
			}
		}
		_, f := r.Feed(t.body[4:], dst[3:], true)
		return f
	}
	return TransferFacts{Status: Invalid}
}

// Base64Label describes one raw Base64 field. Either the standard or
// URL-safe alphabet is permitted, never both in the same field. The raw
// decoder always verifies the unused bits. Optional terminal '=' bytes
// belong to the envelope and are removed before ignoring line breaks.
type Base64Label struct {
	TrimPadding, IgnoreCRLF bool
}

// Decode consumes a complete isolated label and returns independent facts
// for the decoded layer. Any uncommitted output must be discarded on error.
func (p Base64Label) Decode(src, dst []byte) TransferFacts {
	if p.TrimPadding {
		src = bytes.TrimRight(src, "=")
	}
	var r RadixReader
	r.Reset(Base64Transfer)
	r.rawOnly, r.skipCRLF = true, p.IgnoreCRLF
	_, f := r.Feed(src, dst, true)
	return f
}

// DecodeFormLabel accepts a terminal run of percent-encoded '=' bytes
// outside the raw label, followed inwards by any configured literal
// padding. It does not decode interior percent escapes. The second result
// is the length of the unpadded spelling in the source, not the output.
func (p Base64Label) DecodeFormLabel(src, dst []byte) (TransferFacts, int) {
	n := len(src)
	for n >= 3 && src[n-3] == '%' && src[n-2] == '3' && src[n-1]|32 == 'd' {
		n -= 3
	}
	src = src[:n]
	if p.TrimPadding {
		src = bytes.TrimRight(src, "=")
		p.TrimPadding = false
	}
	return p.Decode(src, dst), len(src)
}

// Base64Frame matches a decoded envelope and optionally projects a
// second, isolated spelling after its prefix. MinSize includes the prefix.
// The caller owns the field boundary, layer policies and output budget.
type Base64Frame struct {
	Outer   Base64Label
	Prefix  string
	MinSize int
	Inner   *Base64Label
}

// Project returns facts about the final layer. The two layers share dst
// because the raw decoder emits fewer bytes than it has consumed. No
// partially decoded inner value is eligible if the envelope failed.
func (p Base64Frame) Project(src, dst []byte) TransferFacts {
	f := p.Outer.Decode(src, dst)
	if f.Status != 0 {
		return f
	}
	if f.Written < p.MinSize || !bytes.HasPrefix(dst[:f.Written], []byte(p.Prefix)) {
		return TransferFacts{Status: Invalid}
	}
	if p.Inner != nil {
		return p.Inner.Decode(dst[len(p.Prefix):f.Written], dst)
	}
	return f
}
