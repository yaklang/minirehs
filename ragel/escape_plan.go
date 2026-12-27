package ragel

import (
	"errors"
	"unicode/utf16"
	"unicode/utf8"
)

// EscapeCode describes one two-byte escape. Tags are accumulated across
// the view, so consumers with different admission policies can share it.
type EscapeCode struct {
	Code, Value byte
	Tags        uint8
}

// EscapeOptions describes a single layer of backslash escapes in an
// unquoted field. Hex8 and Hex16 list the introducer bytes for two and
// four hex digits respectively. The default Hex16 output is a UTF-8
// encoded BMP scalar. ByteOnly restricts it to one octet (00..ff).
// KeepUnknown copies an unrecognized or malformed escape literally,
// advancing by one byte so that a following valid escape is still seen.
type EscapeOptions struct {
	Codes       []EscapeCode
	Hex8, Hex16 string
	ByteOnly    bool
	KeepUnknown bool
	// Hex16Tags, if non-nil, is sampled at compile time. It is never
	// called on input and the compiled plan does not retain the function.
	Hex16Tags func(uint16) uint8
}

// EscapePlan is immutable after compilation.
type EscapePlan struct {
	action         [256]uint16
	tags           [256]uint8
	units          *[1 << 16]uint8
	byteOnly, keep bool
	utf16          *UTF16Emission
}

const (
	escapeLiteral = 256 + iota
	escapePair
	escapeUnit
)

// CompileEscapePlan rejects ambiguous declarations. Literal bytes and
// emitted bytes are never recursively interpreted as escape sequences.
func CompileEscapePlan(o EscapeOptions) (*EscapePlan, error) {
	p := &EscapePlan{byteOnly: o.ByteOnly, keep: o.KeepUnknown}
	for i := range p.action {
		p.action[i] = escapeLiteral
	}
	bind := func(c byte, x uint16) bool {
		if p.action[c] != escapeLiteral {
			return false
		}
		p.action[c] = x
		return true
	}
	for _, r := range o.Codes {
		if !bind(r.Code, uint16(r.Value)) {
			return nil, errors.New("ragel: duplicate escape code")
		}
		p.tags[r.Code] = r.Tags
	}
	for _, rule := range []struct {
		letters string
		kind    uint16
	}{{o.Hex8, escapePair}, {o.Hex16, escapeUnit}} {
		for i := 0; i < len(rule.letters); i++ {
			if !bind(rule.letters[i], rule.kind) {
				return nil, errors.New("ragel: conflicting hex escape code")
			}
		}
	}
	if o.Hex16Tags != nil {
		if o.Hex16 == "" {
			return nil, errors.New("ragel: unit tags require a hex16 declaration")
		}
		p.units = new([1 << 16]uint8)
		for i := range p.units {
			p.units[i] = o.Hex16Tags(uint16(i))
		}
	}
	return p, nil
}

// UTF16Emission controls one layer of paired Hex16 escapes. EscapedNUL
// replaces only an escaped zero unit. Empty means emit the zero byte.
// PreserveUnpaired emits a lone surrogate in WTF-8. A consumer requiring
// Unicode scalar values can reject those units using Hex16Tags.
type UTF16Emission struct {
	EscapedNUL       string
	PreserveUnpaired bool
}

// CompileUTF16Escapes accepts adjacent high and low units as a single
// scalar and accumulates tags from both. All output fits in the original
// spelling, including a caller-selected replacement for an escaped zero.
// CompileEscapePlan retains its independent BMP-unit semantics.
func CompileUTF16Escapes(o EscapeOptions, emit UTF16Emission) (*EscapePlan, error) {
	if o.Hex16 == "" || o.ByteOnly || o.KeepUnknown || len(emit.EscapedNUL) > 6 {
		return nil, errors.New("ragel: UTF-16 requires strict hex16 and a replacement of at most six bytes")
	}
	p, err := CompileEscapePlan(o)
	if err != nil {
		return nil, err
	}
	p.utf16 = &emit
	return p, nil
}

func escapeHex16(s []byte) (uint16, bool) {
	if len(s) < 4 {
		return 0, false
	}
	a, x := escapeOctet(s)
	b, y := escapeOctet(s[2:])
	return a<<8 | b, x && y
}

// The ordinary byte and BMP paths have no extra output state. Resolve
// the three exceptional cases with at most one escaped unit of lookahead.
func (p *EscapePlan) emitUTF16(dst, tail []byte, u uint16) (n, consumed int, tags uint8) {
	if u == 0 {
		s := p.utf16.EscapedNUL
		if len(s) > len(dst) {
			return 0, 0, 0
		}
		return copy(dst, s), 0, 0
	}
	if u <= 0xdbff && len(tail) >= 6 && tail[0] == '\\' && p.action[tail[1]] == escapeUnit {
		if lo, ok := escapeHex16(tail[2:]); ok && lo >= 0xdc00 && lo <= 0xdfff {
			if len(dst) < 4 {
				return 0, 0, 0
			}
			if p.units != nil {
				tags = p.units[lo]
			}
			return utf8.EncodeRune(dst, utf16.DecodeRune(rune(u), rune(lo))), 6, tags
		}
	}
	if !p.utf16.PreserveUnpaired || len(dst) < 3 {
		return 0, 0, 0
	}
	dst[0], dst[1], dst[2] = 0xe0|byte(u>>12), 0x80|byte(u>>6)&63, 0x80|byte(u)&63
	return 3, 0, 0
}

func escapeOctet(s []byte) (uint16, bool) {
	if len(s) < 2 {
		return 0, false
	}
	a, b := syntaxBytes[s[0]].hex, syntaxBytes[s[1]].hex
	return uint16(a<<4 | b), a|b < 16
}

// Decode appends a single projection using only the capacity of dst.
// It returns the written prefix, the union of tags and whether the whole
// input was accepted. On false, the prefix cannot certify the full field.
// seen, if non-nil, accumulates the exact byte mask of newly written data.
// The source must be disjoint from dst, or dst must start at src[:0].
func (p *EscapePlan) Decode(dst, src []byte, seen *[4]uint64) (out []byte, tags uint8, complete bool) {
	out, tags, complete, _ = p.decode(dst, src, seen, nil, 0)
	return
}

// Return the next input offset as well as the committed output. A
// bounded byte reader can then resume without revisiting the prefix.
func (p *EscapePlan) decode(dst, src []byte, seen *[4]uint64, reduce *octetReduction, base int) ([]byte, uint8, bool, int) {
	if p == nil {
		return dst, 0, false, 0
	}
	var tags uint8
	n := len(dst)
	buf := dst[:cap(dst)]
	for i := 0; i < len(src); i++ {
		if n == len(buf) {
			return buf[:n], tags, false, i
		}
		c := src[i]
		if c == '\\' {
			if i+1 == len(src) {
				if !p.keep {
					return buf[:n], tags, false, i
				}
			} else {
				next := src[i+1]
				x := p.action[next]
				switch x {
				case escapeLiteral:
					if !p.keep {
						return buf[:n], tags, false, i
					}
				case escapePair:
					if b, ok := escapeOctet(src[i+2:]); ok {
						c = byte(b)
						i += 3
					} else if !p.keep {
						return buf[:n], tags, false, i
					}
				case escapeUnit:
					unit, ok := escapeHex16(src[i+2:])
					surrogate := unit >= 0xd800 && unit <= 0xdfff
					ok = ok && (unit <= 255 || !p.byteOnly && (!surrogate || p.utf16 != nil))
					if !ok {
						if !p.keep {
							return buf[:n], tags, false, i
						}
						break
					}
					i += 5
					if p.units != nil {
						tags |= p.units[unit]
					}
					var size int
					if p.utf16 != nil && (surrogate || unit == 0 && p.utf16.EscapedNUL != "") {
						var skip int
						var extra uint8
						size, skip, extra = p.emitUTF16(buf[n:], src[i+1:], unit)
						if size == 0 {
							return buf[:n], tags, false, i - 5
						}
						i += skip
						tags |= extra
					} else if unit < utf8.RuneSelf || p.byteOnly {
						c = byte(unit)
					} else {
						r := rune(unit)
						if len(buf)-n < utf8.RuneLen(r) {
							return buf[:n], tags, false, i - 5
						}
						size = utf8.EncodeRune(buf[n:], r)
					}
					if size != 0 {
						if seen != nil {
							for _, b := range buf[n : n+size] {
								seen[b>>6] |= 1 << (b & 63)
							}
						}
						n += size
						continue
					}
				default:
					c = byte(x)
					tags |= p.tags[next]
					i++
				}
			}
		}
		buf[n] = c
		if reduce != nil && n < reduce.plan.window {
			reduce.emit(c, n, base+i+1)
		}
		n++
		if seen != nil {
			seen[c>>6] |= 1 << (c & 63)
		}
	}
	return buf[:n], tags, true, len(src)
}

// OctetCursor materializes progressively larger byte prefixes on demand.
// It owns no source or destination slices. The owner must use the same
// immutable input and the same output storage for one field and plan.
// A different input, track or layer requires its own zero-valued cursor.
type OctetCursor struct {
	plan                  *EscapePlan
	length, read, written int
	mask                  [4]uint64
	reduce                octetReduction
}

// Prefix returns the output up to the requested limit (len(dst)). The
// second result reports a compatible request, not full field coverage.
// This contract is limited to byte plans that preserve unrecognized
// units. Unicode plans cannot be shortened at arbitrary byte offsets.
func (c *OctetCursor) Prefix(p *EscapePlan, dst, src []byte) ([]byte, bool) {
	if p == nil || !p.byteOnly || !p.keep || c.reduce.plan != nil && c.reduce.plan.decoder != p {
		return nil, false
	}
	if c.plan == nil {
		c.plan, c.length = p, len(src)
	} else if c.plan != p || c.length != len(src) {
		return nil, false
	}
	if c.written < len(dst) && c.read < len(src) {
		var reduce *octetReduction
		if c.reduce.plan != nil && c.written < c.reduce.plan.window {
			reduce = &c.reduce
		}
		out, _, _, consumed := p.decode(dst[:c.written:len(dst)], src[c.read:], &c.mask, reduce, c.read)
		c.read += consumed
		c.written = len(out)
	}
	n := min(len(dst), c.written)
	return dst[:n:n], true
}

// Progress reports actual source bytes consumed and the largest committed
// output, even if a later reader requested a shorter prefix.
func (c *OctetCursor) Progress() (read, written int) { return c.read, c.written }

// Mask describes the entire materialized window, including any bytes past
// a narrower requested prefix. It is exact only at the reported width.
func (c *OctetCursor) Mask() [4]uint64 { return c.mask }
