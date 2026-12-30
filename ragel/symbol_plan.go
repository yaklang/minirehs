package ragel

import (
	"errors"
	"math/bits"
	"sort"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// SymbolValue is the caller's lexical projection of a code point. Class
// and Tags are opaque to the decoder. Byte need not identify the source.
type SymbolValue struct{ Class, Byte, Tags byte }

// SymbolRange maps an inclusive Unicode interval to a class and tags. Bytes
// repeats from First (one byte is a constant mapping). Empty means zero.
type SymbolRange struct {
	First, Last rune
	Class, Tags byte
	Bytes       string
}

// SymbolMap stores sparse pages for non-ASCII input. ASCII is the identity
// with class zero. Malformed UTF-8 and an actual U+FFFD are distinguishable.
type SymbolMap struct {
	pages          [utf8.MaxRune/256 + 1]*[256]SymbolValue
	other, invalid SymbolValue
}

// CompileSymbolMap compiles ordered, non-overlapping non-ASCII ranges.
func CompileSymbolMap(other, invalid SymbolValue, ranges []SymbolRange) (*SymbolMap, error) {
	m := &SymbolMap{other: other, invalid: invalid}
	end := rune(utf8.RuneSelf - 1)
	for _, r := range ranges {
		if r.First <= end || r.Last < r.First || r.Last > utf8.MaxRune {
			return nil, errors.New("ragel: invalid or overlapping symbol range")
		}
		for c := r.First; c <= r.Last; c++ {
			page := m.pages[c>>8]
			if page == nil {
				page = new([256]SymbolValue)
				for i := range page {
					page[i] = other
				}
				m.pages[c>>8] = page
			}
			v := SymbolValue{Class: r.Class, Tags: r.Tags}
			if len(r.Bytes) != 0 {
				v.Byte = r.Bytes[int(c-r.First)%len(r.Bytes)]
			}
			page[byte(c)] = v
		}
		end = r.Last
	}
	return m, nil
}

// SymbolSource records which transform produced a symbol.
type SymbolSource uint8

const (
	SymbolRaw SymbolSource = iota
	SymbolPercent
	SymbolPlus
	SymbolBackslash
	SymbolNamed
)

// Symbol carries the original half-open byte interval of a logical unit.
type Symbol struct {
	SymbolValue
	Source     SymbolSource
	Start, End int
}

// SymbolName maps an ASCII spelling (including delimiters) to one ASCII
// byte. Case folding applies only to A-Z. The longest spelling wins.
type SymbolName struct {
	Text  string
	Value byte
}

// SymbolOptions selects independent, non-recursive transport transforms.
// Invalid syntax leaves the introducer literal. JSONEscapes accepts the
// standard short codes and UTF-16 escapes, including surrogate pairs.
// Unpaired UTF-16 units go through the supplied map as individual units.
type SymbolOptions struct {
	PercentUTF8, PlusAsSpace, JSONEscapes bool
	Names                                 []SymbolName
}

const (
	symByte byte = iota
	symPercent
	symPlus
	symJSON
	symName
	symUTF8
)

// SymbolPlan is an immutable byte dispatch table and a shared code point map.
type SymbolPlan struct {
	action  [256]byte
	m       *SymbolMap
	named   *ASCIIClassifier
	longest int
	values  [64]byte
}

// CompileSymbolPlan binds up to 64 nonempty, case-insensitively distinct
// ASCII names to a transport. A name may not start with an active escape
// introducer. Names also share the ASCIIClassifier compilation budgets.
func CompileSymbolPlan(m *SymbolMap, opts SymbolOptions) (*SymbolPlan, error) {
	if m == nil || len(opts.Names) > 64 {
		return nil, errors.New("ragel: invalid symbol map or name count")
	}
	p := &SymbolPlan{m: m}
	for i := utf8.RuneSelf; i < 256; i++ {
		p.action[i] = symUTF8
	}
	if opts.PercentUTF8 {
		p.action['%'] = symPercent
	}
	if opts.PlusAsSpace {
		p.action['+'] = symPlus
	}
	if opts.JSONEscapes {
		p.action['\\'] = symJSON
	}
	if len(opts.Names) > 0 {
		exprs := make([]string, 0, len(opts.Names))
		seen := make(map[string]bool)
		for i, v := range opts.Names {
			if len(v.Text) == 0 || len(v.Text) > 128 || v.Value >= 128 {
				return nil, errors.New("ragel: invalid symbol spelling")
			}
			p.longest = max(p.longest, len(v.Text))
			key := []byte(v.Text)
			for j, c := range key {
				if c >= 128 {
					return nil, errors.New("ragel: non-ASCII symbol spelling")
				}
				key[j] = asciiLowerLUT[c]
			}
			if seen[string(key)] {
				return nil, errors.New("ragel: duplicate symbol spelling")
			}
			seen[string(key)] = true
			for _, c := range []byte{key[0], v.Text[0]} {
				if p.action[c] != symByte && p.action[c] != symName {
					return nil, errors.New("ragel: conflicting symbol introducer")
				}
				p.action[c] = symName
			}
			if c := key[0]; c >= 'a' && c <= 'z' {
				p.action[c-32] = symName
			}
			p.values[i] = v.Value
			exprs = append(exprs, "(?i:"+quoteRegexMeta(v.Text)+")")
		}
		var err error
		p.named, err = CompileASCIIClassifier(exprs, 1024)
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

// SymbolCursor borrows one field and holds at most one decoded lookahead.
type SymbolCursor struct {
	plan *SymbolPlan
	data []byte
	pos  int
	look Symbol
}

// Read starts a new field, without carrying state across transport boundaries.
// The caller must not change data while the cursor is in use.
func (p *SymbolPlan) Read(data []byte) SymbolCursor { return SymbolCursor{plan: p, data: data} }

// Peek is idempotent. At end of input it returns an empty interval.
func (c *SymbolCursor) Peek() Symbol {
	if c.look.End <= c.pos {
		c.look = c.current()
	}
	return c.look
}

// Next consumes the cached symbol if present. At EOF Start equals End.
func (c *SymbolCursor) Next() Symbol {
	s := c.look
	if s.End <= c.pos {
		s = c.current()
	}
	c.pos = s.End
	return s
}

func (c *SymbolCursor) current() Symbol {
	i := c.pos
	if i >= len(c.data) {
		return Symbol{Start: i, End: i}
	}
	b := c.data[i]
	if c.plan.action[b] == symByte {
		return Symbol{Start: i, End: i + 1, SymbolValue: SymbolValue{Byte: b}}
	}
	return c.plan.decode(c.data, i)
}

func (p *SymbolPlan) decode(data []byte, i int) Symbol {
	b := data[i]
	s := Symbol{Start: i, End: i + 1, SymbolValue: SymbolValue{Byte: b}}
	var r rune
	var width int
	switch p.action[b] {
	case symPlus:
		s.Source = SymbolPlus
		s.Byte = ' '
		return s
	case symName:
		if mask, n := p.named.LongestPrefix(data[i:]); mask != 0 {
			s.Source = SymbolNamed
			s.End = i + n
			s.Byte = p.values[bits.TrailingZeros64(mask)]
		}
		return s
	case symJSON:
		var n int
		r, n = symbolEscape(data[i:])
		if n == 0 {
			return s
		}
		s.Source = SymbolBackslash
		s.End = i + n
		if r < 128 {
			s.Byte = byte(r)
			return s
		}
		width = n
	case symPercent:
		first, ok := escapeOctet(data[i+1:])
		if !ok {
			return s
		}
		s.Source = SymbolPercent
		s.End = i + 3
		if first < 128 {
			s.Byte = byte(first)
			return s
		}
		buf := [4]byte{byte(first)}
		for n := 1; n < len(buf) && !utf8.FullRune(buf[:n]); n++ {
			k := i + n*3
			if k >= len(data) || data[k] != '%' {
				break
			}
			cont, ok := escapeOctet(data[k+1:])
			if !ok || cont&0xc0 != 0x80 {
				break
			}
			buf[n] = byte(cont)
			s.End += 3
		}
		r, width = utf8.DecodeRune(buf[:(s.End-i)/3])
		s.End = i + 3*width
	default:
		r, width = utf8.DecodeRune(data[i:])
		s.End = i + width
	}
	return p.scalar(s, r, width)
}
func (p *SymbolPlan) scalar(s Symbol, r rune, width int) Symbol {
	if r == utf8.RuneError && width == 1 {
		s.SymbolValue = p.m.invalid
	} else if page := p.m.pages[r>>8]; page != nil {
		s.SymbolValue = page[byte(r)]
	} else {
		s.SymbolValue = p.m.other
	}
	return s
}

func symbolUnit(b []byte) (rune, bool) {
	if len(b) < 6 || b[0] != '\\' || b[1] != 'u' {
		return 0, false
	}
	h, a := escapeOctet(b[2:])
	l, z := escapeOctet(b[4:])
	return rune(h<<8 | l), a && z
}

func symbolEscape(b []byte) (rune, int) {
	if len(b) < 2 {
		return 0, 0
	}
	switch b[1] {
	case '\\', '"', '/':
		return rune(b[1]), 2
	case 'r':
		return '\r', 2
	case 'n':
		return '\n', 2
	case 't':
		return '\t', 2
	case 'f':
		return '\f', 2
	case 'b':
		return '\b', 2
	case 'u':
		if hi, ok := symbolUnit(b); ok {
			if hi >= 0xd800 && hi <= 0xdbff {
				if lo, ok := symbolUnit(b[6:]); ok && lo >= 0xdc00 && lo <= 0xdfff {
					return utf16.DecodeRune(hi, lo), 12
				}
			}
			return hi, 6
		}
	}
	return 0, 0
}

// CompileScriptMap extends the supplied non-ASCII intervals with the
// non-ASCII members of one Unicode script from the toolchain. ASCII still
// passes through. Overlapping declarations are rejected, never reordered
// into an implicit priority.
func CompileScriptMap(other, invalid SymbolValue, ranges []SymbolRange, script string, symbol SymbolValue) (*SymbolMap, error) {
	table := unicode.Scripts[script]
	if table == nil {
		return nil, errors.New("ragel: unknown Unicode script")
	}
	all := append([]SymbolRange(nil), ranges...)
	value := string([]byte{symbol.Byte})
	add := func(lo, hi, stride rune) {
		for lo < 128 && lo <= hi {
			lo += stride
		}
		for lo <= hi {
			end := lo
			if stride == 1 {
				end = hi
			}
			all = append(all, SymbolRange{First: lo, Last: end, Class: symbol.Class, Tags: symbol.Tags, Bytes: value})
			lo = end + stride
		}
	}
	for _, t := range table.R16 {
		add(rune(t.Lo), rune(t.Hi), rune(t.Stride))
	}
	for _, t := range table.R32 {
		add(rune(t.Lo), rune(t.Hi), rune(t.Stride))
	}
	sort.Slice(all, func(i, j int) bool { return all[i].First < all[j].First })
	return CompileSymbolMap(other, invalid, all)
}
