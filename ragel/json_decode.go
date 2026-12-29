package ragel

import (
	"unicode/utf16"
	"unicode/utf8"
)

// jsonDecoder owns only the current escape, one pending high surrogate
// and the UTF-8 continuation range. Input may end after any byte. The
// scanner and the derived grammar lane share these transitions.
type jsonDecoder struct {
	pendingBytes         [6]byte
	point                rune
	high, unit           uint16
	n, remaining, lo, hi byte
}

func (d *jsonDecoder) pending() bool { return d.n != 0 || d.high != 0 || d.remaining != 0 }

type jsonSink struct {
	stream *GrammarStream
	text   *jsonStringState
}

func (t jsonSink) invalid(unpaired bool) {
	if s := t.stream; s != nil {
		s.field.Derived.Status |= Invalid | Recovered
		s.field.Derived.Transform |= Invalid | Recovered
		s.field.Derived.Boundaries |= MorphBoundUnparseable
		s.stats.Recoveries++
	}
	if s := t.text; s != nil {
		if unpaired {
			s.facts.Unpaired = true
		} else {
			s.facts.Status |= Invalid | Recovered
		}
	}
}

func (t jsonSink) byte(b byte, first, end int) {
	if s := t.stream; s != nil && !s.joined {
		s.derive(b, first, end)
	}
	if s := t.text; s != nil {
		s.output(b)
	}
}

func (t jsonSink) rune(r rune, first, end int) {
	if s := t.stream; s != nil {
		s.field.Derived.Boundaries |= MorphBoundDecodeDelta | MorphBoundEncEscape
	}
	if t.text != nil && t.text.spelling != nil {
		t.text.symbol(r)
	}
	if r < utf8.RuneSelf {
		t.byte(byte(r), first, end)
		return
	}
	var buf [utf8.UTFMax]byte
	n := utf8.EncodeRune(buf[:], r)
	if s := t.text; s != nil && s.key.recover && s.key.changed && len(s.dest)-s.facts.Bytes < n {
		// The bounded view admits only whole escaped code points.
		s.facts.Status |= Overflow
		return
	}
	for i := 0; i < n; i++ {
		t.byte(buf[i], first, end)
	}
}

func (d *jsonDecoder) flushHigh(t jsonSink, end int) {
	if d.high != 0 {
		d.high = 0
		t.invalid(true)
		t.rune(utf8.RuneError, end-6, end)
	}
}

func (d *jsonDecoder) rawUTF(t jsonSink, c byte) {
	if d.remaining > 0 {
		if c >= d.lo && c <= d.hi {
			d.remaining--
			if t.text != nil && t.text.spelling != nil {
				d.point = d.point<<6 | rune(c&63)
				if d.remaining == 0 {
					t.text.symbol(d.point)
				}
			}
			d.lo, d.hi = 0x80, 0xbf
			return
		}
		d.remaining = 0
		t.invalid(false)
	}
	d.lo, d.hi = 0x80, 0xbf
	switch {
	case c < 0x80:
	case c < 0xc2:
		t.invalid(false)
	case c < 0xe0:
		d.remaining = 1
		d.point = rune(c & 31)
	case c < 0xf0:
		d.remaining = 2
		d.point = rune(c & 15)
		if c == 0xe0 {
			d.lo = 0xa0
		}
		if c == 0xed {
			d.hi = 0x9f
		}
	case c < 0xf5:
		d.remaining = 3
		d.point = rune(c & 7)
		if c == 0xf0 {
			d.lo = 0x90
		}
		if c == 0xf4 {
			d.hi = 0x8f
		}
	default:
		t.invalid(false)
	}
}

// Emit a malformed prefix literally. The byte that disproved its last
// hex digit is still unconsumed and may open the next escape.
func (d *jsonDecoder) invalidEscape(t jsonSink, end int) {
	first := end - int(d.n)
	d.flushHigh(t, first)
	t.invalid(false)
	for j, c := range d.pendingBytes[:d.n] {
		if j == 0 && d.n > 1 && t.text != nil && t.text.key.recover {
			continue
		}
		t.byte(c, first+j, first+j+1)
	}
	d.n, d.unit = 0, 0
}

var jsonSimpleEscapes = [256]byte{'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}

func (d *jsonDecoder) step(t jsonSink, c byte, pos int) {
	if d.n == 1 {
		if c == 'u' {
			d.pendingBytes[1] = 'u'
			d.unit, d.n = 0, 2
			return
		}
		d.flushHigh(t, pos-1)
		if value := jsonSimpleEscapes[c]; value != 0 {
			d.n = 0
			if t.text != nil {
				t.text.simple(c)
			}
			t.rune(rune(value), pos-1, pos+1)
			return
		}
		if t.text != nil && t.text.key.recover {
			t.invalid(false)
			if c == 'x' {
				d.pendingBytes[1] = 'x'
				d.n, d.unit = 2, 0
				return
			}
			d.n = 0
		} else {
			d.invalidEscape(t, pos)
		}
	} else if d.n >= 2 {
		if x := unhexByte(c); x >= 0 {
			d.pendingBytes[d.n] = c
			d.unit = d.unit<<4 | uint16(x)
			d.n++
			if d.n == 4 && d.pendingBytes[1] == 'x' {
				d.n = 0
				t.byte(byte(d.unit), pos-3, pos+1)
				return
			}
			if d.n < 6 {
				return
			}
			d.n = 0
			v := d.unit
			if t.text != nil {
				t.text.unicode(v)
			}
			if d.high != 0 && v >= 0xdc00 && v <= 0xdfff {
				t.rune(utf16.DecodeRune(rune(d.high), rune(v)), pos-11, pos+1)
				d.high = 0
				return
			}
			d.flushHigh(t, pos-5)
			switch {
			case v >= 0xd800 && v <= 0xdbff:
				d.high = v
			case v >= 0xdc00 && v <= 0xdfff:
				t.invalid(true)
				t.rune(utf8.RuneError, pos-5, pos+1)
			default:
				t.rune(rune(v), pos-5, pos+1)
			}
			return
		}
		d.invalidEscape(t, pos)
	}
	if c >= 0x80 || d.remaining != 0 {
		d.rawUTF(t, c)
	}
	if c == '\\' {
		d.n = 1
		d.pendingBytes[0] = c
		return
	}
	d.flushHigh(t, pos)
	if c < 0x20 || c == '"' {
		t.invalid(false)
	}
	if c < 128 && t.text != nil && t.text.spelling != nil {
		t.text.symbol(rune(c))
	}
	t.byte(c, pos, pos+1)
}

func (d *jsonDecoder) close(t jsonSink, end int) {
	if d.n != 0 {
		d.invalidEscape(t, end)
	}
	d.flushHigh(t, end)
	if d.remaining != 0 {
		d.remaining = 0
		t.invalid(false)
	}
}
