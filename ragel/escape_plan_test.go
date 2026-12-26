package ragel

import (
	"bytes"
	"testing"
	"unicode/utf8"
)

func TestEscapePlanProfiles(t *testing.T) {
	const control = 1
	const special = 2
	o := EscapeOptions{Codes: []EscapeCode{{'n', '\n', control}, {'\\', '\\', 0}, {'"', '"', 0}}, Hex16: "u",
		Hex16Tags: func(c uint16) uint8 {
			if c >= 128 {
				return special
			}
			return 0
		}}
	p, err := CompileEscapePlan(o)
	if err != nil {
		t.Fatal(err)
	}
	o.Codes[0].Value = '!'
	for _, tc := range []struct {
		raw, want string
		tag       uint8
		ok        bool
	}{
		{"", "", 0, true},
		{`one\n\u03B1\u00a5`, "one\nα¥", 3, true},
		{`\\u0000\"`, "\\u0000\"", 0, true},
		{`\u005cn`, "\\n", 0, true},
		{`x\u0000`, "x\x00", 0, true},
		{`\ud7ff\ue000`, "\ud7ff\ue000", 2, true},
		{`a\`, `a`, 0, false},
		{`a\u`, `a`, 0, false},
		{`a\uX123`, `a`, 0, false},
		{`a\u1f4`, `a`, 0, false},
		{`a\ud800`, `a`, 0, false},
		{`a\udfff`, `a`, 0, false},
		{`a\x01`, `a`, 0, false},
	} {
		src := []byte(tc.raw)
		var storage [100]byte
		storage[0] = 'P'
		m := [4]uint64{1}
		b, tags, ok := p.Decode(storage[:1], src, &m)
		want := [4]uint64{1}
		for _, c := range []byte(tc.want) {
			want[c>>6] |= 1 << (c & 63)
		}
		if ok != tc.ok || tags != tc.tag || string(b) != "P"+tc.want || m != want {
			t.Fatalf("%q: result %q tags %d accepted %t mask %x want %x", tc.raw, b, tags, ok, m, want)
		}
		b, tags, ok = p.Decode(src[:0], src, nil)
		if ok != tc.ok || tags != tc.tag || string(b) != tc.want {
			t.Fatalf("in place %q: result %q", tc.raw, b)
		}
	}
	for _, o := range []EscapeOptions{
		{Codes: []EscapeCode{{'a', 0, 0}, {'a', 1, 0}}},
		{Hex8: "x", Hex16: "xu"}, {Hex16Tags: func(uint16) uint8 { return 1 }},
	} {
		if _, err := CompileEscapePlan(o); err == nil {
			t.Error("accepted conflicting escape spec")
		}
	}
}

func TestEscapePlanBounded(t *testing.T) {
	raw := []byte("text\\u2603/")
	p, _ := CompileEscapePlan(EscapeOptions{Hex16: "u"})
	var buf [64]byte
	for i := 0; i <= len(raw); i++ {
		out, _, ok := p.Decode(buf[:0:i], raw, nil)
		if ok != (i >= 8) || !utf8.Valid(out) || !bytes.HasPrefix([]byte("text☃/"), out) {
			t.Fatalf("limit %d result %x", i, out)
		}
	}
	q, err := CompileEscapePlan(EscapeOptions{Hex8: "xX", Hex16: "uU", ByteOnly: true, KeepUnknown: true})
	if err != nil {
		t.Fatal(err)
	}
	b := []byte(`a\x00\Xfe\u00FE\U00aa\u2603\x\X4A\?\`)
	want := []byte("a\x00\xfe\xfe\xaa\\u2603\\xJ\\?\\")
	for n := 0; n < len(want)+3; n++ {
		got, _, ok := q.Decode(buf[:0:n], b, nil)
		if ok != (n >= len(want)) || !bytes.Equal(got, want[:min(n, len(want))]) {
			t.Fatalf("limit %d result %x", n, got)
		}
	}
	if n := testing.AllocsPerRun(500, func() { q.Decode(buf[:0], b, nil) }); n != 0 {
		t.Fatalf("allocations: %g", n)
	}
}

func TestOctetCursorBoundaries(t *testing.T) {
	spec := EscapeOptions{ByteOnly: true, KeepUnknown: true, Hex8: "xX", Hex16: "uU", Codes: []EscapeCode{{'n', '\n', 0}, {'\\', '\\', 0}}}
	p, err := CompileEscapePlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	strict, _ := CompileEscapePlan(EscapeOptions{Hex16: "u"})
	other, _ := CompileEscapePlan(spec)
	var dst [4192]byte
	for _, pad := range []int{0, 1, 253, 509, 510, 511, 512, 513, 1023, 1024, 4089, 4095} {
		for _, tail := range []string{"", "\\", "\\u0061", "\\X4a\\n\\n", "\\\\x41\\u00f0", "\\u8765\\U001", "\\x7\\u00feq", "\xff\\u005c\\x01"} {
			b := append(bytes.Repeat([]byte{'~'}, pad), tail...)
			var c OctetCursor
			var ref [4192]byte
			for _, limit := range []int{0, 1, 3, 510, 511, 512, 511, 513, 1024, 4096, 512, len(dst)} {
				r0, w0 := c.Progress()
				got, ok := c.Prefix(p, dst[:limit], b)
				var mask [4]uint64
				want, _, full := p.Decode(ref[:0:limit], b, &mask)
				r, w := c.Progress()
				if !ok || len(got) != cap(got) || !bytes.Equal(got, want) || r < r0 || w < w0 || limit <= w0 && (r != r0 || w != w0) ||
					w == len(got) && (mask != c.Mask() || full != (r == len(b))) {
					t.Fatalf("pad %d limit %d offsets %d/%d -> %d/%d", pad, limit, r0, w0, r, w)
				}
			}
			for _, bad := range []*EscapePlan{nil, strict, other} {
				if _, ok := c.Prefix(bad, dst[:], b); ok {
					t.Fatal("cross-plan continuation")
				}
			}
			if _, ok := c.Prefix(p, dst[:], append(b, 'a')); ok {
				t.Fatal("different source length")
			}
		}
	}
}
