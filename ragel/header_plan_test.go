package ragel

import (
	"bytes"
	"math"
	"strings"
	"testing"
)

func testHeaderPlan(t testing.TB) *HeaderPlan {
	t.Helper()
	spec := HeaderSpec{Keys: []HeaderKey{{"Title", 1, 2}, {"tag", 3, 5}, {"X-Extra", 3, 1}, {strings.Repeat("z", 31), 4, 8}}, HashPrefix: "h:", Marks: []HeaderMark{{[]Role{1, 3}, "ABC%\x00", 1}, {[]Role{3}, "C/", 2}}}
	p, err := CompileHeaderPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Keys[0].Name = "other"
	if p.Name(1) != "title" || p.Name(100) != "" {
		t.Fatal("name ownership")
	}
	return p
}

func checkHeaderBlock(t testing.TB, p *HeaderPlan, b []byte, cut int) {
	t.Helper()
	const base = 97
	var r HeaderReader
	if r.Reset(p, base) != nil {
		t.Fatal("reset")
	}
	var scratch, ref [48]byte
	var f HeaderLine
	var committed int
	var status GrammarStatus
	for iteration, part := range [][]byte{b[:cut], nil, b[cut:]} {
		final := iteration == 2
		for {
			var e HeaderEvent
			n, ok, err := r.Next(part, final, &e)
			if err != nil || n > len(part) || n == 0 && len(part) != 0 {
				t.Fatal("bad progress", n, err)
			}
			part = part[n:]
			if !ok {
				if len(part) != 0 {
					t.Fatal("dropped bytes")
				}
				if !final && (r.Status()&Partial == 0 || (r.Status()&Pending != 0) != (r.pos > base+committed)) {
					t.Fatal("pending state", r.Status())
				}
				break
			}
			if committed >= len(b) {
				t.Fatal("extra line")
			}
			src := b[committed:]
			raw, tail, term := bytes.Cut(src, []byte{'\n'})
			raw = bytes.TrimRight(raw, "\r")
			first := base + committed
			committed = len(b) - len(tail)
			line, rest, low := p.Split(src, scratch[:], true, &f)
			if f.ID != 0 && f.Valid {
				if low != nil {
					t.Fatal("copied a declared field")
				}
				low = []byte(p.Name(f.ID))
			}
			name := p.tokens.Header(raw, ref[:], true)
			nul := bytes.IndexByte(raw, 0) >= 0
			if !bytes.Equal(line, raw) || !bytes.Equal(rest, tail) || (rest != nil) != term ||
				f.Delimiter != name.Delimiter || !bytes.Equal(f.Raw(line), name.Raw) || !bytes.Equal(low, name.Lower) ||
				name.Valid != f.Valid || f.HasNUL != nul || f.Hash != name.Hash {
				t.Fatalf("line %q split %+v name %+v", raw, f, name)
			}
			want := HeaderEvent{Start: first, End: first + len(raw), Next: base + committed, Terminated: term, NameStart: first, NameEnd: first,
				ValueStart: first + len(raw), ValueEnd: first + len(raw), Delimiter: -1, Valid: name.Valid, HasNUL: nul}
			if name.Delimiter >= 0 {
				want.Delimiter = first + name.Delimiter
				k := raw[:name.Delimiter]
				want.NameStart += len(k) - len(bytes.TrimLeft(k, " \t\r"))
				want.NameEnd = want.NameStart + len(name.Raw)
				value := raw[name.Delimiter+1:]
				want.ValueStart = want.Delimiter + 1 + len(value) - len(bytes.TrimLeft(value, " \t\r"))
				v := bytes.Trim(value, " \t\r")
				want.ValueEnd = want.ValueStart + len(v)
				if !bytes.Equal(v, f.Value(line)) {
					t.Fatalf("value mismatch %q %q", v, f.Value(line))
				}
				for _, key := range p.fields[1:] {
					if len(key.name) == len(name.Raw) && strings.ToLower(string(name.Raw)) == key.name {
						want.HeaderIdentity = key.HeaderIdentity
					}
				}
			}
			if !term {
				want.Status |= Partial
			}
			if len(raw) != 0 && (nul || !name.Valid) {
				want.Status |= Invalid | Recovered
			}
			for _, c := range raw[want.ValueStart-first : want.ValueEnd-first] {
				if strings.IndexByte("ABC%\x00", c) >= 0 {
					want.ValueTags |= 1
				}
				if strings.IndexByte("C/", c) >= 0 {
					want.ValueTags |= 2
				}
			}
			want.ValueTags &= want.ValueMask
			if f.ValueTags != want.ValueTags || f.HeaderIdentity != want.HeaderIdentity || e != want {
				t.Fatalf("cut %d first %d %q got %+v %+v want %+v", cut, first, raw, f, e, want)
			}
			status |= e.Status
			if e.Empty() {
				if !r.done || r.Status() != status || r.pos != base+committed {
					t.Fatal("body consumed", r.Status())
				}
				return
			}
			if len(part) == 0 {
				break
			}
		}
	}
	if !r.done || r.Status() != status|Partial || committed != len(b) {
		t.Fatal("truncated block", r.Status(), status)
	}
}

func TestHeaderPlanBlock(t *testing.T) {
	p := testHeaderPlan(t)
	for _, block := range []string{
		"", "\r\n", "\r\r\nbody\x00", "\nTitle: second", "TaG: value\r\nTitle: blue\x00x\n\r\nbody",
		"missing\nX-extra: ok\n", ":no-name\r\n bad\x00key:\r\n Title\t:  book  \r\n\r\n",
		"tag: v  \r\n\x00bad\nx: x\nTitle:ok", "Tag: C\r\nTitle: A\r\r\n\n", "Tag: A/B then \x00 data\nTitle: B trailing \r\n\n", "Title: %%\r\n\x00x\n\n", "Tag: C", "long" + strings.Repeat("Ä", 70) + ": 文字\nX-extra:\t \r\r\n\r\n",
		"title: \t\r\n   :\n: \t\n  \nBAD\r\r", strings.Repeat("Z", 31) + ": yes\n" + strings.Repeat("Z", 32) + ":no\n\n",
	} {
		b := []byte(block)
		for cut := 0; cut <= len(b); cut++ {
			checkHeaderBlock(t, p, b, cut)
		}
	}
	var scratch [48]byte
	var f HeaderLine
	b := []byte("TAG: flags\r\nextension: first\n\r\n")
	if n := testing.AllocsPerRun(300, func() {
		_, tail, _ := p.Split(b, scratch[:], false, &f)
		if f.ID != 2 || f.Hash != 0 {
			panic("first")
		}
		p.Split(tail, scratch[:], false, &f)
		if f.ID != 0 || f.Hash != 0 {
			panic("second")
		}
	}); n != 0 {
		t.Fatalf("allocs %g", n)
	}
}

func TestHeaderReaderBounds(t *testing.T) {
	m := HeaderMark{[]Role{1}, "x", 1}
	for _, marks := range [][]HeaderMark{{{}}, {m, m}, {{[]Role{1}, "\t", 1}}, {{[]Role{2}, "x", 1}}} {
		if _, err := CompileHeaderPlan(HeaderSpec{Keys: []HeaderKey{{"x", 1, 0}}, Marks: marks}); err == nil {
			t.Fatal("bad mark", marks)
		}
	}

	for _, keys := range [][]HeaderKey{nil, {{"", 0, 0}}, {{"a:b", 0, 0}}, {{"a\n", 1, 0}}, {{"x", 1, 0}, {"X", 2, 0}}, {{strings.Repeat("a", 32), 1, 0}}} {
		if _, err := CompileHeaderPlan(HeaderSpec{Keys: keys}); err == nil {
			t.Fatal("invalid declaration", keys)
		}
	}
	var r HeaderReader
	var e HeaderEvent
	p := testHeaderPlan(t)
	if r.Reset(nil, 0) == nil || r.Reset(p, -1) == nil || r.Reset(p, math.MaxInt-1) != nil {
		t.Fatal("invalid reset")
	}
	if _, _, err := r.Next([]byte("ab"), true, &e); err == nil {
		t.Fatal("offset wrap")
	}
	if n, ok, err := r.Next([]byte("\n"), true, &e); n != 1 || !ok || err != nil || e.Next != math.MaxInt {
		t.Fatal("last byte")
	}
	if _, _, err := r.Next(nil, true, &e); err == nil {
		t.Fatal("reader reused")
	}
}

func FuzzHeaderPlan(f *testing.F) {
	p := testHeaderPlan(f)
	for _, s := range []string{"tag: x\n\nbody", "no colon\nTitle:abc\n", " TAG : v\r\n", "X-Extra:\t\r\n\x00\n\r\n"} {
		f.Add([]byte(s), uint16(2))
	}
	f.Fuzz(func(t *testing.T, raw []byte, cut uint16) {
		if len(raw) > 4096 {
			t.Skip()
		}
		checkHeaderBlock(t, p, raw, int(cut)%(len(raw)+1))
	})
}
