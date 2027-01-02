package ragel

import (
	"bytes"
	"strings"
	"testing"
)

func projectedText(t testing.TB) *JSONStringPlan {
	t.Helper()
	names, err := CompileNamePlan(NameSpec{Contains: []string{"book"}, Exact: []string{"Name"}, Special: "."})
	if err != nil {
		t.Fatal(err)
	}
	s := JSONStringSpec{Names: names, Spelling: &JSONSpellingSpec{
		Exact: []string{"Book", "path", "foo", "a", "ab"},
		Map: func(u uint16) JSONMapping {
			if u < 128 {
				return JSONMapping{byte(u), 1, byte(u)}
			}
			if u >= 256 {
				return JSONMapping{'?', 2, byte(u)}
			}
			return JSONMapping{'_', 4, 0}
		},
	}}
	p, err := CompileJSONStrings(s)
	if err != nil {
		t.Fatal(err)
	}
	s.Spelling.Exact[0] = "no"
	return p
}

func checkProjectedKey(t testing.TB, p *JSONStringPlan, b []byte, cut int) (JSONSpelling, JSONString) {
	t.Helper()
	var a, chunk JSONSpelling
	var f, g JSONString
	var dst, other [256]byte
	p.ReadInto(b, dst[:], &f, &a)
	var r JSONStringReader
	if err := r.ResetSpelling(p, 0, other[:], &chunk); err != nil {
		t.Fatal(err)
	}
	_, ok, err := r.Next(b[:cut], false, &g)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		_, ok, err = r.Next(b[cut:], true, &g)
		if !ok || err != nil {
			t.Fatal("no final result", err)
		}
	}
	if f != g || a.Available != chunk.Available || a.Overflow != chunk.Overflow ||
		!bytes.Equal(a.Bytes(), chunk.Bytes()) || a.Exact != chunk.Exact || a.Available && a.Tags != chunk.Tags {
		t.Fatalf("split %d: fields %+v %+v projection %+v %+v", cut, f, g, a, chunk)
	}
	if a.Available && f.Status == 0 {
		plain := b[:f.End]
		if f.Escaped {
			plain = dst[:f.Bytes]
		}
		var v JSONSpelling
		p.ProjectDecoded(plain, &v)
		if !v.Available || !bytes.Equal(v.Bytes(), a.Bytes()) || v.Tags != a.Tags || v.Exact != a.Exact || p.names.Inspect(plain) != f.Name {
			t.Fatalf("decoded %q disagrees with streaming form %v vs %v", plain, a, v)
		}
	}
	return a, f
}

func TestJSONStringProjectedUnits(t *testing.T) {
	p := projectedText(t)
	for _, v := range []struct {
		in, form, exact string
		tags            byte
		available       bool
	}{
		{"Book", "Book", "", 1, true},
		{"B\\u016fok", "B?ok", "Book", 3, true},
		{"Bůok", "B?ok", "Book", 3, true},
		{"\\u0142ook", "?ook", "Book", 3, true},
		{"pa\\u0174\\u0068", "pa?h", "path", 3, true},
		{"\\u0161", "?", "a", 2, true},
		{"\\u0161b", "?b", "ab", 3, true},
		{"\\u0161ba", "?ba", "", 3, true},
		{"_\\u0161b", "_?b", "", 3, true},
		{"Na\\u006de", "Name", "", 1, true},
		{"ä\\u0161b", "_?b", "", 7, true},
		{"\\uD800", "", "", 0, false},
		{"\\u00xx", "", "", 0, false},
		{"\\uD83D\\uDCD9", "", "", 0, false},
		{"📙", "", "", 0, false},
		{"a\xe0\x80b", "", "", 0, false},
		{"\\u0161\\n", "?\n", "", 3, true},
		{strings.Repeat("k", 65), "", "", 0, false},
	} {
		b := []byte(v.in + "\":true")
		for i := 0; i <= len(b); i++ {
			a, f := checkProjectedKey(t, p, b, i)
			if a.Available != v.available || v.available && (string(a.Bytes()) != v.form || a.Tags != v.tags) || a.Exact != v.exact || f.Name.Exact != (v.form == "Name") {
				t.Fatalf("%q at %d %+v %+v", v.in, i, a, f)
			}
		}
	}
	b := []byte("B\\u016fok\"")
	var out JSONString
	var q JSONSpelling
	var dst [32]byte
	if got := testing.AllocsPerRun(500, func() { p.ReadInto(b, dst[:], &out, &q) }); got != 0 {
		t.Fatalf("allocations %v", got)
	}
	if q.Exact != "Book" || string(dst[:out.Bytes]) != "Bůok" {
		t.Fatal("alias lost or canonical spelling replaced")
	}
	p.ReadInto([]byte("\""), nil, &out, &q)
	if q.Exact != "" || q.Tags != 0 || len(q.Bytes()) != 0 || out.Bytes != 0 {
		t.Fatal("retained previous state")
	}
}

func TestJSONStringSpellingCompileErrors(t *testing.T) {
	fn := func(u uint16) JSONMapping { return JSONMapping{Byte: byte(u), Alternate: byte(u)} }
	for _, spec := range []JSONSpellingSpec{{}, {Map: func(uint16) JSONMapping { return JSONMapping{} }}, {Map: fn, Exact: []string{"a\x00z"}}, {Map: fn, Exact: []string{"é"}}, {Map: fn, Exact: []string{strings.Repeat("z", 65)}}} {
		if _, err := CompileJSONStrings(JSONStringSpec{Spelling: &spec}); err == nil {
			t.Fatal("accepted invalid projection")
		}
	}
}

func FuzzJSONProjectionChunks(f *testing.F) {
	p := projectedText(f)
	f.Add([]byte(strings.Repeat("0", 257)), uint16(58))
	for _, s := range []string{"B\\u016fok\"", "\\uDDDD\"", "Na\\u006de\"", "📙\"", "\\ud83d\\udcd9\"", "_\\u0161b\""} {
		f.Add([]byte(s), uint16(2))
	}
	f.Fuzz(func(t *testing.T, b []byte, i uint16) {
		if len(b) > 4096 {
			t.Skip()
		}
		checkProjectedKey(t, p, b, int(i)%(len(b)+1))
	})
}

func TestJSONMemberPrefixContinuation(t *testing.T) {
	p := projectedText(t)
	for _, s := range []string{"", "Book", "aBc.Name", "notebook", "key\\u0061", "Name\\n界", "B\\u016fok", "prefix\\\"", "a\\uD83D\\uDE03", "a\\x", "a\\", "a\x02b", "a\xff", strings.Repeat("book", 20) + "\\u00e1"} {
		for _, size := range []int{0, 3, 64, 256} {
			b := []byte(s + "\"next")
			for cut := 0; cut <= len(b); cut++ {
				var a, d JSONStringReader
				var x, y JSONSpelling
				var left, right [256]byte
				if a.ResetSpelling(p, 7, left[:size], &x) != nil || d.ResetSpelling(p, 7, right[:size], &y) != nil {
					t.Fatal("reset")
				}
				a.wantMarks, d.wantMarks = true, true
				a.key = jsonKeyProjection{recover: true, hashing: true, hash: 23}
				d.key = a.key
				hash, want := uint64(33), uint64(33)
				for i, part := range [][]byte{b[:cut], b[cut:]} {
					// The standalone decoder supplies a byte-by-byte reference.
					n := a.consumeField(part, i == 1, nil, &hash)
					if d.consumeField(part, i == 1, nil, nil) != n {
						t.Fatal("width")
					}
					if a.done {
						break
					}
				}
				for _, c := range b[:a.facts.End-7] {
					want = (want ^ uint64(c)) * jsonFNVPrime
				}
				if hash != want || a.key != d.key || a.marks != d.marks || a.facts != d.facts || left != right || x != y {
					t.Fatalf("projection mismatch size=%d cut=%d name=%q", size, cut, s)
				}
			}
		}
	}
}
