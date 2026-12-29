package ragel

import (
	"bytes"
	"strings"
	"testing"
)

func TestListContractWideForms(t *testing.T) {
	s := contractListSchema()
	var word string
	for _, width := range []int{9, 11, 16, 12} {
		var b strings.Builder
		for a := range width {
			for k := range width {
				b.WriteByte(byte('a' + a))
				b.WriteByte(byte('A' + k))
			}
		}
		word = b.String()
		s.Fields.Forms = contractForms(t, word)
		p := contractList(t, s)
		raw := []byte("k@" + word + "|j@" + word + "z")
		es := contractBatch(p, raw)
		if len(es) != 2 || !es[0].Value.FormsKnown || es[0].Value.Forms != 1 || !es[1].Value.FormsKnown || es[1].Value.Forms != 0 {
			t.Fatalf("width %d: %+v", width, es)
		}
		contractCuts(t, p, raw, es)
	}
	// An early dictionary miss must not deactivate live positional matches.
	s.Fields.Forms = contractForms(t, word, "[a-zA-Z]+", "a.*")
	f := contractForms(t, "aAaB", "aEaF")
	w, err := CompileFieldWindows(FieldWindow{0, 4, f, 20}, FieldWindow{8, 4, f, 32})
	if err != nil {
		t.Fatal(err)
	}
	d, err := CompileExactIDs([]string{"a", "aZ", "a x", "\"a\""}, []uint16{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	const flags = 1<<56 | 1<<20 | 2<<32
	for _, limit := range [][2]int{{0, 0}, {25, 19}, {12, 1}, {1, 0}} {
		s.Fields.MaxValueBytes, s.Fields.MaxFormBytes = limit[0], limit[1]
		p, err := contractList(t, s).WithValueWindows(w)
		if err != nil {
			t.Fatal(err)
		}
		p, err = p.WithValueContains(1<<56, "aAaB", "aEaF")
		if err != nil {
			t.Fatal(err)
		}
		p, err = p.WithValueDictionary(d)
		if err != nil {
			t.Fatal(err)
		}
		for n := 18; n <= 25; n++ {
			for _, tail := range []string{"", " \t", " \x00x\t ", "\xff z", "\"", "a\x7fA"} {
				x := word[:n] + tail
				raw := []byte("k@" + x + "| k@a x | q@\"a\"| r@\"ab" + x)
				es := contractBatch(p, raw)
				if len(es) != 4 || !es[0].ValueIndexed || es[0].ValueID != 0 || es[1].ValueID != 3 || es[2].ValueID != 4 || !es[2].Quoted {
					t.Fatal("exact continuation", n, tail, limit)
				}
				if tail == "" {
					v := es[0].Value
					known := limit[0] == 0 || n <= limit[0]
					complete := known && (limit[1] == 0 || n <= limit[1])
					if v.Known != known || v.FormsKnown != complete || complete && v.Forms != flags|6 {
						t.Fatalf("width %d limits %v: %+v", n, limit, v)
					}
				}
				contractFeed(t, p, raw, es, 3, make([]byte, len(raw)), 4, 12)
				contractFeed(t, p, raw, es, -1, make([]byte, len(raw)))
			}
		}
		contractNoAllocs(t, p, []byte("k@"+word+"| m@a| q@aZ"))
	}
}

func TestListContractLateWindow(t *testing.T) {
	s := contractListSchema()
	f := contractForms(t, "[a-z]+", "[a-z]+[.][a-z]+", "[a-z0-9]+")
	s.Fields.Forms, s.Fields.MaxFormBytes = f, 277
	jobs := []FieldWindow{{0, 8, f, 8}, {257, 5, f, 16}}
	w, err := CompileFieldWindows(jobs...)
	if err != nil {
		t.Fatal(err)
	}
	p, err := contractList(t, s).WithValueWindows(w)
	if err != nil {
		t.Fatal(err)
	}
	p, err = p.WithValueContains(1<<32, "blue", "green")
	if err != nil {
		t.Fatal(err)
	}
	for _, initial := range []string{"a", "!"} {
		for _, n := range []int{15, 16, 23, 31, 247, 255, 256, 257, 261, 269, 276, 277} {
			prefix := initial + strings.Repeat("a", n-1)
			for _, tail := range []string{"blue", ".blue", "2green", "!", "|k@v", " \t", "\x00", "\x7f", "\xff"} {
				raw := []byte("k@" + prefix + tail + "aaaaaaa| next@ab")
				es := contractBatch(p, raw)
				contractFraming(t, raw, es)
				for _, e := range es {
					b := raw[e.Equal+1 : e.End]
					bits := f.Classify(b) | contractWindows(b, jobs)
					if bytes.Contains(b, []byte("blue")) || bytes.Contains(b, []byte("green")) {
						bits |= 1 << 32
					}
					if e.Value.FormsKnown && e.Value.Forms != bits || !e.Value.FormsKnown && len(b) <= 277 && bytes.IndexByte(b, 255) < 0 {
						t.Fatalf("width %d tail %q: got %+v want %x", n, tail, e.Value, bits)
					}
				}
				contractFeed(t, p, raw, es, 2+n, make([]byte, len(raw)), 3+n)
			}
		}
	}
}

func TestListContractOctetPositions(t *testing.T) {
	s := contractListSchema()
	s.Fields.Forms = contractForms(t, "[!-~]+", "(?s:.*[a-z].*)", "(?s:.*[0-9].*)")
	p := contractList(t, s)
	for _, fill := range []byte{'!', '~'} {
		for i := range 8 {
			raw := []byte("k@" + strings.Repeat(string(fill), 8) + "|tail@ok")
			for c := range 256 {
				raw[2+i] = byte(c)
				es := contractBatch(p, raw)
				contractFraming(t, raw, es)
				if es[len(es)-1].Value.Forms != 3 {
					t.Fatal("next entry changed", i, c)
				}
				known := c < 128 && !(i == 7 && strings.IndexByte(s.Fields.Syntax.Trim, byte(c)) >= 0)
				b := raw[2:es[0].End]
				if es[0].Value.Known != known || es[0].Value.FormsKnown != known || known && es[0].Value.Forms != s.Fields.Forms.Classify(b) {
					t.Fatalf("position %d octet %02x: %+v", i, c, es[0].Value)
				}
				var space [24]byte
				contractFeed(t, p, raw, es, 2+i, space[:], 3+i)
			}
		}
	}
}

func TestListContractFoldedComposition(t *testing.T) {
	s := contractListSchema()
	s.Fields.Forms = contractForms(t, "[a-zA-Z0-9_-]*", "[0-9]{1,12}", "blue(-sky)?", "[A-F0-9]+", "a.+")
	terms := []string{"K", "kk", "Foo", "z", "barbaz", "abcdefg", "I"}
	p, err := contractList(t, s).WithValueContains(32, terms...)
	if err != nil {
		t.Fatal(err)
	}
	for _, term := range []string{"", "k", "f", "fo", "a", "ABCDef", "barba", "zz"} {
		src := append([]byte(term), 0, 0)
		for pair := range 128 * 128 {
			src[len(term)], src[len(term)+1] = byte(pair>>7), byte(pair&127)
			want := s.Fields.Forms.Classify(src)
			lower := strings.ToLower(string(src))
			for _, v := range terms {
				if strings.Contains(lower, strings.ToLower(v)) {
					want |= 32
					break
				}
			}
			if got, mask := p.ProjectSpelling(src); got != want || mask != BuildByteSetMask(string(src)) {
				t.Fatalf("pair %q: got %x want %x", src, got, want)
			}
		}
	}
}

func TestListContractAttachedBudgets(t *testing.T) {
	bound := ListBoundary{End: '#', Tail: '~'}
	for _, veto := range []string{"(", "\t\r (", "*"} {
		s := contractObjectSchema(t)
		s.Fields.Syntax.Trim += "~"
		s.Fields.Objects = contractObjects(t, EncodedObjectSpec{Prefix: "Item", Limit: 40, SingleVeto: veto, RepeatedVeto: "%+"})
		p := contractList(t, s)
		var cursor ListCursor
		cursor.Reset(p)
		for _, head := range []string{"%7B%22Item%3D", "%257B%2522%253D", "%7B%22item=", "%7B%22Item%2"} {
			for _, width := range []int{26, 38, 39, 40, 41, 97} {
				for _, tail := range []string{"~", "\t  ~", " \t |more@p~", " \tx~", "\r ~", "%2~", "\x00y~", "+~"} {
					record := "v@" + head + strings.Repeat("a", width-len(head)) + tail
					raw := []byte(record + "#other@note\x00")
					want := contractBatch(p, raw[:len(record)])
					if !cursor.Attach(raw, bound) {
						t.Fatal("attach")
					}
					var e ListEvent
					for i := range want {
						if !cursor.Next(&e, nil, true) || e != want[i] {
							t.Fatalf("record %q item %d got %+v want %+v", record, i, e, want[i])
						}
					}
					if cursor.Next(&e, nil, true) {
						t.Fatal("crossed record end")
					}
					lo, hi, end, next, nul, done, ok := cursor.Release(raw)
					if !ok || !done || lo != 0 || hi != len(strings.TrimRight(record, s.Fields.Syntax.Trim)) || end != len(record)-1 || next != len(record)+1 || nul != strings.Contains(record, "\x00") {
						t.Fatalf("source offsets %q: [%d,%d) end %d next %d", record, lo, hi, end, next)
					}
				}
			}
		}
		raw := []byte("a@one|b@two~#c@other")
		if n := testing.AllocsPerRun(100, func() {
			var e ListEvent
			if !cursor.Attach(raw, bound) || !cursor.Next(&e, nil, true) {
				t.Fatal("entry")
			}
			if _, _, _, next, _, _, ok := cursor.Release(raw); !ok || next != 13 {
				t.Fatal("release", next)
			}
		}); n != 0 {
			t.Fatal("attached allocations", n)
		}
	}
}
