package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func TestListContractValueCompleteness(t *testing.T) {
	s := contractListSchema()
	for i, edit := range []func(*ListSpec){
		func(s *ListSpec) { s.MaxFormBytes = -1 }, func(s *ListSpec) { s.MaxValueBytes = -1 }, func(s *ListSpec) { s.Forms = &ASCIIClassifier{} },
	} {
		bad := s
		edit(&bad.Fields)
		if _, err := CompileListSchema(bad); err == nil {
			t.Fatalf("accepted value declaration %d", i)
		}
	}
	f := contractForms(t, "[A-Za-z]+", "[a-z0-9]+", "[+0-9A-Z%]+")
	s.Fields.NameContains = []string{"pair"}
	s.Fields.Forms, s.Fields.MaxValueBytes, s.Fields.MaxFormBytes = f, 16, 8
	p := contractList(t, s)
	raw := []byte("a@b|b@|c@abcXYZ| d@%3B+99| e@abc    |f@abcdefghi|g@x@@|h@十|pair@test| i@" + strings.Repeat("a", 18) + "|k@hi")
	want := contractBatch(p, raw)
	known := []struct{ value, forms bool }{
		{true, true}, {true, true}, {true, true}, {true, true}, {false, false},
		{true, false}, {true, true}, {false, false}, {false, false}, {false, false}, {true, true},
	}
	if len(want) != len(known) {
		t.Fatal("value count", len(want))
	}
	for i, e := range want {
		m, mask := f.ClassifyWithMask(raw[e.Equal+1 : e.End])
		v := ListValue{Known: known[i].value, FormsKnown: known[i].forms}
		if v.Known {
			v.Mask = [2]uint64{mask[0], mask[1]}
		}
		if v.FormsKnown {
			v.Forms = m
		}
		if e.Value != v {
			t.Fatalf("value %d got %+v want %+v", i, e.Value, v)
		}
	}
	contractCuts(t, p, raw, want)
	s.Fields.MaxValueBytes = 8
	p = contractList(t, s)
	for _, n := range []int{7, 8, 9} {
		b := []byte("key@" + strings.Repeat("A", n) + "|tail@z")
		es := contractBatch(p, b)
		if len(es) != 2 || es[0].Value.Known != (n <= 8) || es[0].Value.FormsKnown != (n <= 8) || es[0].End != 4+n ||
			es[1].Value.Forms != 3 || es[1].Value.Mask[1] != 1<<('z'&63) {
			t.Fatalf("boundary %d: %+v", n, es)
		}
		contractCuts(t, p, b, es)
	}
}

func TestListContractValueWidths(t *testing.T) {
	s := contractListSchema()
	s.Fields.Forms = contractForms(t, "([0-9]{5})+", "[a-z]+", "[a-z]+[.][a-z]+", "[A-Z]{2,15}")
	raw := []byte("a@| b@A| c@AB| d@ABC| e@ABCD| f@AB.CD| g@ABC.D| h@ABCD123| i@ABCD1234|id@12345678901234567890| id@abcdefgh.abcd| label@Blue%20Lake+Park| k@\"new town\"| k@| n@ABCDEFGHJKLMN   | z@Z")
	for _, bounds := range [][2]int{{1, 0}, {0, 1}, {7, 3}, {5, 7}, {0, 0}, {7, 0}, {8, 7}, {9, 8}, {15, 9}, {16, 0}, {17, 15}, {0, 16}, {0, 17}} {
		s.Fields.MaxValueBytes, s.Fields.MaxFormBytes = bounds[0], bounds[1]
		p := contractList(t, s)
		want := contractBatch(p, raw)
		if len(want) != 16 {
			t.Fatal("event count", len(want))
		}
		for _, e := range want {
			b := raw[e.Equal+1 : e.End]
			ok := (bounds[0] == 0 || len(b) <= bounds[0]) && (e.End == len(raw) || raw[e.End] == '|')
			if e.Value.Known != ok {
				t.Fatalf("bounds %v spelling %q: %+v", bounds, b, e.Value)
			}
			if !ok {
				continue
			}
			m, mask := s.Fields.Forms.ClassifyWithMask(b)
			if e.Value.Mask != [2]uint64{mask[0], mask[1]} || e.Value.FormsKnown && e.Value.Forms != m ||
				!e.Value.FormsKnown && (bounds[1] == 0 || len(b) <= bounds[1]) {
				t.Fatalf("bounds %v spelling %q: %+v", bounds, b, e.Value)
			}
		}
		contractCuts(t, p, raw, want)
	}
	s.Fields.Forms = contractForms(t, "[0-9]{8}", "[a-z]{8}")
	s.Fields.MaxValueBytes, s.Fields.MaxFormBytes = 0, 0
	p := contractList(t, s)
	b := []byte("a@abcdefgh| b@01234567| c@abcd1234| d@ABcdEfgh| e@abcdefghx")
	es := contractBatch(p, b)
	if len(es) != 5 {
		t.Fatal("branch event count", len(es))
	}
	for i, bits := range []uint64{2, 1, 0, 0, 0} {
		if !es[i].Value.FormsKnown || es[i].Value.Forms != bits {
			t.Fatal("alternative", i, es[i].Value)
		}
	}
	contractCuts(t, p, b, es)
}

// Independently classify each prefix at the declared position. The tests do
// not use the optimized plan's job list, which may share or discard entries.
func contractWindows(data []byte, jobs []FieldWindow) uint64 {
	var out uint64
	for _, j := range jobs {
		for end := j.Start + 1; end <= min(j.Start+j.Width, len(data)); end++ {
			out |= j.Classifier.Classify(data[j.Start:end]) << j.Shift
		}
	}
	return out
}

func TestListContractCombinedValues(t *testing.T) {
	s := contractListSchema()
	s.Fields.NameExact = []string{"Key"}
	s.Fields.Forms = contractForms(t, "[A-Za-z0-9_-]+", "[A-F0-9]+", "a.+")
	s.Fields.MaxValueBytes, s.Fields.MaxFormBytes = 80, 80
	base := contractList(t, s)
	f := contractForms(t, "(?i:abc)", "Bee", "[Qq]", "%7[Bb]%22", "%7[Bb]%22na", "[ ]", "b")
	jobs := []FieldWindow{{13, 4, f, 32}, {0, 8, f, 20}, {0, 8, f, 20}, {8, 4, f, 48}}
	w, err := CompileFieldWindows(jobs...)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]FieldWindow{{{1, 5, f, 32}, {3, 9, f, 32}}, {{1, 4, f, 62}}} {
		if _, err := CompileFieldWindows(bad...); err == nil {
			t.Fatal("accepted window overlap or overflow")
		}
	}
	p, err := base.WithValueWindows(w)
	if err != nil {
		t.Fatal(err)
	}
	const hit = 1 << 57
	terms := []string{"Apricot", "BOOK", "yz", "ffx", "7b%22nu", "!!", "1234", "p", "tuner."}
	for _, bad := range []string{"", "x ", "j|", "x\n", "aβ", strings.Repeat("j", 64)} {
		if _, err := p.WithValueContains(hit, bad); err == nil {
			t.Fatalf("accepted word %q", bad)
		}
	}
	for _, collision := range []uint64{1, 1 << 20, 1 << 32, 1 << 48} {
		if _, err := p.WithValueContains(collision, "apple"); err == nil {
			t.Fatal("overlapping output", collision)
		}
	}
	p, err = p.WithValueContains(hit, terms...)
	if err != nil {
		t.Fatal(err)
	}
	values := []string{"a", "a b", "a b c", "alpha", "apple", "ax", "*", "{}"}
	ids := []uint16{9, 8, 3, 7, 6, 4, 13, 55}
	dict, err := CompileExactIDs(values, ids)
	if err != nil {
		t.Fatal(err)
	}
	p, err = p.WithValueDictionary(dict)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.WithValueDictionary(dict); err == nil {
		t.Fatal("replaced dictionary")
	}
	check := func(raw []byte, all bool) {
		want := contractBatch(base, raw)
		for i := range want {
			e := &want[i]
			if e.Equal <= e.Start || e.NameMatch {
				continue
			}
			b := raw[e.Equal+1 : e.End]
			e.ValueIndexed = true
			for j, v := range values {
				if string(b) == v {
					e.ValueID = ids[j]
				}
			}
			flags := contractWindows(b, jobs)
			if w.Classify(b) != flags {
				t.Fatalf("windows of %q", b)
			}
			bits := s.Fields.Forms.Classify(b) | flags
			for _, word := range terms {
				if strings.Contains(strings.ToLower(string(b)), strings.ToLower(word)) {
					bits |= hit
					break
				}
			}
			if a, m := p.ProjectSpelling(b); a != bits || m != BuildByteSetMask(string(b)) {
				t.Fatalf("spelling %q got %x want %x", b, a, bits)
			}
			if e.Value.FormsKnown {
				e.Value.Forms = bits
			}
		}
		if all {
			contractCuts(t, p, raw, want)
			return
		}
		got := contractBatch(p, raw)
		if len(got) != len(want) {
			t.Fatalf("entry count %q", raw)
		}
		for i, e := range got {
			if e != want[i] {
				t.Fatalf("spelling %q entry %d: got %+v want %+v", raw, i, e, want[i])
			}
		}
		contractFeed(t, p, raw, want, len(raw)/2, make([]byte, len(raw)))
	}
	for _, sample := range []string{
		"n@a| n@a b | m@a b c| name@apple| k@alpha |x@ax| n@|@a| Key@a| y|z@a ",
		"n@{}| name@* | v@a | z@ a| q@alpha \t \r\n", "n@a b \t z|k@a\x00",
		"a@%7B%22NU%22|v@blue|z@%7b%22nu", "x@P  |c@bo|d@ok", "v@ a P q|w@", "a@" + strings.Repeat("s", 79) + "yz",
		"z@你好|w@fF", "x@123|z@4|Key@1234", "k@ |e@ABc|w@Bee|f@Q|k@ next|k@%7B%22names|k@abc........ |k@QABC1234Bee01abC|k@K0%0~|k@Aé",
	} {
		check([]byte(sample), true)
	}
	for _, word := range terms {
		for n := 0; n <= 12; n++ {
			check([]byte("a@"+strings.Repeat("0", n)+word+"99|a2@ok|unbound|h@"+strings.ToUpper(word)), true)
		}
	}
	for _, tc := range []struct {
		seed             int64
		count, width     int
		prefix, alphabet string
	}{
		{57, 3000, 51, "n@a", "a bcx@\r|\"%\t\x00\xff"}, {91, 2000, 85, "k@", "123456789AbceqBQE \t"}, {812, 4000, 130, "k@", "aBFxyzp!13049_ \t.oFk|@"},
	} {
		rng := rand.New(rand.NewSource(tc.seed))
		for i := 0; i < tc.count; i++ {
			raw := []byte(tc.prefix)
			for n := rng.Intn(tc.width); n > 0; n-- {
				raw = append(raw, tc.alphabet[rng.Intn(len(tc.alphabet))])
			}
			check(raw, false)
		}
	}
	contractNoAllocs(t, p, []byte("n@alpha| q@a b| r@*| s@QABC1234Bee01abC|n@BOOK"))
}
