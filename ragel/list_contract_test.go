package ragel

import (
	"strconv"
	"testing"
)

// The alphabet is deliberately different from formats that embed lists.
// Only the first @ assigns. A | always ends the current entry.
func contractListSchema() ListSchema {
	return ListSchema{Fields: ListSpec{Syntax: ListSyntax{
		Separator: '|', Assign: '@', Quote: '"', Prefix: ':', Trim: " \t\r\n",
		NameBytes: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-",
	}}}
}

func contractForms(t testing.TB, expr ...string) *ASCIIClassifier {
	t.Helper()
	f, err := CompileASCIIClassifier(expr, 1024)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func contractList(t testing.TB, spec ListSchema) *ListProgram {
	t.Helper()
	p, err := CompileListSchema(spec)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func contractBatch(p *ListProgram, raw []byte) []ListEvent {
	var events []ListEvent
	var names ListNames
	cur := p.Read(raw)
	var e ListEvent
	for cur.Next(&e, &names, true) {
		events = append(events, e)
	}
	return events
}

// Replay the same committed facts at every split, including an empty
// non-final feed, a detached final feed and a reused one-byte buffer.
func contractFeed(t testing.TB, p *ListProgram, src []byte, want []ListEvent, cut int, space []byte, further ...int) {
	var store ListNameStore
	store.Reset(space)
	r := p.Reader(&store)
	var e ListEvent
	count := 0
	feed := func(part []byte, final bool) {
		for {
			n, ok := r.Next(part, final, true, &e)
			if n < 0 || n > len(part) || !ok && n != len(part) {
				t.Fatalf("split %d: consumed %d/%d, committed %v", cut, n, len(part), ok)
			}
			if !ok {
				break
			}
			if count >= len(want) {
				t.Fatalf("split %d: extra item %d", cut, count)
			}
			if e != want[count] {
				t.Fatalf("split %d item %d of %q\n got %+v\nwant %+v", cut, count, src, e, want[count])
			}
			if r.proof != (listCheckpoint{}) {
				t.Fatalf("split %d: retained provisional state at item %d", cut, count)
			}
			count++
			part = part[n:]
		}
	}
	if cut < 0 {
		var one [1]byte
		for _, b := range src {
			one[0] = b
			feed(one[:], false)
			one[0] = 0
		}
		feed(nil, true)
	} else {
		feed(src[:cut], false)
		feed(nil, false)
		from := cut
		for _, to := range further {
			feed(src[from:to], false)
			from = to
		}
		feed(src[from:], true)
	}
	if count != len(want) || r.Status()&(Partial|Pending) != 0 || r.pos != len(src) {
		t.Fatalf("split %d: committed %d/%d, position %d/%d, status %d", cut, count, len(want), r.pos, len(src), r.Status())
	}
	if n, ok := r.Next(nil, true, true, &e); n != 0 || ok {
		t.Fatal("second final emitted another item")
	}
}

func contractCuts(t testing.TB, p *ListProgram, raw []byte, want []ListEvent) {
	t.Helper()
	got := contractBatch(p, raw)
	if len(got) != len(want) {
		t.Fatalf("batch length %d, want %d", len(got), len(want))
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("batch item %d of %q\n got %+v\nwant %+v", i, raw, got[i], want[i])
		}
	}
	space := make([]byte, len(raw))
	for cut := -1; cut <= len(raw); cut++ {
		contractFeed(t, p, raw, want, cut, space)
	}
}

func contractNoAllocs(t *testing.T, p *ListProgram, raw []byte) {
	t.Helper()
	want := contractBatch(p, raw)
	space := make([]byte, len(raw))
	if n := testing.AllocsPerRun(100, func() {
		var names ListNames
		c := p.Read(raw)
		var e ListEvent
		i := 0
		for c.Next(&e, &names, true) {
			if i >= len(want) || e != want[i] {
				t.Fatal("batch changed")
			}
			i++
		}
		if i != len(want) {
			t.Fatal("missing item")
		}
		contractFeed(t, p, raw, want, len(raw)/2, space)
	}); n != 0 {
		t.Fatalf("batch and split reads allocated %g times", n)
	}
}

func TestListContractBoundaries(t *testing.T) {
	s := contractListSchema()
	s.Fields.BarePrefixes = []string{"note"}
	p := contractList(t, s)
	raw := []byte(" A_A@ab%7Ccd%40+@@ |  |q@\"hi\"|\tmissing | @no| note : yes| a@| q@\"a|b\"| a \t@ v\t  |")
	want := []struct {
		text                                       string
		equal                                      int
		quoted, unbalanced, bad, prefix, duplicate bool
	}{
		{"A_A@ab%7Ccd%40+@@", 3, false, false, false, false, false},
		{"q@\"hi\"", 1, true, false, false, false, false},
		{"missing", -1, false, false, true, false, false},
		{"@no", 0, false, false, true, false, false},
		{"note : yes", -1, false, false, true, true, false},
		{"a@", 1, false, false, false, false, false},
		{"q@\"a", 1, false, true, false, false, true},
		{"b\"", -1, false, false, true, false, false},
		{"a \t@ v", 3, false, false, true, false, false},
	}
	events := contractBatch(p, raw)
	if len(events) != len(want) {
		t.Fatalf("items %d, want %d", len(events), len(want))
	}
	for i, w := range want {
		e := events[i]
		eq := w.equal
		if eq >= 0 {
			eq += e.Start
		}
		if string(raw[e.Start:e.End]) != w.text || e.Equal != eq || e.First != (i == 0) || e.Quoted != w.quoted || e.Unbalanced != w.unbalanced ||
			e.BadName != w.bad || e.BarePrefix != w.prefix || e.Duplicate != w.duplicate || e.DuplicateUnknown {
			t.Fatalf("item %d: %+v, want %+v", i, e.ListPair, w)
		}
		bad := Invalid | Recovered
		if (e.Status&bad == bad) != (w.unbalanced || w.bad) {
			t.Fatalf("item %d: status %d", i, e.Status)
		}
	}
	contractCuts(t, p, raw, events)
	contractNoAllocs(t, p, raw)
	for _, text := range []string{"", " \t", "||  |"} {
		contractCuts(t, p, []byte(text), nil)
	}
}

func TestListContractNameLifetime(t *testing.T) {
	s := contractListSchema()
	s.ExtraForms = contractForms(t, "[a-z ]+", "a.*")
	s.MaxExtraBytes = 3
	p := contractList(t, s)
	var names ListNameStore
	var buf [7]byte
	names.Reset(buf[:])
	var e ListEvent
	r := p.Reader(&names)
	first := []byte("key@x")
	if n, ok := r.Next(first, false, false, &e); ok || n != len(first) || r.Status() != Partial|Pending {
		t.Fatal("uncommitted item")
	}
	clear(first)
	if _, ok := r.Next(nil, true, true, &e); !ok || e.ExtraKnown || e.Duplicate || e.DuplicateUnknown {
		t.Fatalf("retroactive subscription %+v", e)
	}
	for _, tc := range []struct {
		src                 string
		dup, unknown, known bool
		forms               uint64
	}{{"key@xy", true, false, true, 1}, {"newkey@x", false, true, true, 1}, {"Key@abc", false, false, true, 3}, {"k@abcd", false, false, false, 0}} {
		r = p.Reader(&names)
		if _, ok := r.Next([]byte(tc.src), true, true, &e); !ok || e.Duplicate != tc.dup || e.DuplicateUnknown != tc.unknown ||
			(e.Status&Overflow != 0) != tc.unknown || e.ExtraKnown != tc.known || e.ExtraForms != tc.forms {
			t.Fatalf("%q: %+v", tc.src, e)
		}
	}
	names.Reset(buf[:])
	r = p.Reader(&names)
	if _, ok := r.Next([]byte("key@x"), true, false, &e); !ok || e.Duplicate || e.DuplicateUnknown {
		t.Fatal("reset retained a name")
	}
	var borrowed ListNames
	for i := 0; i < 64; i++ {
		c := p.Read([]byte("tag" + strconv.Itoa(i) + "@one"))
		if !c.Next(&e, &borrowed, false) || e.Duplicate || e.DuplicateUnknown {
			t.Fatal("premature saturation", i)
		}
	}
	c := p.Read([]byte("tag6@two|Tag6@one|other@3"))
	for i := 0; i < 3; i++ {
		if !c.Next(&e, &borrowed, false) || e.Duplicate != (i == 0) || e.DuplicateUnknown != (i != 0) {
			t.Fatalf("saturated index %d: %+v", i, e.ListPair)
		}
	}
	borrowed.Reset()
	for _, k := range borrowed.keys {
		if k != nil {
			t.Fatal("retained borrowed name")
		}
	}
	for i, k := range []string{"first", "second", "second"} {
		if dup, full := borrowed.observe([]byte(k), 13); full || dup != (i == 2) {
			t.Fatal("hash collision", i)
		}
	}
}
