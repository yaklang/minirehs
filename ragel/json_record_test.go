package ragel

import (
	"reflect"
	"strings"
	"testing"
)

func testRecordPlan(t *testing.T) *QuotedPlan {
	t.Helper()
	s := QuotedSpec{
		Quote: '"', Escape: '\\', Open: "{[", Close: "}]", Space: " \t\r\n",
		Outside:  "abcdefghijklmnopqrstuvwxyz0123456789,:-+.E",
		Literals: []string{"blue", "2028", "1", "label", "\\u"},
	}
	s.Tags['b'], s.Tags['1'], s.Tags['\t'] = 1, 2, 4
	p, err := CompileQuotedPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestJSONRecordConsumers(t *testing.T) {
	q := testRecordPlan(t)
	text, err := q.JSONStrings()
	if err != nil {
		t.Fatal(err)
	}
	p := jsonTestPlan(t, JSONContainerSpec{Keys: text, Strings: text, TextMarks: true})
	// Reuse both producers across unrelated fields, including failures.
	var a, b JSONRecordIndex
	var c JSONCursor
	for _, tc := range []struct {
		src      string
		complete bool
	}{
		{"{\"label\":[\"blue\", 2, {\"name\":\"t\"}],\"empty\":\"\"}", true},
		{"{\"label\" : \"a\\\"b\", \"count\":-5.1e-2,\"items\":[null,false,true]}", true},
		{"[{\"title\":\"\\u2028\\u0001\",\"x\":\"\\\\u2028\"}, \"青色\"]", true},
		{"{\"a\":\"\\u12\\\"bc\", \"b\":\"other\"}", true},
		{"{\"a\":0.00,\"b\":-0,\"c\":22,\"d\":1e0}", true},
		{"{\"a\":+2,\"b\":01,\"c\":3.}", true},
		{"[1.e2, .5, 1+2, 9e]", true},
		{"{\"a\":\"x\" \"b\": 2}", false},
		{"{\"label\":! , \"next\":\"blue\"}", false},
		{"{\"label\": [2,3}", false},
		{"{\"x\":true,\"title\":\"half", false},
		{"{\"a\":1,}", false},
		{"[] []", false},
		{"[truefalse]", false},
		{"[---]", false},
		{"[1,\"\",1,\"a\"]", true},
		{"{\"first\":\"blue\"}", true},
	} {
		data := []byte(tc.src)
		const base = 39
		if err := a.Reset(base, len(data)); err != nil {
			t.Fatal(err)
		}
		_ = b.Reset(base, len(data))
		if a.Status()&Partial == 0 || a.Complete() {
			t.Fatal(a.Status())
		}
		x, y := q.Quotes(data), q.Quotes(data)
		var xc, yc QuoteCounts
		var spans []QuotedSpan
		var marks []JSONTextMarks
		for {
			f, ok := x.NextRecord(&xc, &a)
			g, ok2 := y.Next(&yc)
			if f != g || ok != ok2 || xc != yc || x.Peak != y.Peak || x.Bad != y.Bad {
				t.Fatalf("lexical projection %q %+v %+v", tc.src, f, g)
			}
			if !ok {
				break
			}
			marks = append(marks, a.EscapedMarks())
			if f.Closed {
				spans = append(spans, f)
			}
		}
		p.ReadInto(data, 0, &c)
		var e JSONEvent
		i := 0
		for c.Next(&e) {
			b.Observe(&c, e)
			if e.Kind == JSONKey || e.Kind == JSONStringValue {
				if i >= len(marks) || b.EscapedMarks() != marks[i] {
					t.Fatalf("escape marks %q at %d", tc.src, i)
				}
				i++
			}
		}
		b.Finish()
		if len(marks) != i || a.Complete() != tc.complete || b.Complete() != tc.complete {
			t.Fatalf("input %q want complete=%v got %v %v", tc.src, tc.complete, a.Status(), b.Status())
		}
		first, second, quotes := a.Cursor(), b.Cursor(), a.Cursor()
		var f, g JSONRecordToken
		n := 0
		for first.Next(&f) {
			if !second.Next(&g) || f != g || f.Start < base || f.End <= f.Start || f.End > base+len(data) {
				t.Fatalf("events %q %+v %+v", tc.src, f, g)
			}
			n++
		}
		if second.Next(&g) || (n != 0) != tc.complete {
			t.Fatal(tc.src, n, g)
		}
		for _, s := range spans {
			end, esc := quotes.NextQuote()
			if end != base+s.End+1 || esc != s.Escaped {
				t.Fatalf("endpoints %q %d %+v", tc.src, end, s)
			}
		}
		if end, _ := quotes.NextQuote(); end != 0 {
			t.Fatal(end)
		}
	}
}

func TestJSONRecordBounds(t *testing.T) {
	p := testRecordPlan(t)
	var idx JSONRecordIndex
	run := func(src string) {
		_ = idx.Reset(0, len(src))
		c := p.Quotes([]byte(src))
		for {
			if _, ok := c.NextRecord(nil, &idx); !ok {
				break
			}
		}
	}
	run("[" + strings.Repeat("\"\",", 681) + "\"a\"]")
	if !idx.Complete() || idx.MaxDepth() != 1 {
		t.Fatal(idx.Status())
	}
	run("[" + strings.Repeat(" ", JSONRecordBytes-2) + "]")
	if !idx.Complete() {
		t.Fatal(idx.Status())
	}
	run("[" + strings.Repeat(" ", JSONRecordBytes-1) + "]")
	if idx.Status()&Overflow == 0 || idx.Complete() {
		t.Fatal(idx.Status())
	}
	run(strings.Repeat("[", 64) + strings.Repeat("]", 64))
	if !idx.Complete() || idx.MaxDepth() != 64 {
		t.Fatal(idx.Status())
	}
	run(strings.Repeat("[", 65) + strings.Repeat("]", 65))
	if idx.Status()&Overflow == 0 || idx.Complete() {
		t.Fatal(idx.Status())
	}
	for _, s := range []string{"[", "{\"name\":", "[\"abc\\"} {
		run(s)
		if idx.Status()&(Invalid|Partial) != (Invalid | Partial) {
			t.Fatalf("truncation %q %v", s, idx.Status())
		}
	}
	if idx.Reset(-1, 2) == nil || idx.Reset(int(^uint(0)>>1), 1) == nil {
		t.Fatal("offset accepted")
	}
	b := []byte("[{\"label\":\"red\"}]")
	c := p.Quotes(b)
	_ = idx.Reset(10, len(b))
	if _, ok := c.NextRecord(nil, &idx); !ok || idx.Status()&Pending == 0 {
		t.Fatal(idx.Status())
	}
	d := idx.Cursor()
	var token JSONRecordToken
	if d.Next(&token) {
		t.Fatal("partial record was published")
	}
	_ = idx.Reset(0, len(b))
	c = p.QuotesPrefix(b, 4)
	for {
		if _, ok := c.NextRecord(nil, &idx); !ok {
			break
		}
	}
	if idx.Status()&Invalid == 0 || idx.Complete() {
		t.Fatal(idx.Status())
	}
	run("{\"next\":1}")
	if !idx.Complete() {
		t.Fatal("reset retained a failed field")
	}
	if n := reflect.TypeOf(idx).Size(); n > JSONRecordBytes {
		t.Fatal("index larger than its input budget", n)
	}
}

func TestJSONRecordReadInto(t *testing.T) {
	p := jsonTestPlan(t, JSONContainerSpec{Paths: true, TextMarks: true, MaxKeyBytes: 24, MaxStringBytes: 24})
	var c JSONCursor
	var e JSONEvent
	p.ReadInto([]byte("{\"a\":\"{other\"}"), 17, &c)
	c.ProbeContainers = true
	for c.Next(&e) && e.Kind != JSONPrefix {
	}
	if e.Kind != JSONPrefix {
		t.Fatal(e)
	}
	b := []byte("{\"item\":\"[plain]\"}")
	p.ReadInto(b, 23, &c)
	d := p.Read(b, 23)
	var f JSONEvent
	for c.Next(&e) {
		if !d.Next(&f) || e != f || c.Text() != d.Text() || c.TextMarks() != d.TextMarks() || string(c.Decoded()) != string(d.Decoded()) {
			t.Fatal(e, f)
		}
	}
	if d.Next(&f) || c.Summary() != d.Summary() || !c.Summary().Complete {
		t.Fatal(c.Summary(), d.Summary())
	}
	var empty *JSONContainerPlan
	empty.ReadInto(nil, 0, &c)
	if c.Next(&e) {
		t.Fatal(e)
	}
}

func TestJSONRecordNumberProjection(t *testing.T) {
	q := testRecordPlan(t)
	p := jsonTestPlan(t, JSONContainerSpec{})
	projection := JSONRecordProjection{DecimalTag: func(f JSONNumberForm) bool {
		return f.PlusDigit || f.Negative || f.Exponent == 12 || f.NegativeExponent && f.Exponent == 2
	}}
	for _, atom := range []string{"0", "1.02", "1e-02", "1e12", "-3.5", "2e-1", "0e0", "3.1e+012", "1E+011", "1e", "2e+", "0e-1.0", "+4", "01", "3.", "2.1e2e4", "1.23e+1", "1e+00012", "null", "true", "false"} {
		raw := []byte("{\"item\":" + atom + "}")
		var a, b JSONRecordIndex
		_ = a.ResetProjection(0, len(raw), &projection)
		_ = b.ResetProjection(0, len(raw), &projection)
		c := q.Quotes(raw)
		for {
			if _, ok := c.NextRecord(nil, &a); !ok {
				break
			}
		}
		d := p.Read(raw, 0)
		var e JSONEvent
		for d.Next(&e) {
			b.Observe(&d, e)
		}
		b.Finish()
		want := projection.DecimalTag(InspectJSONNumberForm([]byte(atom)))
		if !a.Complete() || !b.Complete() || a.Tagged() != want || b.Tagged() != want {
			t.Fatalf("atom=%q complete %v/%v tags %v/%v want %v", atom, a.Complete(), b.Complete(), a.Tagged(), b.Tagged(), want)
		}
		for _, idx := range []*JSONRecordIndex{&a, &b} {
			cur := idx.Cursor()
			var member JSONMemberView
			var v JSONMemberToken
			var tok JSONRecordToken
			seen := false
			for cur.Next(&tok) {
				if member.Record(tok, &v) && tok.Kind == JSONScalarValue {
					seen = true
					if string(raw[v.Name.Start:v.Name.End]) != "item" || string(raw[tok.Start:tok.End]) != atom || tok.Tagged != want {
						t.Fatal(atom, tok, v)
					}
				}
			}
			if !seen {
				t.Fatal(atom)
			}
		}
	}
}

func TestJSONRecordBorrowedBuffer(t *testing.T) {
	plan := jsonTestPlan(t, JSONContainerSpec{TextMarks: true})
	var count int
	allocs := testing.AllocsPerRun(100, func() {
		var local [512]byte
		n := copy(local[:], "{\"items\":[\"green\",2]}")
		c := plan.Read(local[:n], 0)
		var index JSONRecordIndex
		if index.Reset(0, n) != nil {
			t.Fatal("reset")
		}
		var e JSONEvent
		count = 0
		for c.Next(&e) {
			index.Observe(&c, e)
			count++
		}
		index.Finish()
		if !index.Complete() {
			t.Fatal("missing committed root")
		}
	})
	if count == 0 || allocs != 0 {
		t.Fatalf("events %d allocations %g", count, allocs)
	}
}
