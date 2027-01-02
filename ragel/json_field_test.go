package ragel

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func TestJSONFieldSpellingPartitions(t *testing.T) {
	type token struct {
		event           JSONEvent
		marks           JSONTextMarks
		mag             int
		negative, exact bool
	}
	data := []byte("{\"color\":\"a\\u0001\\u2028\\u2029\\t\",\"note\":\"x\t\x00\",\"tag\":\"\\\\u0001\",\"n\":12.345e-04,\"m\":2e+13,\"over\":1e+123456}")
	for _, active := range []bool{false, true} {
		p := jsonTestPlan(t, JSONContainerSpec{TextMarks: active, BoundariesOnly: true})
		read := func(cuts ...int) []token {
			var r JSONContainerReader
			if err := r.Reset(p, 23); err != nil {
				t.Fatal(err)
			}
			var got []token
			pos := 0
			for i, end := range append(cuts, len(data)) {
				for {
					var e JSONEvent
					n, ok, err := r.Next(data[pos:end], i == len(cuts), &e)
					pos += n
					if err != nil || r.Offset() != 23+pos {
						t.Fatal(err, r.Offset(), pos)
					}
					if !ok {
						if pos != end {
							t.Fatal(pos, end)
						}
						break
					}
					tok := token{event: e}
					switch e.Kind {
					case JSONStringValue:
						tok.marks = r.TextMarks()
					case JSONScalarValue:
						tok.mag, tok.negative, tok.exact = r.Exponent()
					default:
						continue
					}
					got = append(got, tok)
				}
			}
			return got
		}
		want := read()
		if len(want) != 6 || want[3].mag != 4 || !want[3].negative || !want[3].exact ||
			want[4].mag != 13 || want[4].negative || !want[4].exact || want[5].exact {
			t.Fatal(want)
		}
		var a, b JSONTextMarks
		if active {
			a = JSONTextMarks{EscapedC0: 2, EscapedLine: true, EscapedParagraph: true}
			b.RawC0 = 1 | 1<<'\t'
		}
		if want[0].marks != a || want[1].marks != b || want[2].marks != (JSONTextMarks{}) {
			t.Fatal(want)
		}
		var all []int
		for cut := 0; cut <= len(data); cut++ {
			if got := read(cut, cut); !reflect.DeepEqual(got, want) {
				t.Fatal(cut, got, want)
			}
			all = append(all, cut)
		}
		if !reflect.DeepEqual(read(all...), want) {
			t.Fatal("one byte chunks")
		}
		rng := rand.New(rand.NewSource(73))
		for n := 0; n < 12; n++ {
			var cuts []int
			for cut := 0; cut < len(data); cut += 1 + rng.Intn(11) {
				cuts = append(cuts, cut)
			}
			if !reflect.DeepEqual(read(cuts...), want) {
				t.Fatal("partition", cuts)
			}
		}
	}
}

func TestJSONFieldBorrowedQuotes(t *testing.T) {
	const body = "{\"name\":\"a\\\"b\",\"list\":[\"\",1}]"
	q, err := CompileQuotedPlan(QuotedSpec{Quote: '"', Escape: '\\', Open: "{[", Close: "}]", Space: " \t\r\n"})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(body)
	var ends []QuotedSpan
	cur := q.Quotes(data)
	for item, ok := cur.Next(nil); ok; item, ok = cur.Next(nil) {
		ends = append(ends, item)
	}
	for _, detailed := range []bool{false, true} {
		p := jsonTestPlan(t, JSONContainerSpec{BoundariesOnly: true, CheckDelimiters: true, TextMarks: detailed})
		c := p.Read(data, 0)
		var e JSONEvent
		n := 0
		for {
			var hint QuotedSpan
			if n < len(ends) {
				hint = ends[n]
			}
			if !c.NextWithQuote(&e, hint.End+1, hint.Escaped) {
				break
			}
			if e.Kind != JSONKey && e.Kind != JSONStringValue {
				continue
			}
			f := c.Text()
			if f.Start != hint.Start || f.End != hint.End || !f.Closed || f.Escaped != hint.Escaped ||
				(f.Status&Partial != 0) == detailed || f.Status != e.Status {
				t.Fatal(n, e, f, hint)
			}
			n++
		}
		if n != 4 || c.CloseMismatch().Found != '}' || c.CloseMismatch().Expected != ']' ||
			c.Summary().Complete || (c.Summary().Status&Partial != 0) == detailed {
			t.Fatal(c.Summary(), c.CloseMismatch())
		}
	}
	var tags JSONStringSpec
	tags.RawTags['b'] = 8
	key, err := CompileJSONStrings(tags)
	if err != nil {
		t.Fatal(err)
	}
	named := jsonTestPlan(t, JSONContainerSpec{BoundariesOnly: true, Keys: key})
	c := named.Read([]byte("{\"blue\":1}"), 0)
	var event JSONEvent
	if !c.NextWithQuote(&event, 7, false) || !c.NextWithQuote(&event, 7, false) ||
		event.Kind != JSONKey || c.Text().Tags != 8 || c.Text().Status != 0 {
		t.Fatal("borrowed quote masked a requested key projection", event, c.Text())
	}
	single := jsonTestPlan(t, JSONContainerSpec{BoundariesOnly: true})
	for _, end := range []int{-1, 0, 1, 3, 6, 100} {
		c := single.Read([]byte("\"blue\""), 0)
		var e JSONEvent
		if !c.NextWithQuote(&e, end, false) || c.Next(&e) || c.Summary().Complete == (end == 6) || c.Text().End != 5 {
			t.Fatal(end, c.Summary())
		}
	}
}

func TestJSONFieldLayout(t *testing.T) {
	p := jsonTestPlan(t, JSONContainerSpec{})
	for _, tc := range []struct {
		src                           string
		closed, extra, comment, comma bool
	}{
		{"{\"label\":\"//text /* */ ,}\"}", true, false, false, false},
		{"{\"label\":\"blue\",}", true, false, false, true},
		{"{\"layout\":[{},]}", true, false, false, true},
		{"{\"n\":1 /* note , [] */}", true, false, true, false},
		{"{\"n\":1 // note } \n}", true, false, true, false},
		{"{\"n\":/* \" */1}", true, false, true, false},
		{"{\"n\":1} /* info */", true, false, true, false},
		{"{\"n\":1} // hint\n {}", true, true, true, false},
		{"{\"n\":1} /", true, true, false, false},
		{"{\"n\":1 /* unfinished", false, false, true, false},
		{"{\"n\":1} {}", true, true, false, false},
	} {
		var l JSONLayout
		var e JSONEvent
		c := p.Read([]byte(tc.src), 0)
		for c.Next(&e) {
			l.Observe(&c, e)
		}
		if l.RootClosed != tc.closed || l.Extra() != tc.extra || l.Comment != tc.comment || l.TrailingComma != tc.comma {
			t.Fatalf("%q %+v", tc.src, l)
		}
	}
}

func TestJSONFieldMemberBoundaries(t *testing.T) {
	b := []byte("{\"a\":+3,\"b\":0x20,\"c\":NaN,\"d\":-1.2e-8,\"colors\":[\"red\"],\"n\":\"blue\\u2028\"}")
	p := jsonTestPlan(t, JSONContainerSpec{TextMarks: true})
	c := p.Read(b, 0)
	var v JSONMemberView
	var e JSONEvent
	var pairs []string
	for c.Next(&e) {
		var a JSONMemberToken
		for v.Next(&c, e, &a) {
			if a.Kind == JSONKey {
				continue
			}
			name := string(b[a.Name.Start:a.Name.End])
			pairs = append(pairs, name+"="+string(b[a.Content.Start:a.Content.End]))
			switch name {
			case "a":
				if !a.Number.PlusDigit {
					t.Fatal(a)
				}
			case "b":
				if !a.Number.Hexadecimal {
					t.Fatal(a)
				}
			case "c":
				if !a.Number.NonFinite {
					t.Fatal(a)
				}
			case "d":
				if !a.Number.Negative || a.Number.Exponent != 8 || !a.Number.NegativeExponent || a.Number != InspectJSONNumberForm(b[a.Content.Start:a.Content.End]) {
					t.Fatal(a)
				}
			case "n":
				if !a.Marks.EscapedLine {
					t.Fatal(a)
				}
			default:
				t.Fatal(a)
			}
		}
	}
	if strings.Join(pairs, ";") != "a=+3;b=0x20;c=NaN;d=-1.2e-8;n=blue\\u2028" {
		t.Fatal(pairs)
	}
	if !InspectJSONNumberForm([]byte("1e" + strings.Repeat("9", 30))).ExponentOverflow {
		t.Fatal("magnitude wrapped")
	}
}

func TestJSONFieldRootPairs(t *testing.T) {
	p := jsonTestPlan(t, JSONContainerSpec{BoundariesOnly: true})
	for _, tc := range []struct{ input, want string }{
		{"{\"title\":\"blue\",\"a\":[2,3],\"color\":{\"a\":2,\"b\":3}}", "title=\"blue\";a=[2,3];color={\"a\":2,\"b\":3}"},
		{"{\"c\\u006flor\": 4  , \"color\" : null,\"\":true}", "c\\u006flor=4;color=null;=true"},
		{"{\"x\": \"one\" , , \"x\":\"two\"}", "x=\"one\";x=\"two\""},
		{"{\"a\":12, \"b\":\"not closed}", "a=12"},
		{"{\"label\":3, broken, \"second\":4}", "label=3"},
	} {
		b := []byte(tc.input)
		c := p.Read(b, 0)
		var root JSONRootPairs
		var pairs []string
		var e JSONEvent
		for c.Next(&e) {
			var pair JSONRootPair
			if root.Observe(&c, e, &pair) {
				key, v := pair.Key, pair.Value
				pairs = append(pairs, string(b[key.Start:key.End])+"="+string(b[v.Start:v.End]))
			}
		}
		if got := strings.Join(pairs, ";"); got != tc.want {
			t.Fatalf("input=%q got=%q want=%q", tc.input, got, tc.want)
		}
	}
}

func TestJSONCursorCommittedSpans(t *testing.T) {
	raw := []byte("{\"blue\":true}")
	p, err := CompileJSONContainer(JSONContainerSpec{})
	if err != nil {
		t.Fatal(err)
	}
	c := p.Read(raw, 0)
	var e JSONEvent
	if c.Slice(0, 1) != nil || !c.Next(&e) || c.Offset() == 0 {
		t.Fatal("prefix")
	}
	n := c.Offset()
	got := c.Slice(0, n)
	if string(got) != string(raw[:n]) || cap(got) != n || &got[0] != &raw[0] {
		t.Fatal("expected bounded borrowed span")
	}
	if c.Slice(-1, 0) != nil || c.Slice(1, 0) != nil || c.Slice(0, n+1) != nil {
		t.Fatal("uncommitted span exposed")
	}
}
