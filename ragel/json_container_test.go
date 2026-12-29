package ragel

import (
	"encoding/json"
	"math"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

type jsonSnapshot struct {
	JSONEvent
	Text                  JSONString
	Key                   JSONKeyView
	Resume                int
	Scalar                JSONScalar
	Copy, Spelling, Alias string
	Tags                  byte
	Field                 FieldFacts
}
type jsonTrace struct {
	tokens  []jsonSnapshot
	words   []GrammarEvent
	summary JSONSummary
}

func jsonTestPlan(t *testing.T, s JSONContainerSpec) *JSONContainerPlan {
	t.Helper()
	p, err := CompileJSONContainer(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func jsonTestRead(t *testing.T, p *JSONContainerPlan, start int, b []byte, cuts ...int) jsonTrace {
	t.Helper()
	var r JSONContainerReader
	var trace jsonTrace
	var gs *GrammarStream
	if p.components.Plan != nil {
		gs = new(GrammarStream)
	}
	if err := r.ResetFields(p, start, gs, func(e GrammarEvent) { trace.words = append(trace.words, e) }); err != nil {
		t.Fatal(err)
	}
	pos := 0
	for i, end := range append(cuts, len(b)) {
		final := i == len(cuts)
		for steps := 0; ; steps++ {
			var e JSONEvent
			n, ok, err := r.Next(b[pos:end], final, &e)
			if err != nil || n < 0 || n > end-pos || steps > 2*len(b)+2 {
				t.Fatal("progress", pos, end, n, err)
			}
			pos += n
			if !ok {
				if pos != end || !final && r.Status()&Partial == 0 {
					t.Fatal("undrained", pos, end, r.Status())
				}
				break
			}
			if e.Start < start || e.End > pos+start || e.Start >= e.End {
				t.Fatal("span", e)
			}
			row := jsonSnapshot{JSONEvent: e}
			switch e.Kind {
			case JSONKey, JSONStringValue:
				v := r.Spelling()
				row.Key, row.Resume = r.KeyView(), r.QuotedPrefixEnd()
				row.Text, row.Copy, row.Spelling, row.Alias = r.Text(), string(r.Decoded()), string(v.Bytes()), v.Exact
				if v.Available {
					row.Tags = v.Tags
				}
				row.Field = r.Field()
			case JSONScalarValue:
				row.Scalar, row.Field = r.Scalar(), r.Field()
			case JSONFragment, JSONText:
				row.Field = r.Field()
			}
			trace.tokens = append(trace.tokens, row)
		}
	}
	trace.summary = r.Summary()
	if trace.summary.RawBytes != len(b) || trace.summary.Status&(Partial|Pending) != 0 {
		t.Fatal(trace.summary)
	}
	return trace
}

func TestJSONContainerSplits(t *testing.T) {
	rng := rand.New(rand.NewSource(382))
	for _, tc := range []struct {
		mode JSONRecords
		body string
	}{
		{JSONSingle, "{\"\\u004eame\"  :[1.23e-4, true,null,{\"book\":\"蓝色\\uD83D\\uDCD9\"}], \"\": \"\"}"},
		{JSONSingle, "[{\"size\":2},3,\"abc\\\"def\",false]"},
		{JSONSingle, "{\"one\":\"\\u00z\",\"two\":tr, \"three\":?data,\"four\":42}"},
		{JSONSingle, "[\"a\\n\", {\"b\":\"\\uD800\"}, \"\\u1"},
		{JSONSingle, "{\"a\": [1,2}, \"x\": \"done\"}"},
		{JSONSingle, "{a_2:'blue', 'b':'绿色', 'c':3}"},
		{JSONSingle, "['bad\\','v'\n]"},
		{JSONSingle, "[\"bad\xff\",1]"},
		{JSONSingle, "{\"a\":{\"b\":[{\"c\":0}]},\"d\":false}"},
		{JSONContainers, "{} [1] {\"a\":\"x\"}"},
		{JSONLines, "\"title\" \n123\r\n{\"color\":\"green\"}"},
		{JSONTextLines, "{}\nnotes: {\"a\":0}\r\nplain\n[\"blue\"]"},
	} {
		p := jsonTestPlan(t, JSONContainerSpec{Limits: GrammarLimits{Depth: 3}, Paths: true, Keys: projectedText(t), Strings: exampleJSONStrings(t), MaxKeyBytes: 24, MaxStringBytes: 8, Records: tc.mode, BareKeys: true, SingleQuotes: true})
		b := []byte(tc.body)
		want := jsonTestRead(t, p, 19, b)
		check := func(cuts ...int) {
			t.Helper()
			got := jsonTestRead(t, p, 19, b, cuts...)
			if !reflect.DeepEqual(got, want) {
				for i, v := range got.tokens {
					if i >= len(want.tokens) {
						t.Fatalf("body %q cut %v extra token %+v", tc.body, cuts, v)
					}
					if v != want.tokens[i] {
						t.Fatalf("body %q cut %v event %d got %+v want %+v", tc.body, cuts, i, v, want.tokens[i])
					}
				}
				t.Fatalf("body %q cuts %v: %+v vs %+v", tc.body, cuts, got.summary, want.summary)
			}
		}
		var all []int
		for i := 0; i <= len(b); i++ {
			check(i, i)
			all = append(all, i)
		}
		check(all...)
		for k := 0; k < 8; k++ {
			var cuts []int
			for i := rng.Intn(4); i < len(b); i += 1 + rng.Intn(6) {
				cuts = append(cuts, i)
			}
			check(cuts...)
		}
	}
}

func TestJSONContainerStrict(t *testing.T) {
	p := jsonTestPlan(t, JSONContainerSpec{})
	for _, src := range []string{"", " ", "{}", "[]", "123", "null", "true false", " \tfalse\n", "01", "0.2e+", "[1,]", "[,1]", "[false,true]", "{\"a\":}", "{\"a\":1,}", "{\"a\" 1}", "{\"a\":0 \"b\":true}", "{\"q\":[]]", "[\n\"a\"]", "\"a\\uD800\"", "\"a\\u00q0\"", "\"open", "\"a\\", "\"\xff\"", "[12,{}]{}", "\"x\":9", "[[] []]", "{\"k\":\"\n\"}", "[t,\"ok\"]"} {
		b := []byte(src)
		got := jsonTestRead(t, p, 0, b)
		if got.summary.Complete != (json.Valid(b) && utf8.Valid(b)) {
			t.Fatalf("%q %+v", src, got.summary)
		}
	}
}

func TestJSONContainerLifecycle(t *testing.T) {
	var r JSONContainerReader
	var out JSONEvent
	if _, _, err := r.Next(nil, false, &out); err == nil {
		t.Fatal("uninitialized")
	}
	if err := r.Reset(nil, 0); err == nil {
		t.Fatal("nil plan")
	}
	p := jsonTestPlan(t, JSONContainerSpec{})
	if err := r.Reset(p, -1); err == nil {
		t.Fatal("negative offset")
	}
	if err := r.Reset(p, math.MaxInt); err != nil {
		t.Fatal(err)
	}
	if n, _, err := r.Next([]byte("x"), false, &out); err == nil || n != 0 {
		t.Fatal("offset wrap")
	}
	if err := r.Reset(p, 5); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Next([]byte("\"a\\u"), false, &out); err != nil || r.Status() != Partial|Pending {
		t.Fatal(r.Status(), err)
	}
	if _, ok, err := r.Next(nil, true, &out); !ok || err != nil || out.Status&Invalid == 0 {
		t.Fatal(out, err)
	}
	if _, ok, err := r.Next(nil, true, &out); ok || err != nil || r.Status()&Pending != 0 {
		t.Fatal(r.Status(), err)
	}
	if _, _, err := r.Next([]byte("x"), true, &out); err == nil {
		t.Fatal("after final")
	}
	for _, s := range []JSONContainerSpec{{Limits: GrammarLimits{Depth: 129}}, {Limits: GrammarLimits{Events: -1}}, {MaxStringBytes: 257}, {MaxKeyBytes: -1}, {Records: 9}, {Components: &JSONComponents{}}} {
		if _, err := CompileJSONContainer(s); err == nil {
			t.Fatal("invalid schema")
		}
	}
}

func TestJSONContainerBudgets(t *testing.T) {
	p := jsonTestPlan(t, JSONContainerSpec{Limits: GrammarLimits{Depth: 2, Events: 3, DerivedBytes: 4}, MaxKeyBytes: 2, MaxStringBytes: 4})
	b := []byte("{\"a\":\"green\",\"deep\":" + strings.Repeat("[", 155) + "0" + strings.Repeat("]", 155) + ",\"next\":1}")
	x := jsonTestRead(t, p, 7, b, 2, 10, len(b))
	if x.summary.Status&Overflow == 0 || !x.summary.Broken || x.summary.Dropped == 0 || x.summary.Events != 3 || x.summary.DerivedBytes != 4 || x.summary.MaxDepth != 156 || x.summary.Depth != 0 || x.summary.Complete {
		t.Fatal(x.summary)
	}
}

func TestJSONContainerFieldViews(t *testing.T) {
	gp, err := CompileSchema(Schema{
		Words: []Word{{ID: 1, Text: "color"}, {ID: 2, Text: "blue"}, {ID: 3, Text: "l", Match: WordContains}},
		Grammar: Grammar{
			Rules:    []Production{{ID: 1, Test: AllOf(InRole(1), HasWord(1)), Export: true}, When(2, DecodedWord(2))},
			Triggers: []Trigger{{When: AllOf(InRole(2), Prior(1)), Enable: ProjectJSON}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	components := JSONComponents{Plan: gp, Key: 1, String: 2, Scalar: 3, Fragment: 4}
	p := jsonTestPlan(t, JSONContainerSpec{Components: &components, MaxKeyBytes: 12, MaxStringBytes: 12})
	components.Key = 99
	b := []byte("{\"color\":\"b\\u006cue\",\"note\":\"blue\",\"color\":[\"blue\"],\"n\":45,\"x\":oops,\"end\":true}")
	const base = 31
	x := jsonTestRead(t, p, base, b)
	for i := 0; i <= len(b); i++ {
		if !reflect.DeepEqual(x, jsonTestRead(t, p, base, b, i)) {
			t.Fatal("field cut", i)
		}
	}
	if x.summary.Status&(Invalid|Recovered) != Invalid|Recovered {
		t.Fatal(x.summary)
	}
	var values, derived, scalar, fragments, found int
	for _, v := range x.tokens {
		switch v.Kind {
		case JSONStringValue:
			values++
			if v.Field.RawStart != v.Text.Start || v.Field.RawEnd != v.Text.End || v.Copy != "blue" {
				t.Fatal(v)
			}
			if v.Field.Active&ProjectJSON != 0 {
				if values != 1 || v.Field.Raw.Has(2) || !v.Field.Derived.Has(2) || v.Field.Derived.View != JSONView || v.Field.Derived.Bytes != 4 {
					t.Fatal(v)
				}
				derived++
			}
		case JSONScalarValue:
			if v.Field.Raw.Bytes != v.End-v.Start || v.Field.Role != 3 {
				t.Fatal(v)
			}
			scalar++
		case JSONFragment:
			if v.Field.Role != 4 || string(b[v.Start-base:v.End-base]) != "oops" {
				t.Fatal(v)
			}
			fragments++
		}
	}
	for _, w := range x.words {
		if w.Word == 3 && w.View == JSONView {
			if string(b[w.RawStart-base:w.RawEnd-base]) != "\\u006c" || w.Start != 1 || w.End != 2 {
				t.Fatal(w)
			}
			found++
		}
	}
	if values != 3 || derived != 1 || found != 1 || scalar != 2 || fragments != 1 {
		t.Fatal(values, derived, found, scalar, fragments)
	}
}

func TestJSONContainerQuotedRecord(t *testing.T) {
	p := jsonTestPlan(t, JSONContainerSpec{Records: JSONQuotedRecord, MaxKeyBytes: 8, MaxStringBytes: 12})
	for _, src := range []string{
		"{\\\"thing\\\":\\\"蓝色\\\",\\\"empty\\\":\\\"\\\",\\\"n\\\":5.6}",
		"[{\\\"items\\\":[true,null,false]}]",
		"{\\\"a\\\":\\\"x\\", "{\\\"a\\\":\\\"abc", "{\\\"name\\\":\\\"line\\n\\\"}",
		"{\\\"abc\\\":\\\"\xe2\x82\\\"}", "{\\\"a\\\":false", "{\\\"a\\\":\\\"q\x00\\\"}",
	} {
		b := []byte(src)
		want := jsonTestRead(t, p, 37, b)
		for cut := 0; cut <= len(b); cut++ {
			x := jsonTestRead(t, p, 37, b, cut)
			if !reflect.DeepEqual(x, want) {
				t.Fatalf("cut=%d input=%q got=%+v want=%+v", cut, src, x.summary, want.summary)
			}
		}
		plain := strings.ReplaceAll(src, "\\\"", "\"")
		valid := json.Valid([]byte(plain)) && utf8.ValidString(plain) && !strings.Contains(plain, "\\")
		if want.summary.Complete != valid {
			t.Fatalf("%q %+v", src, want.summary)
		}
	}
}

func TestJSONContainerInlineStorage(t *testing.T) {
	p := jsonTestPlan(t, JSONContainerSpec{Paths: true, Keys: projectedText(t), MaxKeyBytes: 64, MaxStringBytes: 32})
	b := []byte("{\"\\u004eame\":\"blue\",\"names\":[\"a\",\"b\",1]}")
	if n := testing.AllocsPerRun(10, func() {
		c := p.Read(b, 0)
		var event JSONEvent
		for c.Next(&event) {
		}
		if !c.Summary().Complete {
			panic("framing")
		}
	}); n != 0 {
		t.Fatalf("cursor allocations = %v", n)
	}
}

func TestJSONContainerKeyRecovery(t *testing.T) {
	keys := projectedText(t)
	p := jsonTestPlan(t, JSONContainerSpec{Keys: keys, MaxKeyBytes: 6, RecoverKeys: true, FoldedKeySeed: 31, Paths: true})
	for _, tc := range []struct {
		raw, copy string
		flags     GrammarStatus
		changed   bool
	}{
		{"Name", "Name", 0, false},
		{"\\u004eame", "Name", 0, true},
		{"\\x4Eame", "Name", Invalid | Recovered, true},
		{"\\Name", "Name", Invalid | Recovered, true},
		{"\\u00X", "u00X", Invalid | Recovered, true},
		{"\\x5-", "x5-", Invalid | Recovered, true},
		{"\\u004eeen\\u674ex", "Neenx", Overflow, true},
		{"\\u004eameandmore", "Namean", Overflow, true},
		{"longer\\u0061", "longer", Overflow, false},
		{"\\uD83D\\uDCD9", "📙", 0, true},
		{"ÜB", "ÜB", 0, false},
	} {
		b := []byte("{\"" + tc.raw + "\":2,\"new\":3}")
		var c JSONEvent
		cur := p.Read(b, 0)
		if !cur.Next(&c) || !cur.Next(&c) || c.Kind != JSONKey {
			t.Fatal(c)
		}
		f := cur.Text()
		v := cur.KeyView()
		if f.Status != tc.flags || v.Changed != tc.changed || string(cur.Decoded()) != tc.copy {
			t.Fatalf("%q %+v %+v copy=%q", tc.raw, f, v, cur.Decoded())
		}
		if tc.changed || f.Status == 0 {
			want := uint64(31)
			for _, ch := range []byte(strings.ToLower(tc.copy)) {
				want = (want ^ uint64(ch)) * jsonFNVPrime
			}
			if !v.HashKnown || v.FoldedHash != want || f.Name != keys.names.Inspect([]byte(tc.copy)) {
				t.Fatalf("key %q: %+v %+v", tc.raw, v, f)
			}
		}
		trace := jsonTestRead(t, p, 31, b)
		for i := 0; i < len(b); i++ {
			got := jsonTestRead(t, p, 31, b, i)
			if !reflect.DeepEqual(trace, got) {
				t.Fatalf("%q split=%d", tc.raw, i)
			}
		}
	}
}

func TestJSONContainerCloseMismatch(t *testing.T) {
	p := jsonTestPlan(t, JSONContainerSpec{CheckDelimiters: true})
	const offset = 29
	for _, tc := range []struct {
		src             string
		found, expected byte
		peak            int
	}{
		{"{\"color\":[\"blue\",1}]}", '}', ']', 2},
		{"{\"color\":\"blue]\"}", 0, 0, 0},
		{"{\"color\":\"\\u0z\"]", ']', '}', 1},
		{"\v \f{\"color\":0]", ']', '}', 1},
		{"{\"color\":\f1]", 0, 0, 0},
		{"{\"color\":.5]", ']', '}', 1},
		{"{\"color\":1e+]", ']', '}', 1},
		{"{\"color\":-.]", 0, 0, 0},
		{"{\"color\":.5 6]", 0, 0, 0},
		{"{\"color\":\"blue\"}} tail", '}', 0, 1},
		{"{\"color\":[1,{\"size\":3}]}]", ']', 0, 3},
		{"{\"color\":ok,\"n\":0]", 0, 0, 0},
	} {
		for cut := 0; cut <= len(tc.src); cut++ {
			var r JSONContainerReader
			if err := r.Reset(p, offset); err != nil {
				t.Fatal(err)
			}
			for j, chunk := range [][]byte{[]byte(tc.src[:cut]), nil, []byte(tc.src[cut:])} {
				var e JSONEvent
				for {
					n, ok, err := r.Next(chunk, j == 2, &e)
					if err != nil {
						t.Fatal(err)
					}
					chunk = chunk[n:]
					if !ok {
						break
					}
				}
			}
			got := r.CloseMismatch()
			if got.Found != tc.found || got.Expected != tc.expected || got.MaxDepth != tc.peak ||
				got.Found != 0 && (got.End != got.Start+1 || got.Start < offset || tc.src[got.Start-offset] != tc.found) {
				t.Fatalf("cut=%d %q %+v", cut, tc.src, got)
			}
		}
	}
}

func TestJSONContainerIsolatedReaders(t *testing.T) {
	p := jsonTestPlan(t, JSONContainerSpec{MaxKeyBytes: 8, MaxStringBytes: 8, Paths: true, CheckDelimiters: true})
	for _, name := range []string{"label", "title", "color"} {
		name := name
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var r JSONContainerReader
			var e JSONEvent
			if err := r.Reset(p, 9); err != nil {
				t.Fatal(err)
			}
			incomplete := []byte("{\"prev\":\"x\"] \"tail\\u00")
			for {
				n, ok, err := r.Next(incomplete, false, &e)
				if err != nil {
					t.Fatal(err)
				}
				incomplete = incomplete[n:]
				if !ok {
					break
				}
			}
			if r.Status()&(Invalid|Partial|Pending) != Invalid|Partial|Pending || r.CloseMismatch().Found == 0 {
				t.Fatal(r.Summary())
			}
			const base = 42
			if err := r.Reset(p, base); err != nil {
				t.Fatal(err)
			}
			if r.CloseMismatch().Found != 0 || r.Status() != Partial || len(r.Decoded()) != 0 {
				t.Fatal(r.Summary())
			}
			if err := r.SetParent(71); err != nil {
				t.Fatal(err)
			}
			body := []byte("{\"" + name + "\":[{\"x\":1},2],\"y\":\"z\"}")
			b := body
			var keys, values int
			for {
				n, ok, err := r.Next(b, true, &e)
				if err != nil {
					t.Fatal(err)
				}
				b = b[n:]
				if !ok {
					break
				}
				switch e.Kind {
				case JSONKey:
					keys++
					if e.Member.Start != 0 || e.Name.Start != 0 || !r.KeyView().Active {
						t.Fatal("stale name", e)
					}
				case JSONScalarValue, JSONStringValue:
					want := []string{"x", name, "y"}[values]
					if e.Name.Start < base || string(body[e.Name.Start-base:e.Name.End-base]) != want ||
						e.Array != (values == 1) || (e.Member.Start == 0) != e.Array {
						t.Fatal(e)
					}
					values++
				}
			}
			if s := r.Summary(); !s.Complete || s.Fields != 6 || keys != 3 || values != 3 || s.RawBytes != len(body) {
				t.Fatal(s)
			}
		})
	}
}

func TestJSONContainerPrefixHandoff(t *testing.T) {
	p := jsonTestPlan(t, JSONContainerSpec{MaxStringBytes: 12, CheckDelimiters: true})
	b := []byte("{\"note\":\"{\\\"k\\\":1} tail\",\"color\":\"blue\"}")
	c := p.Read(b, 0)
	c.ProbeContainers = true
	if c.AdvancePrefix(0) == nil {
		t.Fatal("advance without handoff")
	}
	var e JSONEvent
	prefix, values := 0, 0
	for c.Next(&e) {
		switch e.Kind {
		case JSONPrefix:
			prefix++
			if e.Status != Partial|Pending || c.AdvancePrefix(e.End-1) == nil || c.AdvancePrefix(len(b)+1) == nil {
				t.Fatal(e)
			}
			end := e.End + len("{\\\"k\\\":1}")
			if err := c.AdvancePrefix(end); err != nil {
				t.Fatal(err)
			}
			if c.AdvancePrefix(end) == nil {
				t.Fatal("claimed twice")
			}
		case JSONStringValue:
			f := c.Text()
			if values == 0 {
				if string(b[e.Start:e.End]) != "\"{\\\"k\\\":1} tail\"" || string(b[f.Start:f.End]) != " tail" || c.Decoded() != nil {
					t.Fatal(e, f)
				}
			} else if string(c.Decoded()) != "blue" || f.Start != e.Start+1 {
				t.Fatal(e, f)
			}
			values++
		}
	}
	if !c.Summary().Complete || prefix != 1 || values != 2 || c.CloseMismatch().Found != 0 {
		t.Fatal(c.Summary())
	}
}

func TestJSONContainerInterruptedRune(t *testing.T) {
	p := jsonTestPlan(t, JSONContainerSpec{Records: JSONQuotedRecord})
	const base = 17
	for _, s := range []string{"\xe2\x82", "\xe2\x82r", "\xc2", "\xff", "\xf0\x9f\x93"} {
		const before = "{\\\"label\\\":\\\"blue"
		b := []byte(before + s + "\\\"}")
		for i := 0; i <= len(b); i++ {
			x := jsonTestRead(t, p, base, b, i)
			v := x.tokens[3]
			if x.summary.Complete || v.Kind != JSONStringValue || v.Resume != base+len(before) || v.Text.Status&Invalid == 0 {
				t.Fatalf("body=%q cut=%d event=%+v", b, i, v)
			}
		}
	}
}

func TestJSONContainerNameProjection(t *testing.T) {
	p := jsonTestPlan(t, JSONContainerSpec{MaxKeyBytes: 64, Paths: true})
	for _, tc := range []struct {
		name   string
		quotes bool
	}{
		{"green", false},
		{"a\\\"b", true},
		{"\\\"blue\\\"", true},
		{"\\u0061\\\"", false},
		{"\\n\\\"", false},
		{"\\\"\\x41", false},
	} {
		b := []byte("{\"a\":1 \"" + tc.name + "\":[],\"after\":2}")
		for cut := 0; cut <= len(b); cut++ {
			x := jsonTestRead(t, p, 11, b, cut)
			if x.summary.Complete || x.summary.Status&(Invalid|Recovered) != Invalid|Recovered {
				t.Fatal(x.summary)
			}
			key := x.tokens[4]
			if key.Kind != JSONKey || !key.Key.Active || key.Key.QuoteEscapesOnly != tc.quotes || key.Status&Invalid == 0 {
				t.Fatal(tc.name, cut, key)
			}
			if x.tokens[6].Member != (JSONSpan{key.Text.Start, key.Text.End}) || x.tokens[9].Copy != "after" {
				t.Fatal(tc.name, cut, x.tokens[6])
			}
		}
	}
}

// Reusing event storage must not carry the previous array or route into
// an unretained frame or the following top-level record.
func TestJSONContainerEventScopeReset(t *testing.T) {
	p := jsonTestPlan(t, JSONContainerSpec{Records: JSONLines, Paths: true, Limits: GrammarLimits{Depth: 1}})
	const parent = 73
	raw := []byte("[[\"inner\"],\"outer\"]\n\"root\"")
	c := p.Read(raw, parent)
	var e JSONEvent
	var route uint64
	var values int
	for c.Next(&e) {
		if e.Start == 0 {
			route = e.Path
		}
		if e.Kind != JSONStringValue {
			continue
		}
		values++
		switch values {
		case 1:
			if e.Depth != 2 || e.Scope != -1 || e.Array || e.Path != 0 || e.RecordBreak {
				t.Fatalf("unretained frame %+v", e)
			}
		case 2:
			if e.Depth != 1 || e.Scope != 0 || !e.Array || e.Path != route || e.RecordBreak {
				t.Fatalf("outer frame %+v", e)
			}
		case 3:
			if e.Depth != 0 || e.Scope != -1 || e.Array || e.Path != parent || !e.RecordBreak {
				t.Fatalf("following record %+v", e)
			}
		}
	}
	if s := c.Summary(); values != 3 || s.Status&Overflow == 0 || !s.Broken {
		t.Fatalf("values=%d summary=%+v", values, s)
	}
}

func TestJSONCursorDeferredCopies(t *testing.T) {
	keys := projectedText(t)
	keys.mapping.changedOnly = true
	p := jsonTestPlan(t, JSONContainerSpec{
		Keys: keys, Paths: true, FoldedKeySeed: 31, RecoverKeys: true,
		MaxKeyBytes: 4, MaxStringBytes: 3, Limits: GrammarLimits{DerivedBytes: 9},
	})
	raw := []byte(`{"Name":"green","book":"last"}`)
	var e JSONEvent
	c := p.Read(raw, 0)
	c.buf[0], c.spelling.data[0] = '!', '?'
	if !c.Next(&e) || !c.Next(&e) || e.Kind != JSONKey || !c.deferredCopy ||
		c.buf[0] != '!' || c.spelling.data[0] != '?' || c.spelling.Available || c.spelling.Overflow {
		t.Fatal("plain key was materialized", e)
	}
	// Leave the first key unread. Its charge must survive the next token.
	for _, want := range []string{"gre", "bo", ""} {
		if !c.Next(&e) || !c.Next(&e) || !c.deferredCopy || e.Status&Overflow == 0 {
			t.Fatal("missing clipped token", e)
		}
		got := c.Decoded()
		if string(got) != want || len(got) != cap(got) || c.deferredCopy {
			t.Fatalf("decoded %q, want %q", got, want)
		}
		if len(got) > 0 {
			got[0] = '!'
			if c.Decoded()[0] != '!' || raw[c.Text().Start] == '!' {
				t.Fatal("decoded copy aliases input or was rematerialized")
			}
		}
	}
	for c.Next(&e) {
	}
	if s := c.Summary(); s.DerivedBytes != 9 || s != jsonTestRead(t, p, 0, raw, len(raw)).summary {
		t.Fatal("deferred budget changed", s)
	}
	p.ReadInto(raw, 0, &c)
	c.Next(&e)
	c.Next(&e)
	if !c.deferredCopy {
		t.Fatal("expected deferred key")
	}
	p.ReadInto(nil, 0, &c)
	if c.deferredCopy || c.Decoded() != nil {
		t.Fatal("reset retained a deferred copy")
	}

	// Embedded JSONContainerReader.Decoded() must materialize deferred copies
	// across reused cursor documents instead of returning stale buf bytes.
	readDecoded := func(r *JSONContainerReader) string { return string(r.Decoded()) }
	p2 := jsonTestPlan(t, JSONContainerSpec{
		Keys: keys, MaxKeyBytes: 16, MaxStringBytes: 16,
	})
	doc1 := []byte(`{"first":"alpha"}`)
	doc2 := []byte(`{"second":"beta"}`)
	p2.ReadInto(doc1, 0, &c)
	for c.Next(&e) {
		if e.Kind == JSONKey || e.Kind == JSONStringValue {
			_ = c.Decoded()
		}
	}
	p2.ReadInto(doc2, 0, &c)
	var seen []string
	for c.Next(&e) {
		if e.Kind == JSONKey || e.Kind == JSONStringValue {
			if !c.deferredCopy {
				t.Fatalf("expected deferred copy for %v", e.Kind)
			}
			got := string(c.JSONContainerReader.Decoded())
			if c.deferredCopy || readDecoded(&c.JSONContainerReader) != got {
				t.Fatalf("embedded reader decoded %q failed to materialize cleanly", got)
			}
			seen = append(seen, got)
		}
	}
	if len(seen) != 2 || seen[0] != "second" || seen[1] != "beta" {
		t.Fatalf("embedded Decoded() across docs = %v, want [second beta]", seen)
	}
}

func TestJSONCursorKeyAndEscapeParity(t *testing.T) {
	keys := projectedText(t)
	keys.mapping.changedOnly = true
	spec := JSONStringSpec{BeforeEscapedQuote: `\n`}
	spec.RawTags['\\'], spec.RawTags['"'], spec.RawTags['n'] = 1, 2, 4
	values, err := CompileJSONStrings(spec)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"book":{"Name":"a\n\"\\\/\t\r\b\f"},"a\u0062":"é", "Bůok":"\ud800\n","` +
		strings.Repeat("n", 65) + `":"end","a\x42":"done"}`)
	for _, seed := range []uint64{0, 31} {
		for _, paths := range []bool{false, true} {
			p := jsonTestPlan(t, JSONContainerSpec{
				Keys: keys, Strings: values, Paths: paths, FoldedKeySeed: seed, RecoverKeys: true,
				MaxKeyBytes: 80, MaxStringBytes: 8, TextMarks: true,
			})
			// Deliver all content before EOF to force the resumable reader.
			var stream JSONContainerReader
			if err := stream.Reset(p, 0); err != nil {
				t.Fatal(err)
			}
			c := p.Read(raw, 0)
			var e, want JSONEvent
			pos := 0
			for c.Next(&e) {
				n, ok, err := stream.Next(raw[pos:], false, &want)
				pos += n
				if err != nil || !ok || e != want || stream.deferredCopy || stream.data != nil {
					t.Fatalf("at %d: %+v want %+v, err %v", pos, e, want, err)
				}
				if e.Kind != JSONKey && e.Kind != JSONStringValue {
					continue
				}
				if c.Text() != stream.Text() || c.KeyView() != stream.KeyView() || c.TextMarks() != stream.TextMarks() ||
					c.Spelling() != stream.Spelling() || string(c.Decoded()) != string(stream.Decoded()) {
					t.Fatalf("at %d, seed %d, paths %t: %+v want %+v", pos, seed, paths, c.Text(), stream.Text())
				}
			}
			if _, ok, err := stream.Next(raw[pos:], true, &want); err != nil || ok || c.Summary() != stream.Summary() {
				t.Fatalf("summary %+v, want %+v", c.Summary(), stream.Summary())
			}
		}
	}
}
