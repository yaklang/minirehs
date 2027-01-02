package ragel

import (
	"bytes"
	"strings"
	"testing"
)

type jsonEventCheck struct {
	ev       JSONEvent
	text     JSONString
	marks    JSONTextMarks
	keyView  JSONKeyView
	spelling JSONSpelling
	decoded  string
	scalar   JSONScalar
	expMag   int
	expNeg   bool
	expExact bool
	offset   int
	synErr   bool
	broken   bool
}

type jsonRunResult struct {
	events   []jsonEventCheck
	summary  JSONSummary
	mismatch JSONCloseMismatch
	status   GrammarStatus
}

func runJSONReaderRef(p *JSONContainerPlan, raw []byte, parent uint64, chunkSize int) jsonRunResult {
	var r JSONContainerReader
	_ = r.Reset(p, 0)
	_ = r.SetParent(parent)
	var res jsonRunResult
	pos := 0
	for {
		end := len(raw)
		if chunkSize > 0 && pos+chunkSize < end {
			end = pos + chunkSize
		}
		final := end == len(raw)
		for {
			var e JSONEvent
			n, ok, err := r.Next(raw[pos:end], final, &e)
			if err != nil {
				panic(err)
			}
			pos += n
			if !ok {
				break
			}
			syn, brk := r.Faults()
			em, en, ee := r.Exponent()
			res.events = append(res.events, jsonEventCheck{
				ev:       e,
				text:     r.Text(),
				marks:    r.TextMarks(),
				keyView:  r.KeyView(),
				spelling: r.Spelling(),
				decoded:  string(r.Decoded()),
				scalar:   r.Scalar(),
				expMag:   em,
				expNeg:   en,
				expExact: ee,
				offset:   r.Offset(),
				synErr:   syn,
				broken:   brk,
			})
		}
		if final {
			break
		}
	}
	res.summary = r.Summary()
	res.mismatch = r.CloseMismatch()
	res.status = r.Status()
	return res
}

func runJSONCursor(p *JSONContainerPlan, raw []byte, parent uint64, buf *JSONBatchBuf) jsonRunResult {
	var cur JSONCursor
	if buf != nil {
		cur.UseBatchBuf(buf)
	}
	p.ReadInto(raw, parent, &cur)
	var res jsonRunResult
	var e JSONEvent
	for cur.Next(&e) {
		syn, brk := cur.Faults()
		em, en, ee := cur.Exponent()
		res.events = append(res.events, jsonEventCheck{
			ev:       e,
			text:     cur.Text(),
			marks:    cur.TextMarks(),
			keyView:  cur.KeyView(),
			spelling: cur.Spelling(),
			decoded:  string(cur.Decoded()),
			scalar:   cur.Scalar(),
			expMag:   em,
			expNeg:   en,
			expExact: ee,
			offset:   cur.Offset(),
			synErr:   syn,
			broken:   brk,
		})
	}
	res.summary = cur.Summary()
	res.mismatch = cur.CloseMismatch()
	res.status = cur.Status()
	return res
}

func assertJSONRunEqual(t *testing.T, label string, got, want jsonRunResult) {
	t.Helper()
	if len(got.events) != len(want.events) {
		t.Fatalf("%s: event count got=%d want=%d\ngot summary=%+v\nwant summary=%+v", label, len(got.events), len(want.events), got.summary, want.summary)
	}
	for i := range want.events {
		g, w := got.events[i], want.events[i]
		if g != w {
			t.Fatalf("%s: event[%d] mismatch:\n got=%+v\nwant=%+v", label, i, g, w)
		}
	}
	if got.summary != want.summary {
		t.Fatalf("%s: summary mismatch:\n got=%+v\nwant=%+v", label, got.summary, want.summary)
	}
	if got.mismatch != want.mismatch {
		t.Fatalf("%s: CloseMismatch mismatch:\n got=%+v\nwant=%+v", label, got.mismatch, want.mismatch)
	}
	if got.status != want.status {
		t.Fatalf("%s: status mismatch: got=%v want=%v", label, got.status, want.status)
	}
}

func makeJSONParityPlans(t *testing.T) []struct {
	name string
	plan *JSONContainerPlan
} {
	t.Helper()
	names, err := CompileNamePlan(NameSpec{
		Exact:    []string{"@type", "$ref", "id"},
		Contains: []string{"name", "path", "key"},
		Special:  "$@._-",
	})
	if err != nil {
		t.Fatal(err)
	}
	var rawTags [256]uint16
	rawTags['<'] = 1 << 0
	rawTags['>'] = 1 << 1
	rawTags['\''] = 1 << 2
	rawTags['$'] = 1 << 3
	rawTags['@'] = 1 << 4
	rawTags[' '] = 1 << 5

	spellMap := func(u uint16) JSONMapping {
		if u < 128 {
			var tag byte
			if u >= 'A' && u <= 'Z' {
				tag = 1 << 0
			} else if u == '_' || u == '$' || u == '@' {
				tag = 1 << 1
			}
			return JSONMapping{Byte: byte(u), Tags: tag, Alternate: byte(u)}
		}
		if u == 0xFF21 {
			return JSONMapping{Byte: 'A', Tags: 1 << 2, Alternate: 'A'}
		}
		return JSONMapping{}
	}

	keysChangedOnly, err := CompileJSONStrings(JSONStringSpec{
		Names:   names,
		RawTags: rawTags,
		Spelling: &JSONSpellingSpec{
			ChangedOnly: true,
			Exact:       []string{"@type", "$ref", "__proto__"},
			Map:         spellMap,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	keysAlwaysSpell, err := CompileJSONStrings(JSONStringSpec{
		Names:   names,
		RawTags: rawTags,
		Spelling: &JSONSpellingSpec{
			ChangedOnly: false,
			Exact:       []string{"@type", "$ref"},
			Map:         spellMap,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	strTagged, err := CompileJSONStrings(JSONStringSpec{RawTags: rawTags})
	if err != nil {
		t.Fatal(err)
	}
	tightScalars, err := CompileJSONScalars(JSONScalarSpec{FractionDigits: 4, Exponent: 10})
	if err != nil {
		t.Fatal(err)
	}

	return []struct {
		name string
		plan *JSONContainerPlan
	}{
		{"DefaultStrict", jsonTestPlan(t, JSONContainerSpec{})},
		{"FullScreen", jsonTestPlan(t, JSONContainerSpec{
			Keys:            keysChangedOnly,
			Strings:         strTagged,
			Paths:           true,
			CheckDelimiters: true,
			RecoverKeys:     true,
			TextMarks:       true,
			MaxKeyBytes:     256,
			MaxStringBytes:  64,
			Limits:          GrammarLimits{Depth: 128, Events: 65536, DerivedBytes: 128 << 10},
		})},
		{"BoundariesOnly", jsonTestPlan(t, JSONContainerSpec{
			Keys:            keysChangedOnly,
			Strings:         strTagged,
			Paths:           true,
			CheckDelimiters: true,
			BoundariesOnly:  true,
			MaxKeyBytes:     256,
			MaxStringBytes:  64,
		})},
		{"LooseFolded", jsonTestPlan(t, JSONContainerSpec{
			Keys:           keysChangedOnly,
			Strings:        strTagged,
			Paths:          true,
			Loose:          true,
			BoundariesOnly: true,
			FoldedKeySeed:  0x123456789abcdef,
			MaxKeyBytes:    32,
		})},
		{"AlwaysSpelling", jsonTestPlan(t, JSONContainerSpec{
			Keys:           keysAlwaysSpell,
			Strings:        strTagged,
			Paths:          true,
			MaxKeyBytes:    64,
			MaxStringBytes: 32,
		})},
		{"TightBudgets", jsonTestPlan(t, JSONContainerSpec{
			Keys:            keysChangedOnly,
			Strings:         strTagged,
			Scalars:         tightScalars,
			Paths:           true,
			CheckDelimiters: true,
			MaxKeyBytes:     8,
			MaxStringBytes:  8,
			Limits:          GrammarLimits{Depth: 3, Events: 18, DerivedBytes: 24},
		})},
		{"JSONLines", jsonTestPlan(t, JSONContainerSpec{
			Keys:            keysChangedOnly,
			Strings:         strTagged,
			Paths:           true,
			CheckDelimiters: true,
			Records:         JSONLines,
			MaxKeyBytes:     64,
			MaxStringBytes:  64,
		})},
		{"JSONTextLines", jsonTestPlan(t, JSONContainerSpec{
			Keys:            keysChangedOnly,
			Strings:         strTagged,
			Paths:           true,
			CheckDelimiters: true,
			Records:         JSONTextLines,
			MaxKeyBytes:     64,
		})},
		{"JSONContainers", jsonTestPlan(t, JSONContainerSpec{
			Keys:            keysChangedOnly,
			Strings:         strTagged,
			Paths:           true,
			CheckDelimiters: true,
			Records:         JSONContainers,
			SingleQuotes:    true,
			BareKeys:        true,
			MaxKeyBytes:     64,
		})},
	}
}

func TestJSONFastParity(t *testing.T) {
	longKey := strings.Repeat("k", 72)
	longVal := strings.Repeat("v", 96)
	manyFields := "{" + strings.Repeat(`"field_name":"value_text","count":42,"flag":true,`, 30) + `"end":null}`
	deepNested := strings.Repeat(`{"a":[`, 20) + `1,2,3` + strings.Repeat(`]}`, 20)

	inputs := []struct {
		name string
		body string
	}{
		{"Empty", ""},
		{"SpacesOnly", strings.Repeat(" \t\r\n", 12)},
		{"TinyObj", `{"id":1,"name":"Tea"}`},
		{"PlainFields", `{"productName":"Green tea","category":"Beverages","warehouse":"North","quantity":24,"available":true,"currency":"CNY","price":32.5,"color":"green","size":"small","label":"Summer collection"}`},
		{"ArrayStrings", "[" + strings.Repeat(`"A plain string with a few words",`, 17) + `"last"]`},
		{"NestedMix", `{"catalog":{"items":[{"id":12,"name":"Oolong","tags":["tea","fresh"]},{"id":13,"name":"Rice","tags":["grain","local"]}],"meta":{"count":2,"next":null}},"active":true}`},
		{"NumbersAll", `{"z":0,"nz":-0,"i":123456,"ni":-98765,"f":0.123456789012345,"e1":1.25e+4,"e2":1.25E-4,"max":18446744073709551615,"ov":999999999999999999999999,"eov":1e999999,"b1":true,"b2":false,"n":null}`},
		{"EmptyKeyAndLong", `{"":"","` + longKey + `":"` + longVal + `","@type":"<tag>","$ref":"a'b"}`},
		{"ManyFieldsMultiBatch", manyFields},
		{"DeepNested20", deepNested},
		{"TrailingWS40", `{"a":1,"b":"hello","c":[true,false,null]}` + strings.Repeat(" ", 40)},
		{"SingleEscapeInASCII", `{"a":"plain1","b":"plain2","c":"has\nescape","d":"plain3","e":"plain4","f":123,"g":true}`},
		{"AllEscaped", `{"ti\u0074le":"Tea\u0020house","caption":"a \"quote\" and a newline\nhere","icon":"\ud83c\udf75","path":"one\\two"}`},
		{"AllUTF8", `{"展示名称":"春季绿茶","颜色":["新绿","茶色","浅黄色"],"备注":"热水冲泡后静置三分钟","价格":26}`},
		{"MalformedNumbers", `{"a":01,"b":1.,"c":1e,"d":1e+,"e":1.e5,"f":123abc,"g":tru,"h":fals,"i":nul,"j":-}`},
		{"CloseMismatch", `{"outer":{"inner":[1,2,3},"after":"ok"}`},
		{"CloseMismatchNumeric", `{"x":123.45]`},
		{"OmittedComma", `{"first":"one" "second":"two","third":3}`},
		{"MissingColon", `{"first" "second", "third": 3, "fourth": 4}`},
		{"TrailingComma", `{"first":1,"second":2,}`},
		{"SingleAndBare", `{bare_key:'single value',"normal":"double value","num":42}`},
		{"UnterminatedString", `{"alpha":"hello","beta":"world","gamma":"unterminated`},
		{"RawCtrlInString", "{\"alpha\":\"hello\",\"beta\":\"raw\nctrl\",\"gamma\":\"ok\"}" + strings.Repeat(" ", 8)},
		{"MultiLines", "{\"a\":1,\"b\":\"x\"}\n{\"c\":2,\"d\":\"y\"}\r\n\"top_str\"\n12345\n[true,false,null]"},
		{"TextLinesMixed", "{\"a\":1,\"b\":\"hello\"}\nplain text line here\r\n{\"c\":2,\"d\":\"world\"}\nmore plain text\n[1,2,3]"},
		{"AdjacentContainers", `{"a":1,"b":"hello"}{"c":2,"d":"world"}[10,20,30]{"e":true}`},
		{"InvalidUTF8", "{\"a\":\"ok\",\"b\":\"bad\xffbyte\",\"c\":\"after\",\"d\":99}"},
	}

	plans := makeJSONParityPlans(t)
	var batchBuf JSONBatchBuf

	for _, pl := range plans {
		for _, tc := range inputs {
			raw := []byte(tc.body)
			want := runJSONReaderRef(pl.plan, raw, 0x9e3779b97f4a7c15, 0)
			gotStack := runJSONCursor(pl.plan, raw, 0x9e3779b97f4a7c15, nil)
			gotBatch := runJSONCursor(pl.plan, raw, 0x9e3779b97f4a7c15, &batchBuf)
			assertJSONRunEqual(t, pl.name+"/"+tc.name+"/stack", gotStack, want)
			assertJSONRunEqual(t, pl.name+"/"+tc.name+"/batch", gotBatch, want)
		}
	}
}

func TestJSONFastProbeAndDynamicToggle(t *testing.T) {
	p := jsonTestPlan(t, JSONContainerSpec{
		Paths:           true,
		CheckDelimiters: true,
		MaxKeyBytes:     64,
		MaxStringBytes:  64,
	})
	raw := []byte(`{"a":"plain","b":"{\"nested\":1}","c":"[1,2,3]","d":"after_plain","e":42,"f":"probe_me"}`)

	// Test ProbeContainers=true + dynamic ProbeNext=true mid-batch, comparing
	// extBuf vs stack vs no-native (one-byte steps via NextWithQuote/reader).
	runWithProbes := func(useBuf bool) ([]JSONEvent, []JSONString, JSONSummary) {
		var cur JSONCursor
		var buf JSONBatchBuf
		if useBuf {
			cur.UseBatchBuf(&buf)
		}
		p.ReadInto(raw, 7, &cur)
		cur.ProbeContainers = true
		var evs []JSONEvent
		var strs []JSONString
		var e JSONEvent
		for cur.Next(&e) {
			evs = append(evs, e)
			if e.Kind == JSONKey || e.Kind == JSONStringValue {
				strs = append(strs, cur.Text())
			}
			if e.Kind == JSONColon && e.Member.Start > 0 && string(raw[e.Member.Start:e.Member.End]) == "f" {
				cur.ProbeNext = true
			}
			if e.Kind == JSONPrefix {
				// Advance 2 bytes on "b", 0 bytes on others
				if e.Member.Start > 0 && string(raw[e.Member.Start:e.Member.End]) == "b" {
					if err := cur.AdvancePrefix(e.End + 2); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		return evs, strs, cur.Summary()
	}

	evs1, strs1, sum1 := runWithProbes(false)
	evs2, strs2, sum2 := runWithProbes(true)
	if len(evs1) != len(evs2) || len(strs1) != len(strs2) || sum1 != sum2 {
		t.Fatalf("stack vs extBuf mismatch: len=(%d,%d) sum=(%+v,%+v)", len(evs1), len(evs2), sum1, sum2)
	}
	var prefixes int
	for i := range evs1 {
		if evs1[i] != evs2[i] {
			t.Fatalf("event[%d]: %+v vs %+v", i, evs1[i], evs2[i])
		}
		if evs1[i].Kind == JSONPrefix {
			prefixes++
		}
	}
	for i := range strs1 {
		if strs1[i] != strs2[i] {
			t.Fatalf("str[%d]: %+v vs %+v", i, strs1[i], strs2[i])
		}
	}
	if prefixes != 3 {
		t.Fatalf("expected 3 JSONPrefix events (b, c, f), got %d", prefixes)
	}
}

func TestJSONFastZeroAlloc(t *testing.T) {
	plans := makeJSONParityPlans(t)
	p := plans[1].plan // FullScreen
	raw := []byte(`{"productName":"Green tea","category":"Beverages","warehouse":"North","quantity":24,"available":true,"currency":"CNY","price":32.5,"color":"green","size":"small","label":"Summer collection"}`)

	if n := testing.AllocsPerRun(50, func() {
		c := p.Read(raw, 0)
		var e JSONEvent
		for c.Next(&e) {
		}
		if !c.Summary().Complete {
			panic("incomplete")
		}
	}); n != 0 {
		t.Fatalf("stack Read allocs = %v", n)
	}

	var cur JSONCursor
	var buf JSONBatchBuf
	cur.UseBatchBuf(&buf)
	if n := testing.AllocsPerRun(50, func() {
		p.ReadInto(raw, 0, &cur)
		var e JSONEvent
		for cur.Next(&e) {
		}
		if !cur.Summary().Complete {
			panic("incomplete")
		}
	}); n != 0 {
		t.Fatalf("extBuf ReadInto allocs = %v", n)
	}

	// Ensure Decoded() copies lazily and matches raw without allocations.
	p.ReadInto(raw, 0, &cur)
	var e JSONEvent
	for cur.Next(&e) {
		if e.Kind == JSONKey {
			got := cur.Decoded()
			want := raw[e.Start+1 : e.End-1]
			if !bytes.Equal(got, want) {
				t.Fatalf("Decoded mismatch: got %q want %q", got, want)
			}
		}
	}
}

func BenchmarkJSONCursorDrain(b *testing.B) {
	names, _ := CompileNamePlan(NameSpec{
		Exact:    []string{"@type", "$ref", "id"},
		Contains: []string{"name", "path", "key"},
		Special:  "$@._-",
	})
	var rawTags [256]uint16
	rawTags['<'] = 1
	rawTags['>'] = 2
	rawTags['\''] = 4
	keys, _ := CompileJSONStrings(JSONStringSpec{Names: names, RawTags: rawTags})
	strs, _ := CompileJSONStrings(JSONStringSpec{RawTags: rawTags})
	p, err := CompileJSONContainer(JSONContainerSpec{
		Keys:            keys,
		Strings:         strs,
		Paths:           true,
		CheckDelimiters: true,
		MaxKeyBytes:     256,
		MaxStringBytes:  64,
		Limits:          GrammarLimits{Depth: 128, Events: 65536, DerivedBytes: 128 << 10},
	})
	if err != nil {
		b.Fatal(err)
	}

	raw := []byte(`{"productName":"Green tea","category":"Beverages","warehouse":"North","quantity":24,"available":true,"currency":"CNY","price":32.5,"color":"green","size":"small","label":"Summer collection"}`)

	b.Run("Cursor_ExtBuf", func(b *testing.B) {
		var cur JSONCursor
		var buf JSONBatchBuf
		cur.UseBatchBuf(&buf)
		var e JSONEvent
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			p.ReadInto(raw, 0, &cur)
			for cur.Next(&e) {
			}
		}
	})

	b.Run("Cursor_Stack", func(b *testing.B) {
		var cur JSONCursor
		var e JSONEvent
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			p.ReadInto(raw, 0, &cur)
			for cur.Next(&e) {
			}
		}
	})

	b.Run("Reader_GoRef", func(b *testing.B) {
		var r JSONContainerReader
		var e JSONEvent
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = r.Reset(p, 0)
			pos := 0
			for {
				n, ok, _ := r.Next(raw[pos:], true, &e)
				pos += n
				if !ok {
					break
				}
			}
		}
	})
}
