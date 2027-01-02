package ragel

import (
	"hash/fnv"
	"strings"
	"testing"
)

const (
	sampleObject Class = 1 << iota
	sampleMarkup
)

func testResponsePlan(t *testing.T, n int) *ResponsePlan {
	t.Helper()
	q, err := CompileJSONStrings(JSONStringSpec{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileResponsePlan(ResponseSpec{
		SampleBytes: n, CommaWindow: 3, MinCommas: 2, MinColons: 3, CommaExclude: "{}",
		Prefixes: []Word{
			{ID: 1, Text: "{", Match: WordPrefix, Class: sampleObject},
			{ID: 2, Text: "[", Match: WordPrefix, Class: sampleObject},
			{ID: 3, Text: "<page", Match: WordPrefix, FoldASCII: true, Class: sampleMarkup},
		},
		KeysIf: sampleObject, KeysUnless: sampleMarkup, Strings: q, MaxKeyBytes: 12, KeyPrefix: "field:",
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testResponseHash(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("field:" + strings.ToLower(s)))
	return h.Sum64()
}

func TestResponseBodySplits(t *testing.T) {
	p := testResponsePlan(t, 4096)
	const base = 51
	for _, tc := range []struct {
		s        string
		declared Class
		want     []string
	}{
		{" \t{\"Month\":\"June\",\"\\u0041\":\"May\",\"Date\\\"Name\":0,\"\":3,\"DATE\":1}\r\n", 0, []string{"Month", "\\u0041", "Date\\\"Name", "", "DATE"}},
		{"[ {\"café\":0,\"年\":1,\"ÜBER\":2,\"Ψ\":3,\"été\":4} ]", 0, []string{"café", "年", "ÜBER", "Ψ", "été"}},
		{"\"Day\"\t \r\n : 11, \"Day\" : 12", sampleObject, []string{"Day", "Day"}},
		{"{\"Monday\":1,\"Month\": \"Ju", 0, []string{"Monday", "Month"}},
		{"{\"long field label\":1,\"Month\":2}", 0, []string{"Month"}},
		{"{\"Day\":1,\"M\xc3\":2,\"A\xe2\x82z\":3}", 0, []string{"Day", "M\xc3", "A\xe2\x82z"}},
		{"  <PaGe> \"Date\":20", sampleObject, nil},
		{"{\"Day\":11}", sampleMarkup, nil},
		{"Calendar \"Day\":11", 0, nil},
		{"\n  \t", sampleObject, nil},
	} {
		type result struct {
			facts ResponseFacts
			keys  [8]ResponseKey
		}
		read := func(cut int) (o result) {
			var r ResponseReader
			if err := r.Reset(p, base, tc.declared, o.keys[:]); err != nil {
				t.Fatal(err)
			}
			feed := func(b []byte, final bool) {
				if err := r.Feed(b, final); err != nil {
					t.Fatal(err)
				}
				clear(b)
				if !final && r.Status()&Partial == 0 {
					t.Fatal("missing partial")
				}
			}
			if cut < 0 {
				for i := 0; i < len(tc.s); i++ {
					feed([]byte{tc.s[i]}, false)
				}
				feed(nil, true)
			} else {
				feed([]byte(tc.s[:cut]), false)
				feed(nil, false)
				feed([]byte(tc.s[cut:]), true)
			}
			o.facts = r.Facts()
			return o
		}
		want := read(0)
		f := want.facts
		if f.Start != base || f.End != base+len(tc.s) || f.Keys != len(tc.want) ||
			tc.s[f.TrimStart-base:f.TrimEnd-base] != strings.Trim(tc.s, " \t\n\r") {
			t.Fatal(tc.s, f)
		}
		for i, k := range tc.want {
			v := want.keys[i]
			if tc.s[v.Start-base:v.End-base] != k || v.Hash != testResponseHash(k) {
				t.Fatal(tc.s, i, k, v)
			}
		}
		for cut := -1; cut <= len(tc.s); cut++ {
			if got := read(cut); got != want {
				t.Fatalf("split %q at %d: %+v / %+v", tc.s, cut, got, want)
			}
		}
	}
}

func TestResponseBodyLinesAndBudgets(t *testing.T) {
	const s = "a,b,c\r\n{a,b,c}\n1,2,3:::\n4,5,6:::\n"
	p := testResponsePlan(t, len(s))
	var r ResponseReader
	if err := r.Reset(p, 0, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Feed([]byte(s+"7,8,9\n"), true); err != nil {
		t.Fatal(err)
	}
	f := r.Facts()
	if f.Lines != 5 || f.CommaLines != 2 || f.ColonLines != 2 || f.End != len(s) || f.Status != Overflow {
		t.Fatal(f)
	}
	var keys [1]ResponseKey
	if err := r.Reset(p, 0, 0, keys[:]); err != nil {
		t.Fatal(err)
	}
	if err := r.Feed([]byte("{\"One\\"), false); err != nil || r.Status() != Partial|Pending {
		t.Fatal(err, r.Status())
	}
	if err := r.Feed([]byte("\"Name\" "), false); err != nil || r.Status() != Partial|Pending {
		t.Fatal(err, r.Status())
	}
	if err := r.Feed([]byte(":1,\"Next\":2}\na,b,c\n"), true); err != nil {
		t.Fatal(err)
	}
	f = r.Facts()
	if f.Keys != 1 || keys[0].Hash != testResponseHash("One\\\"Name") || f.CommaLines != 1 || f.Status&Overflow == 0 {
		t.Fatal(f, keys)
	}
	if r.Feed(nil, true) == nil {
		t.Fatal("accepted duplicate final input")
	}
}

func TestResponseBodyRecovery(t *testing.T) {
	const s = "{\"May\":1,\"T\\q\":2,\"June\":3,\"Last\":\"M\\"
	p := testResponsePlan(t, len(s))
	var r ResponseReader
	var keys [5]ResponseKey
	if err := r.Reset(p, 80, 0, keys[:]); err != nil {
		t.Fatal(err)
	}
	if err := r.Feed([]byte(s), false); err != nil || r.Status() != Partial|Pending|Invalid|Recovered {
		t.Fatal(err, r.Status())
	}
	if err := r.Feed([]byte("onday\"}"), true); err != nil {
		t.Fatal(err)
	}
	f := r.Facts()
	if f.Keys != 4 || f.End != 80+len(s) || f.Status != Partial|Invalid|Recovered|Overflow {
		t.Fatal(f)
	}
	for i, name := range []string{"May", "T\\q", "June", "Last"} {
		var st GrammarStatus
		if i == 1 {
			st = Invalid | Recovered
		}
		k := keys[i]
		if k.Status != st || k.Hash != testResponseHash(name) || s[k.Start-80:k.End-80] != name {
			t.Fatal(k)
		}
	}
	if err := r.Reset(p, 150, 0, keys[:]); err != nil {
		t.Fatal(err)
	}
	if err := r.Feed([]byte("{\"Day\":1}"), true); err != nil {
		t.Fatal(err)
	}
	if f := r.Facts(); f.Status != 0 || f.Keys != 1 || keys[0].Start != 152 || keys[0].End != 155 || keys[0].Hash != testResponseHash("Day") {
		t.Fatal(f, keys[0])
	}
}

func TestResponseBodyDeclaration(t *testing.T) {
	for _, bad := range []ResponseSpec{
		{}, {SampleBytes: -1}, {SampleBytes: 80, MinCommas: 2},
		{SampleBytes: 80, CommaWindow: 1, MinCommas: 1, CommaExclude: "\n"},
		{SampleBytes: 80, MaxKeyBytes: 12}, {SampleBytes: 80, KeysIf: 1, KeysUnless: 1},
		{SampleBytes: 80, Prefixes: []Word{{ID: 1, Text: "month", Match: WordExact}}},
	} {
		if _, err := CompileResponsePlan(bad); err == nil {
			t.Fatal("accepted invalid declaration", bad)
		}
	}
	p, err := CompileResponsePlan(ResponseSpec{SampleBytes: 1024, CommaWindow: 2, MinCommas: 1, CommaExclude: "X"})
	if err != nil {
		t.Fatal(err)
	}
	var r ResponseReader
	if r.Reset(p, -1, 0, nil) == nil || r.Reset(p, startUnset-512, 0, nil) == nil || r.Feed(nil, true) == nil {
		t.Fatal("invalid reader lifecycle")
	}
	if err := r.Reset(p, 0, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Feed([]byte("hello,X\n{May,June}\nMon,Tue"), true); err != nil {
		t.Fatal(err)
	}
	if f := r.Facts(); f.Lines != 3 || f.CommaLines != 1 {
		t.Fatal(f)
	}
}
