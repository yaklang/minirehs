package ragel

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"testing"
)

func TestLanguageRecordEvidence(t *testing.T) {
	terms := languageWords(t)
	lex, e := CompileBinaryLexicon(BinarySpec{Terms: terms, Prefixes: [][]string{{"a", "b", "c"}}})
	if e != nil {
		t.Fatal(e)
	}
	start, e := CompileASCIIClassifier([]string{"(?s:.*)YWJj", "(?s:.*)H4sI"}, 32)
	if e != nil {
		t.Fatal(e)
	}
	spec := RadixRecords{Views: 3, Widths: [64]uint8{4, 4}, Records: 2, MaxEncoded: 128, MaxExpanded: 16, Decode: lex, Gzip: true}
	pct := CompilePercentPlan(PercentOptions{AllowMalformed: true})
	decl := LanguageSpec{Terms: terms, Prefix: &LanguageHead{Starts: start}, Records: &spec, Views: []LanguageView{{Percent: pct}}}
	plan, e := CompileLanguages(decl)
	if e != nil {
		t.Fatal(e)
	}
	spec.Views = 2
	if _, e = CompileLanguages(decl); e == nil {
		t.Fatal("lost shared record prefix")
	}
	var r languageCursor
	st := flowActionReader{plan: &FlowActionPlan{languages: plan}}
	st.lang[0] = &r
	a := FlowActions{state: &st}
	run := func(data string) {
		r.reset(plan)
		for i := 0; i < len(data); i++ {
			r.push(data[i])
		}
		if _, _, ready := a.RecordEvidence(0, 0, 0); ready {
			t.Fatal("leaked pending record")
		}
		r.finish()
	}
	run("!YWJj%65g==")
	raw, N, ok := a.RecordEvidence(0, 0, 0)
	child, n, committed := a.RecordEvidence(0, 1, 0)
	if !ok || !committed || N != 1 || n != 1 || raw.Start != 1 || raw.End != 5 || raw.Decoded.Bytes != 3 || raw.Decoded.Prefix != 1 || child.Decoded.Bytes != 4 || child.Decoded.Terms[1] != 1<<14 || raw.Decoded.Terms[1] != 0 {
		t.Fatalf("fork %+v %+v", raw, child)
	}
	run("YWJjeg==")
	if v := a.RecordStats(); v.Records != 1 || v.Symbols != 6 || v.Decoded != 4 || v.Status != 0 {
		t.Fatal(v)
	}
	run("YWJj!YWJj!YWJj")
	if v := a.RecordStats(); v.Records != 2 || v.Status != Truncated {
		t.Fatal(v)
	}
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, e = w.Write(bytes.Repeat([]byte("abcz"), 12)); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	run(base64.StdEncoding.EncodeToString(buf.Bytes()))
	f, _, _ := a.RecordEvidence(0, 0, 0)
	if f.Codec != RecordGzip || f.Status != Truncated || f.Expanded.Bytes != 16 || f.Expanded.Terms[1] != 1<<14 {
		t.Fatal(f)
	}
	run("plain")
	if v := a.RecordStats(); v != (RecordStats{}) {
		t.Fatalf("facts outlived field: %+v", v)
	}
	if n := testing.AllocsPerRun(100, func() { run("!YWJj%65g==") }); n != 0 {
		t.Fatalf("%f allocations", n)
	}
}

func TestRadixBoundariesBelongToEachRecord(t *testing.T) {
	lex, err := CompileBinaryLexicon(BinarySpec{})
	if err != nil {
		t.Fatal(err)
	}
	start, err := CompileASCIIClassifier([]string{"(?s:.*)YWJj"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	tail, err := CompileASCIIClassifier([]string{"[.][.]", "--", " +!", "-"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	b := RecordBoundary{Tail: tail}
	b.Before[0] = 1 << '<'
	b.After[0] = 1 << '>'
	spec := RadixRecords{Boundary: &b, StopPair: '-', Views: 1, Widths: [64]uint8{4}, Records: 3, MaxEncoded: 128, Decode: lex}
	spec.Ignore[0] = 1 << ' '
	p, err := CompileLanguages(LanguageSpec{Terms: languageWords(t), Prefix: &LanguageHead{Starts: start}, Records: &spec})
	if err != nil {
		t.Fatal(err)
	}
	b = RecordBoundary{}
	var r languageCursor
	st := flowActionReader{plan: &FlowActionPlan{languages: p}}
	st.lang[0] = &r
	a := FlowActions{state: &st}
	for _, tc := range []struct {
		text          string
		i             int
		before, after bool
		tail          uint64
	}{
		{"YWJj.. <Y W> YWJj=", 0, false, true, 1},
		{"YWJj.. <Y W> YWJj=", 1, true, false, 0},
		{"<YWJj=..>", 0, true, true, 1},
		{"YWJj--", 0, false, false, 10},
		{"YWJj- ", 0, false, false, 0},
		{"YWJj-", 0, false, false, 0},
		{"YWJj  !", 0, false, false, 4},
		{"YWJj   ZQ=..", 0, false, false, 1},
	} {
		r.reset(p)
		for j := range tc.text {
			r.push(tc.text[j])
		}
		r.finish()
		f, n, ok := a.RecordEvidence(0, 0, tc.i)
		if !ok || n <= tc.i || f.Before != tc.before || f.After != tc.after || f.Tail != tc.tail {
			t.Errorf("%q record %d: %v %v %d", tc.text, tc.i, f.Before, f.After, f.Tail)
		}
	}
}
