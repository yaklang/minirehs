package ragel

import (
	"bytes"
	"math/rand"
	"testing"
)

func runLanguageFixture(t testing.TB) *LanguagePlan {
	t.Helper()
	terms, err := CompileLiteralMask([]LiteralBit{{Text: "ab"}, {Bit: 1, Text: "cd"}, {Bit: 2, Text: "open:"}, {Bit: 3, Text: "sep:"}, {Bit: 70, Text: "abcz"}})
	if err != nil {
		t.Fatal(err)
	}
	classifier := func(xs ...string) *ASCIIClassifier {
		m, e := CompileASCIIClassifier(xs, 128)
		if e != nil {
			t.Fatal(e)
		}
		return m
	}
	lex, err := CompileBinaryLexicon(BinarySpec{Terms: terms, Prefixes: [][]string{{"!"}}, Operands: &OperandSpec{
		Alphabet: "abcd", Prefix: 1, Pairs: [][2]string{{"ab", "cd"}}, Codes: []OperandCode{
			{Bytes: "\x8c", Kind: OperandString, Width: 1}, {Bytes: "?", Kind: OperandPair}, {Bytes: ".", Kind: OperandStop},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	esc, err := CompileEscapePlan(EscapeOptions{ByteOnly: true, KeepUnknown: true, Hex8: "x", Hex16: "u", Codes: []EscapeCode{{'n', '\n', 0}, {'\\', '\\', 0}}})
	if err != nil {
		t.Fatal(err)
	}
	q := &SpanValues{Views: 3, Widths: [64]uint8{3: 4}, Before: BuildByteSetMask("x"), Classes: classifier("[a-z]+"), Max: 2, Prefix: 65}
	p, e := CompileLanguages(LanguageSpec{
		Terms: terms, Forms: []string{"[a-z]d", "end", "head", "[a-z]+!"}, AtStart: 4, WordStart: 8, MaxStates: 256,
		Orders:  []FormOrder{{First: 1, Last: 2, Reset: BuildByteSetMask(";"), FirstThrough: 80}},
		Prefix:  &LanguageHead{Starts: classifier("(?s:.*)YWJj", "(?s:.*)zzz"), Continue: BuildByteSetMask("ax")},
		Counted: &LengthWord{Trigger: 4, Width: 5, Boundary: BuildByteSetMask("xy"), Digits: 3, Min: 1, Max: 23, Open: "[", Close: "]", Start: BuildByteSetMask("ab"), Continue: BuildByteSetMask("abc")},
		Records: &RadixRecords{Views: 3, Widths: [64]uint8{4}, Records: 2, MaxEncoded: 90, Decode: lex, Boundary: &RecordBoundary{
			Before: BuildByteSetMask("("), After: BuildByteSetMask(")"), Interior: &RecordInterior{Heads: 1, Window: 5, Alphabet: BuildByteSetMask("xy/"), End: BuildByteSetMask("/"), Unique: BuildByteSetMask("/"), Require: [3][4]uint64{BuildByteSetMask("x"), BuildByteSetMask("y")}},
		}},
		Inline: &InlineOperands{Start: BuildByteSetMask("\x8c"), Limit: 12, Views: 3, Lexicon: lex},
		Octets: &OctetSeries{Prefix: "ab", Search: 100, Limit: 6, Lexicon: lex, Views: 1, Spaces: BuildByteSetMask(" ")},
		Radix:  &RadixSeries{Lead: "YWI", Min: 3, Max: 30, Separator: '.', Classes: terms},
		After:  []AfterTerm{{Trigger: 1, Form: classifier("cd"), Limit: 64}},
		Scope:  &LanguageScope{Begin: BuildByteSetMask("{"), End: BuildByteSetMask("}")},
		Span:   &LanguageSpan{After: 8, Values: q, Whole: classifier("[a-z]+"), Stops: BuildByteSetMask(", ")},
		Views: []LanguageView{{Percent: CompilePercentPlan(PercentOptions{AllowMalformed: true, PlusAsSpace: true})},
			{Escape: esc, Parent: 1}, {DropOpen: "[[", DropClose: "]]", InputLimit: 61},
			{Fold: &TermFold{Quotes: "'", Operators: "+", OutputLimit: 80}},
			{Omit: BuildByteSetMask("~"), Parent: 2},
			{Fold: &TermFold{Quotes: "'", Operators: "+", OutputLimit: 80}, Parent: 1},
			{Omit: BuildByteSetMask("\x8c")}},
	})
	if e != nil {
		t.Fatal(e)
	}
	if p.run == nil {
		t.Fatal("missing compiled transitions")
	}
	return p
}

// Scalar pushes are independent of the closed-track dispatch. Force both
// uninterrupted runs and splits across a pending transform and its EOF.
func TestLanguageRunEquivalence(t *testing.T) {
	p := runLanguageFixture(t)
	var ref, got languageCursor
	state := func(r *languageCursor) FlowActions {
		x := &flowActionReader{plan: &FlowActionPlan{languages: p}}
		x.lang[0] = r
		return FlowActions{x}
	}
	a, b := state(&ref), state(&got)
	n := 0
	check := func(src []byte, cut int) {
		t.Helper()
		n++
		ref.reset(p)
		got.reset(p)
		for _, v := range src {
			ref.push(v)
		}
		got.pushSpan(src[:cut])
		got.pushSpan(src[cut:])
		ref.finish()
		got.finish()
		for i := range p.nodes {
			u, ok := ref.facts(i, len(src))
			v, ready := got.facts(i, len(src))
			if u != v || ok != ready {
				t.Fatalf("case %d length %d cut %d view %d facts mismatch", n, len(src), cut, i)
			}
			uf, ok := ref.folded(i, len(src))
			vf, ready := got.folded(i, len(src))
			if uf != vf || ok != ready {
				t.Fatalf("case %d view %d fold mismatch", n, i)
			}
			uq, ok := a.Octets(TrackRaw, i)
			vq, ready := b.Octets(TrackRaw, i)
			if uq != vq || ok != ready {
				t.Fatalf("case %d view %d octet mismatch", n, i)
			}
			for j := 0; j < 2; j++ {
				ur, un, ok := a.RecordEvidence(TrackRaw, i, j)
				vr, vn, ready := b.RecordEvidence(TrackRaw, i, j)
				if ur != vr || un != vn || ok != ready {
					t.Fatalf("case %d view %d record mismatch", n, i)
				}
				us, un, ok := a.SpanValue(TrackRaw, i, j)
				vs, vn, ready := b.SpanValue(TrackRaw, i, j)
				if us != vs || un != vn || ok != ready {
					t.Fatalf("case %d view %d span mismatch", n, i)
				}
				us, un, ok = a.PrefixSpanValue(TrackRaw, i, j)
				vs, vn, ready = b.PrefixSpanValue(TrackRaw, i, j)
				if us != vs || un != vn || ok != ready {
					t.Fatalf("case %d view %d prefix mismatch", n, i)
				}
			}
		}
		if a.RecordStats() != b.RecordStats() {
			t.Fatalf("case %d record accounting", n)
		}
	}
	cases := []string{
		// A closed record can remain readable across an arbitrary ordinary
		// suffix. Another header or a decoder split can reactivate the lane.
		"YWJjYWJj! " + string(bytes.Repeat([]byte("xyz"), 39)) + "(YWJjYWJj) ",
		"sep:item " + string(bytes.Repeat([]byte("long"), 22)) + "sep:value ",
		"YWIw." + string(bytes.Repeat([]byte("Q3"), 71)) + ".tail",
		"%31YWIw.Q2F0c2RvZ3M.p1 end",
		"YWIw.Q2F0c2RvZ3M.%41%42%43 end",

		"", "6120", " 6162 [a ", "head abcdef {abcz} YWI.a.v end",
		"plain count open:3[aba] xopen:1[a]", "a' + 'b%5cx63d [[ab]] a' +  'b",
		"xyxy/YWJj! (YWJjeg==) %20 %5c%5c%75", "ab~z [[[[x]a]] [",
		"literal'@@' + 'cd%6", "\x00\x8c\xefabc\\u0", "YX-xxxy/y/YWJj!! end",
		"%67+%41%5c%78%36%33%64", "a'%2b'b", "xy\xe2\x8c\x80!\x8c\x02ab\x8c\x02cd?.",
		"年末\xc2\x8c 風景 %8c%02ab%8c%02cd?.", " 6162 [no delimiter",
		"xyz[[hole]]" + string(bytes.Repeat([]byte{'w'}, 128)) + "ab",
		"quiet %q YWJj! YWJj%q= yyyy\\\\q \\q",
		"%7b thirty ordinary symbols followed by ab} cd",
		"[[{]] alternating symbols ab{cd} [[}]] abc",
		"prefix with spaces and punctuation %zz[[q]] %41%25%41",
		"abc '  +  ' %5C%71%5c%6e \\q\\n abc %y YWJj! end",
	}
	for _, s := range cases {
		for _, prefix := range []int{0, 45, 61, 81} {
			x := append(bytes.Repeat([]byte{'m'}, prefix), s...)
			x = append(x, " sep:node abcdef xyxy/YWJj"...)
			for j := 0; j <= len(x); j++ {
				check(x, j)
			}
		}
	}
	rng := rand.New(rand.NewSource(19404))
	for i := 0; i < 700; i++ {
		x := make([]byte, rng.Intn(500))
		rng.Read(x)
		for j := 0; j < 9; j++ {
			copy(x[rng.Intn(len(x)+1):], cases[rng.Intn(len(cases))])
		}
		check(x, rng.Intn(len(x)+1))
	}
}

func TestLanguageRunSingleDelivery(t *testing.T) {
	p := runLanguageFixture(t)
	var lane Scratch
	st := flowActionReader{plan: &FlowActionPlan{languages: p}, lane: &lane}
	a := FlowActions{&st}
	for _, text := range []string{"YWJj%65g== open:2[ab] %5Cx63d", "ordinary without any spelling change", "ab %5cx7e [[a]] ' + 'cd", "", "cd %61%62"} {
		var ref languageCursor
		src := []byte(text)
		ref.reset(p)
		for _, b := range src {
			ref.push(b)
		}
		ref.finish()
		st.raw, st.cursor = src, len(src)
		st.langRawState, st.langDecState = langStateDeferred, langStateDeferred
		lane.normBuf = bytes.Clone(src)
		lane.Stats.NormLen, lane.Stats.HasDecoded = len(src), true
		for _, track := range []TrackKind{TrackRaw, TrackDecoded} {
			if _, ok := a.Language(track, 0); !ok {
				t.Fatal("missing source")
			}
			if track == TrackRaw {
				st.raw = nil
			} else {
				lane.normBuf = nil
			}
			ordinary := &flowActionReader{plan: st.plan, lane: &lane, cursor: len(src)}
			ordinary.lang[track] = &ref
			want := FlowActions{ordinary}
			for _, i := range []int{2, 4, 3, 6, 7, 5, 1, 0} {
				u, ok := ref.facts(i, len(src))
				v, ready := a.Language(track, i)
				if ok != ready || u != v {
					t.Fatalf("view %d was not committed with track %d", i, track)
				}
				uf, ok := ref.folded(i, len(src))
				vf, ready := a.FoldedTerms(track, i)
				if ok != ready || uf != vf {
					t.Fatalf("fold %d after release", i)
				}
				rec, nr, ok := want.RecordEvidence(track, i, 0)
				actual, count, ready := a.RecordEvidence(track, i, 0)
				if ok != ready || rec != actual || nr != count {
					t.Fatalf("record %d after release", i)
				}
				value, nv, ok := want.SpanValue(track, i, 0)
				got, count, ready := a.SpanValue(track, i, 0)
				if ok != ready || value != got || nv != count {
					t.Fatalf("value %d after release", i)
				}
			}
		}
	}
}

func TestLanguageRunMissingTrack(t *testing.T) {
	p := runLanguageFixture(t)
	var lane Scratch
	lane.normBuf = []byte("YWJjeg==")
	lane.Stats.NormLen, lane.Stats.HasDecoded = len(lane.normBuf), true
	st := flowActionReader{plan: &FlowActionPlan{languages: p}, lane: &lane, langDecState: langStateDeferred}
	a := FlowActions{&st}
	if _, n, ok := a.RecordEvidence(TrackDecoded, 0, 0); !ok || n != 1 {
		t.Fatal("missing decoded record")
	}
	lane.Stats.NormLen, lane.Stats.HasDecoded = 0, false
	st.langDecState = langStateDeferred
	if _, n, ok := a.RecordEvidence(TrackDecoded, 0, 0); ok || n != 0 || a.RecordStats().Records != 0 {
		t.Fatal("record leaked from previous track")
	}
}

func TestLanguageRunReusesLanes(t *testing.T) {
	p := runLanguageFixture(t)
	var r languageCursor
	x := bytes.Repeat([]byte("regular words in a sentence, and a few numbers 231. "), 120)
	y := []byte("xx%5cx61b [[xx]] open:1[a] sep:abc, ' + ' abc YWJj! %2")
	step := func() {
		for _, data := range [][]byte{x, y} {
			r.reset(p)
			r.pushSpan(data)
			r.finish()
		}
	}
	if n := testing.AllocsPerRun(100, step); n != 0 {
		t.Fatalf("%.1f allocations per reused pair", n)
	}
}

func TestLanguageRunJoinedClipAndLateOperator(t *testing.T) {
	p := runLanguageFixture(t)
	var r languageCursor
	x := append([]byte("abc[[x]]"), bytes.Repeat([]byte("m"), 90)...)
	x = append(x, "cd"...)
	r.reset(p)
	r.pushSpan(x)
	r.finish()
	if f, ok := r.facts(3, len(x)); !ok || f.Bytes != 56 || f.Through != 61 || f.Terms[0]&2 != 0 {
		t.Fatal("an already divergent leaf passed its source cutoff")
	}
	x = []byte("several ordinary words before a'%2b'b")
	r.reset(p)
	r.pushSpan(x)
	r.finish()
	if f, ok := r.folded(6, len(x)); !ok || !f.Changed || f.Terms[0]&1 == 0 {
		t.Fatal("fold ignored a parent-produced operator")
	}
	if f, ok := r.folded(4, len(x)); !ok || f.Changed {
		t.Fatal("derived operator escaped into source spelling")
	}
}

func TestLanguageRunRecordDemand(t *testing.T) {
	p := runLanguageFixture(t)
	src := []byte("YWJj%65g==")
	st := flowActionReader{plan: &FlowActionPlan{languages: p}, raw: src, cursor: len(src), langRawState: langStateDeferred}
	a := FlowActions{&st}
	if _, ok := a.Language(TrackRaw, 0); !ok {
		t.Fatal("source unavailable")
	}
	if n := a.RecordStats().Records; n != 1 {
		t.Fatalf("source exposed %d records", n)
	}
	st.raw = nil
	if q, n, ok := a.RecordEvidence(TrackRaw, 1, 0); !ok || n != 1 || q.Decoded.Bytes != 4 {
		t.Fatalf("unavailable transformed record: count=%d ok=%t", n, ok)
	}
	if n := a.RecordStats().Records; n != 2 {
		t.Fatalf("reported %d records after two requests", n)
	}
	if _, ok := a.Language(TrackRaw, 1); !ok || a.RecordStats().Records != 2 {
		t.Fatal("duplicate request changed accounting")
	}
}

func BenchmarkLanguageCommittedViews(b *testing.B) {
	p := runLanguageFixture(b)
	for _, c := range []struct{ name, unit string }{
		{"Text", "summer morning warmth, quiet hills. "},
		{"Nested", "ordinary %61 data + %5cx41 with [[x]] a'%2b'b. "},
	} {
		data := bytes.Repeat([]byte(c.unit), 256)
		b.Run(c.name, func(b *testing.B) {
			var r languageCursor
			r.reset(p)
			r.pushSpan(data)
			r.finish()
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			b.ResetTimer()
			for j := 0; j < b.N; j++ {
				r.reset(p)
				r.pushSpan(data)
				r.finish()
			}
		})
	}
}

func TestLanguageRunAfterWindow(t *testing.T) {
	// Deferred access must respect the same inclusive end as the
	// streaming recognizer, even without a record or octet subscriber.
	m, err := CompileASCIIClassifier([]string{"[0-9]+!"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileLanguages(LanguageSpec{
		Terms: languageWords(t),
		After: []AfterTerm{{Trigger: 1 << 4, Form: m, First: true, Limit: 10}},
		Views: []LanguageView{{Percent: CompilePercentPlan(PercentOptions{AllowMalformed: true})}},
	})
	if err != nil {
		t.Fatal(err)
	}
	st := flowActionReader{plan: &FlowActionPlan{languages: p}}
	a := FlowActions{&st}
	for _, row := range []struct {
		text     string
		raw, alt uint64
	}{
		{"start:12!", 1, 1},
		{"start:123!", 1, 1},
		{"start:1234!", 0, 0},
		{"start:123%21", 0, 1},
	} {
		st.raw, st.cursor, st.langRawState = []byte(row.text), len(row.text), langStateDeferred
		for view, want := range []uint64{row.raw, row.alt} {
			if f, ok := a.Language(TrackRaw, view); !ok || f.After != want {
				t.Errorf("width=%d view=%d after=%d want=%d", len(row.text), view, f.After, want)
			}
		}
	}
}
