package ragel

import (
	"strings"
	"testing"
)

func contractKeys(t testing.TB) *TextPlan {
	t.Helper()
	keys, err := CompileTextPlan(TextSpec{Words: []Word{{ID: 1, Text: "tea", Match: WordExact, Class: 8}}})
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func contractFragments(t testing.TB, plan ListFragmentPlan) *ListProgram {
	t.Helper()
	g, err := CompileListNamesWithFragmentPlan(contractListSchema(), contractKeys(t), plan)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// Adding an observer may change only its declared facts. In particular the
// first assignment must discard all speculative matches in the same entry.
func contractAddedFacts(t testing.TB, base, p *ListProgram, raw []byte, mask uint64, extra ...uint64) {
	t.Helper()
	want := contractBatch(base, raw)
	if len(want) != len(extra) {
		t.Fatalf("got %d events, want %d", len(want), len(extra))
	}
	for i := range want {
		if want[i].FragmentFacts&mask != 0 || extra[i]&^mask != 0 {
			t.Fatalf("overlapping outputs at %d", i)
		}
		want[i].FragmentFacts |= extra[i]
	}
	contractCuts(t, p, raw, want)
}

func TestListContractSuffixCounters(t *testing.T) {
	root := contractFragments(t, ListFragmentPlan{First: 2, Prefixes: 11, ContinueAfter: "t ,>",
		Forms: contractForms(t, "tea ", "book,", "book,[a-z]+", "leaf,", "[a-z]+>green")})
	base, err := root.WithFragmentPrefixLimit(ListPrefixLimit{On: 6, Separator: '>', Trim: " ", MaxBytes: 3})
	if err != nil {
		t.Fatal(err)
	}
	length := ListFragmentSuffix{After: 2, Plan: ListFragmentPlan{First: 14, Forms: contractForms(t, "[a-z]+", "b", "[a-z]+"), Prefixes: 2}, Count: 4, MaxBytes: 4}
	const sequence = "(?:[a-z~]+,)*"
	last := ListFragmentSuffix{After: 5, Plan: ListFragmentPlan{First: 8, Forms: contractForms(t, sequence+"[a-z~]+", sequence+"[a-z~]+", sequence)}, Count: 2, Reset: 4, MaxBytes: 3, Opaque: '~'}
	for i, edit := range []func(*ListFragmentSuffix){
		func(s *ListFragmentSuffix) { s.After = 3 }, func(s *ListFragmentSuffix) { s.After = 9 },
		func(s *ListFragmentSuffix) { s.Plan.First = 4 }, func(s *ListFragmentSuffix) { s.Opaque = 255 },
		func(s *ListFragmentSuffix) { s.MaxBytes = 1023 }, func(s *ListFragmentSuffix) { s.Count = 64 },
		func(s *ListFragmentSuffix) { s.Reset = s.Count }, func(s *ListFragmentSuffix) { s.Plan.Forms = nil },
	} {
		s := length
		edit(&s)
		if _, err := base.WithFragmentSuffixes(s); err == nil {
			t.Fatalf("accepted invalid counter %d", i)
		}
	}
	p, err := base.WithFragmentSuffixes(last, length)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.WithFragmentSuffixes(length); err == nil {
		t.Fatal("rebound suffixes")
	}
	raw := []byte("tea blue|tea brown|tea red|tea blu@sky|tea | tea \xff|leaf,big| leaf,\xffab|leaf,green,red|leaf,green|leaf,red,|leaf,big ,red|bee>green|book,read| tea b   ")
	contractAddedFacts(t, base, p, raw, 128|3<<13, 3<<13, 2<<13, 1<<13, 0, 0, 0, 128, 128, 128, 0, 0, 0, 0, 0, 3<<13)
}

func contractCompare(t testing.TB) (*ListProgram, ListFragmentComparison) {
	base := contractFragments(t, ListFragmentPlan{First: 3, Prefixes: 3, ContinueAfter: "n ",
		Forms: contractForms(t, "note ", "card ", "card [a-z]+", "[a-z]+")})
	const token = "[A-Za-z0-9_~-]+"
	const left = "[ \t]*" + token
	const both = left + "[ \t]*:[ \t]*" + token
	return base, ListFragmentComparison{After: 3, First: 62, Forms: contractForms(t, both+"!?", left, both), MaxBytes: 512, Opaque: '~'}
}

func TestListContractComparison(t *testing.T) {
	base, c := contractCompare(t)
	p, err := base.WithStreamingFragmentComparison(c)
	if err != nil {
		t.Fatal(err)
	}
	const unknown uint64 = 1 << 61
	const equal, different = unknown << 1, unknown << 2
	const all = unknown | equal | different
	// Opaque bytes can enter the same lexical class without becoming equal.
	raw := []byte("note Tea:Tea!| note tea:Tea| note a:bb|note \t周 : 月 | note 北:北| note ~~~:木 |note tea:|note a:a@z| green@tea|note blue:blue! extra|note a:a  |note b:b!\t\r\n")
	contractAddedFacts(t, base, p, raw, all, equal, different, different, different, equal, different, 0, 0, 0, 0, equal, equal)
	lim := strings.Repeat("a", 253)
	raw = []byte("note " + lim + ":" + lim + "|note " + lim + ":" + lim + "!|note red:red|note a:z@v|note x:x")
	contractAddedFacts(t, base, p, raw, all, equal, unknown, equal, 0, equal)
	contractNoAllocs(t, p, raw)
	for _, n := range []int{65535, 65536, 65537} {
		raw = []byte("note a:" + strings.Repeat("a", n-7) + "|note x:x")
		want := contractBatch(base, raw)
		if len(want) != 2 {
			t.Fatalf("size %d: missing records", n)
		}
		want[0].FragmentFacts |= unknown
		want[1].FragmentFacts |= equal
		got := contractBatch(p, raw)
		if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("size %d: truncated comparison or leaked state", n)
		}
		contractFeed(t, p, raw, want, -1, nil)
	}
	for i, parts := range [][]string{{"abc", "a|abc", "ab"}, {"abc", "a", "abcX"}, {"abc", "aX", "abc"}} {
		spec := c
		spec.Forms = contractForms(t, parts...)
		q, err := base.WithStreamingFragmentComparison(spec)
		if err != nil {
			t.Fatalf("capture %d: %v", i, err)
		}
		contractAddedFacts(t, base, q, []byte("note abc"), all, unknown)
	}
	for i, edit := range []func(*ListFragmentComparison){
		func(v *ListFragmentComparison) { v.After = 4 }, func(v *ListFragmentComparison) { v.After = 30 },
		func(v *ListFragmentComparison) { v.First = 63 }, func(v *ListFragmentComparison) { v.First = 4 },
		func(v *ListFragmentComparison) { v.MaxBytes = 0 }, func(v *ListFragmentComparison) { v.MaxBytes = 513 },
		func(v *ListFragmentComparison) { v.Forms = nil }, func(v *ListFragmentComparison) { v.Forms = contractForms(t, "a", "b", "b") },
		func(v *ListFragmentComparison) { v.Forms = contractForms(t, "a", "b ", "c") },
	} {
		spec := c
		edit(&spec)
		if _, err := base.WithStreamingFragmentComparison(spec); err == nil {
			t.Fatalf("accepted comparison %d", i)
		}
	}
}

func contractSpans(t *testing.T, p *ListProgram, text string, spans ...ListSpan) {
	t.Helper()
	raw := []byte(text)
	want := contractBatch(p, raw)
	if len(want) != len(spans) {
		t.Fatalf("events %d, spans %d", len(want), len(spans))
	}
	for i := range want {
		if want[i].FragmentSpan != spans[i] {
			t.Fatalf("span %d: got %+v want %+v", i, want[i].FragmentSpan, spans[i])
		}
	}
	contractCuts(t, p, raw, want)
	contractNoAllocs(t, p, raw)
}

func TestListContractMarkedSpan(t *testing.T) {
	root := contractFragments(t, ListFragmentPlan{Forms: contractForms(t, "tag ", "entry "), First: 1, Prefixes: 3, ContinueAfter: "t"})
	span := ListSuffixSpan{Begin: 2, Mark: 4, Forms: contractForms(t, "blue", "[a-z]+", "[a-z~]+")}
	a := ListFragmentSuffix{After: 1, Plan: ListFragmentPlan{First: 3, Forms: contractForms(t, " +[a-z~]+!", " +[a-z~]+", " +[a-z~]+")}, Span: span, Opaque: '~'}
	b := ListFragmentSuffix{After: 2, Plan: ListFragmentPlan{First: 4, Forms: contractForms(t, "[a-z! ]+!", "[a-z! ]+", "[a-z! ]*[a-z!]")}, Span: span}
	b.Span.Previous = true
	p, err := root.WithFragmentSuffixes(a, b)
	if err != nil {
		t.Fatal(err)
	}
	for i, edit := range []func(*ListFragmentSuffix){
		func(s *ListFragmentSuffix) { s.Span.Mark = 0 }, func(s *ListFragmentSuffix) { s.Span.Forms = nil },
		func(s *ListFragmentSuffix) { s.Span.Begin = 8 }, func(s *ListFragmentSuffix) { s.Count = 2; s.MaxBytes = 2 },
	} {
		s := a
		edit(&s)
		if _, err := root.WithFragmentSuffixes(s); err == nil {
			t.Fatalf("accepted span %d", i)
		}
	}
	contractSpans(t, p, "tag   blue!|tag  b\xff!|tag  blue!@dark|tag  blue|entry blue  !|entry tea!!|entry red!  |entry lake! next|entry !!!|tag  blue!",
		[]ListSpan{{6, 10, 7}, {5, 7, 0}, {}, {}, {6, 10, 7}, {6, 10, 0}, {6, 9, 6}, {}, {6, 8, 0}, {5, 9, 7}}...)
	for _, n := range []int{65535, 65536, 65543} {
		raw := []byte("tag  " + strings.Repeat("a", n-6) + "!")
		want := contractBatch(p, raw)
		var span ListSpan
		if n <= 65535 {
			span = ListSpan{5, 65534, 6}
		}
		if len(want) != 1 || want[0].FragmentSpan != span {
			t.Fatalf("span at %d bytes: %+v", n, want)
		}
		contractFeed(t, p, raw, want, n-1, nil)
	}
}

func TestListContractPendingEnd(t *testing.T) {
	root := contractFragments(t, ListFragmentPlan{Forms: contractForms(t, "memo "), First: 2, Prefixes: 1})
	s := ListFragmentSuffix{After: 2, Plan: ListFragmentPlan{First: 3, Forms: contractForms(t, "[a-z ]+!?", "[a-z ]+")},
		Span: ListSuffixSpan{Begin: 2, Mark: 2, Forms: contractForms(t, "tea", "tea +", "tea +time")}}
	p, err := root.WithFragmentSuffixes(s)
	if err != nil {
		t.Fatal(err)
	}
	s.Span.Previous = true
	if _, err := root.WithFragmentSuffixes(s); err == nil {
		t.Fatal("accepted conflicting pending marks")
	}
	contractSpans(t, p, "memo tea   |memo tea   !   |memo tea  time  |memo tea  @yes|memo tea  ",
		[]ListSpan{{5, 8, 1}, {5, 11, 2}, {5, 14, 4}, {}, {5, 8, 1}}...)
}

func TestListContractPhraseComposition(t *testing.T) {
	_, c := contractCompare(t)
	// Bind the other terminal to a comparison, alongside the marked phrase.
	root := contractFragments(t, ListFragmentPlan{First: 3, Prefixes: 7, ContinueAfter: "n ",
		Forms: contractForms(t, "note ", "pair ", "word ")})
	c.After = 4
	base, err := root.WithStreamingFragmentComparison(c, ListFragmentSuffix{After: 3,
		Plan: ListFragmentPlan{First: 7, Forms: contractForms(t, "[a-zA-Z0-9! ]+!", "[a-zA-Z0-9! ]+", "[a-zA-Z0-9! ]*[a-zA-Z0-9!]")},
		Span: ListSuffixSpan{Begin: 2, Mark: 4, Previous: true, Forms: contractForms(t, ".+")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		spec  PhraseSpec
		text  string
		count int
	}{
		{phraseFixture(), "paper label|album old Sky  |note paper Red !|note paper old with 42 Blue!!!|note paper leaf!@value|album old blue@red|note album item  !   |paper green 19|note blue 234!|paper " + strings.Repeat("x", 61) + "|paper end|pair abc:abc|pair d:D|note album item!", 14},
		{PhraseSpec{MaxBytes: 12, Separators: " ", States: []PhraseState{{Name: "colour", Rules: []PhraseRule{{Pattern: "blue", Output: 1}}}}}, "paper label|blue   |blue  note|blue x  |blue with notes|blue@x|blue", 7},
	} {
		plan, err := CompilePhrase(tc.spec)
		if err != nil {
			t.Fatal(err)
		}
		p, err := base.WithFragmentPhrases(plan)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.WithFragmentPhrases(plan); err == nil || base.compact.phrase != nil {
			t.Fatal("phrase ownership")
		}
		raw := []byte(tc.text)
		want := contractBatch(base, raw)
		if len(want) != tc.count {
			t.Fatalf("items %d, want %d", len(want), tc.count)
		}
		phrase := func(b []byte) PhraseFacts { r := plan.Start(); return r.Feed(b, true) }
		for i := range want {
			e := &want[i]
			if e.First || e.Equal >= 0 {
				continue
			}
			b := raw[e.Start:e.End]
			e.FragmentPhrase = phrase(b)
			if x := e.FragmentSpan; x.Start > 0 {
				e.SpanPhrase = phrase(b[x.Start:x.End])
			}
		}
		if tc.count == 14 {
			if want[2].SpanPhrase.Entered != 1 || want[6].SpanPhrase.Output != 1 || want[9].FragmentPhrase.Status != Overflow ||
				!want[11].Has(63) || !want[12].Has(64) || want[13].SpanPhrase.Output != 1 {
				t.Fatal("missing marked or comparison output")
			}
		} else if want[1].FragmentPhrase.Output != 1 || want[4].FragmentPhrase.Status != Overflow {
			t.Fatal("lost terminal or limit")
		}
		contractCuts(t, p, raw, want)
		contractNoAllocs(t, p, raw)
	}
}
