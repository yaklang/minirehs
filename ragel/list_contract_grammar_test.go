package ragel

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"
)

// Verify the byte contract independently of both cursors. Physical position
// determines the role, even if all earlier entries were empty.
func contractFraming(t testing.TB, raw []byte, es []ListEvent) {
	t.Helper()
	const trim = " \t\r\n"
	count := 0
	for from, rest := 0, raw; ; {
		part, next, more := bytes.Cut(rest, []byte("|"))
		b := bytes.Trim(part, trim)
		if len(b) > 0 {
			start := from + len(part) - len(bytes.TrimLeft(part, trim))
			assign := bytes.IndexByte(b, '@')
			if assign >= 0 {
				assign += start
			}
			if count >= len(es) {
				t.Fatalf("missing entry at %d in %q", start, raw)
			}
			e := es[count]
			if e.Start != start || e.Equal != assign || e.End != start+len(b) || e.First != (from == 0) {
				t.Fatalf("entry %d of %q: offsets %+v", count, raw, e.ListPair)
			}
			count++
		}
		if !more {
			break
		}
		from += len(part) + 1
		rest = next
	}
	if count != len(es) {
		t.Fatalf("%q: extra entries %d", raw, len(es)-count)
	}
}

func contractGrammarPlans(t testing.TB) []*ListProgram {
	s := contractNamedSchema()
	s.Fields.Objects = contractObjectSchema(t).Fields.Objects
	s.Fields.Forms = contractForms(t, "[A-Za-z0-9_-]+", "[A-F0-9]+", "a.+")
	s.Fields.MaxValueBytes, s.Fields.MaxFormBytes = 32, 12
	s.ExtraForms, s.MaxExtraBytes = contractForms(t, "[a-z ]+", "a.*"), 20
	s.Fragment = Schema{Words: []Word{
		{ID: 1, Text: "plain", Match: WordExact, Class: 1}, {ID: 2, Text: "fragment", Match: WordBoundary, FoldASCII: true, Class: 2},
		{ID: 3, Text: "en", Match: WordContains, Class: 4}, {ID: 4, Text: "end", Match: WordSuffix},
	}, Grammar: Grammar{Rules: []Production{
		When(1, AllOf(InRole(ListLaterFragment), HasWord(1))), When(2, HasClass(2)),
		When(3, HasBoundary(MorphBoundWhitespace)), When(4, AnyOf(HasClass(4), HasWord(4))),
	}}}
	full := contractList(t, s)
	s.Fragment = Schema{Words: []Word{
		{ID: 1, Text: "plain", Match: WordExact, Class: 1}, {ID: 2, Text: "frag", Match: WordPrefix, Class: 2, FoldASCII: true},
		{ID: 3, Text: " ", Match: WordContains, Class: 4}, {ID: 4, Text: "end", Match: WordSuffix, Class: 8},
		{ID: 64, Text: "\t", Match: WordContains, Class: 4},
	}, Grammar: Grammar{Rules: []Production{
		When(1, AllOf(InRole(ListLaterFragment), HasClass(5))), When(2, AnyOf(HasClass(2), HasWord(4))),
	}}}
	extra := s
	extra.Fields.Objects, extra.Fields.Forms = nil, nil
	s.ExtraForms = nil
	compact, independent := contractList(t, s), contractList(t, extra)
	if compact.compact == nil || independent.compact == nil {
		t.Fatal("missing compact grammar")
	}
	return []*ListProgram{full, compact, independent}
}

// Standalone grammar evaluation is the reference for the committed span.
// No provisional word or form may survive a role change at the assignment.
func contractGrammarEvents(t testing.TB, p *ListProgram, raw []byte) []ListEvent {
	t.Helper()
	es := contractBatch(p, raw)
	contractFraming(t, raw, es)
	var r GrammarStream
	for _, e := range es {
		if e.Equal >= 0 {
			v := raw[e.Equal+1 : e.End]
			known := p.extra != nil && (p.extraLimit == 0 || len(v) <= p.extraLimit)
			if e.ExtraKnown != known || known && e.ExtraForms != p.extra.Classify(v) || e.FragmentWords|e.FragmentFacts != 0 {
				t.Fatalf("assignment %q in %q: %+v", v, raw, e)
			}
			continue
		}
		role := ListLaterFragment
		if e.First {
			role = ListFirstFragment
		}
		r.Reset(p.fragment, nil)
		if err := r.Begin(role, e.Start); err != nil {
			t.Fatal(err)
		}
		if err := r.Feed(raw[e.Start:e.End]); err != nil {
			t.Fatal(err)
		}
		f, err := r.End()
		if err != nil || e.FragmentFacts != f.Facts || e.FragmentWords != f.Raw.Words || e.ExtraKnown || e.NameKnown {
			t.Fatalf("fragment %q in %q: got words %x facts %x, want %x and %x (%v)", raw[e.Start:e.End], raw, e.FragmentWords, e.FragmentFacts, f.Raw.Words, f.Facts, err)
		}
	}
	return es
}

func TestListContractGrammarCuts(t *testing.T) {
	for _, p := range contractGrammarPlans(t) {
		for _, text := range []string{
			"", "| |  \t|", " |a@b|||", "a@| A@1| a@| a@\t\t| @text| plain  |label : yes",
			"plain \t|plain| there is a Fragment|fragmentary|fragment--| end |\x00x@\xff|",
			"x@%7b%22itemKey%3done| B@%257b%2522a%253Db|C@%257b%2522a%253Db%2|D@%7B%22item=hello",
			"x@%7b%22itemKey%3done( | B@%257b%2522a%253Db+|C@%257b%2522a%253Db%2||",
			"x@" + strings.Repeat("a", 120) + "|a@" + strings.Repeat("b", 19) + "  |z@" + strings.Repeat("q", 12),
			"n@" + strings.Repeat("A", 32) + "| n@" + strings.Repeat("b", 33) + "| d@Z",
			"k@| k@a| k@AB| n@aZ09-_7| plain| cat@hidden| @x| k@\"a@b\"",
			"a@BC.123456789abc| b@ABCD\x00Z| c@ABC\x00Y| d@\xffX| e@x\xff",
			"a@ab cd| b@xyz\t | c@ab\r\ncd| d@\x7f\x01| e@0123456789abcdef",
		} {
			raw := []byte(text)
			contractCuts(t, p, raw, contractGrammarEvents(t, p, raw))
		}
		contractNoAllocs(t, p, []byte("p@1|plain| fragment\t| Item@q| k@v| k@value"))
	}
}

func TestListContractHeadComposition(t *testing.T) {
	s := contractNamedSchema()
	s.Fragment = Schema{Words: []Word{
		{ID: 1, Text: "first", Match: WordExact}, {ID: 2, Text: "Fi", Match: WordPrefix, FoldASCII: true},
		{ID: 3, Text: " ", Match: WordContains}, {ID: 4, Text: "st ", Match: WordSuffix}, {ID: 5, Text: "st", Match: WordSuffix},
		{ID: 6, Text: "fi", Match: WordContains}, {ID: 64, Text: "\t", Match: WordContains},
	}}
	p := contractList(t, s)
	if p.compact == nil {
		t.Fatal("small head not compiled")
	}
	for _, text := range []string{
		"first \t |first @ok|first| first x| fir\tst|first |x@first",
		"label: val|LABEL \t: key|label \t :| label X: value| label::value",
		"key@x|Key@x| Key@y|birdie@1|first \t@x| FIRST|fIrst@|fi|rst",
		"| \t@1|fi \x00rst|fi\xffrst|ab\tC@x|end| first \t  ",
	} {
		raw := []byte(text)
		contractCuts(t, p, raw, contractGrammarEvents(t, p, raw))
	}
	s.Fields.BarePrefixes = []string{strings.Repeat("a", 120), strings.Repeat("b", 120), strings.Repeat("c", 120)}
	wide := contractList(t, s)
	if wide.compact != nil {
		t.Fatal("oversized head fitted into byte state")
	}
	raw := []byte("first| " + s.Fields.BarePrefixes[2] + ": value|Key@x|Key@y")
	want := contractGrammarEvents(t, wide, raw)
	if len(want) != 4 || !want[1].BarePrefix || !want[3].Duplicate {
		t.Fatal("wide head truncated")
	}
	contractCuts(t, wide, raw, want)
}

func TestListContractGrammarRandom(t *testing.T) {
	plans := contractGrammarPlans(t)
	rng := rand.New(rand.NewSource(310))
	tokens := []string{"|", "@", "| ", "|label : ", "x@", " %\t", "%7b%22", "%257B%2522", "%253D", "ItemH%3d", "plain ", "fragment", "|X@", "@", "||", " |", "A1", "ab", "z@\x00", "\xff", "\r\n", "(", ")", "%%", "%2", "%", "%61", "\t", "\"", "x", " "}
	for range 5000 {
		var raw []byte
		for n := rng.Intn(35); n > 0; n-- {
			raw = append(raw, tokens[rng.Intn(len(tokens))]...)
		}
		i := rng.Intn(len(raw) + 1)
		k := i + rng.Intn(len(raw)-i+1)
		space := make([]byte, len(raw))
		for _, p := range plans {
			contractFeed(t, p, raw, contractGrammarEvents(t, p, raw), i, space, k)
		}
	}
}

func FuzzListContractEntries(f *testing.F) {
	plans := contractGrammarPlans(f)
	for _, text := range []string{"", "key@x|key@y|plain", "a@%7B%22ItemX%3D2|a@q", "k@%257b%2522one%253Dxx|", "\t| @x|label : value|", "abc@\x00\xff|\r\n ", "key@1@@| value@a%7cb", "x| @0| y@+"} {
		f.Add([]byte(text), uint16(1))
	}
	f.Fuzz(func(t *testing.T, raw []byte, cut uint16) {
		for _, p := range plans {
			contractFeed(t, p, raw, contractGrammarEvents(t, p, raw), int(cut)%(len(raw)+1), make([]byte, len(raw)))
		}
	})
}
