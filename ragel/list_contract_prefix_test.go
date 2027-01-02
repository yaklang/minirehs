package ragel

import (
	"bytes"
	"strings"
	"testing"
)

// The reference sees only the committed, trimmed fragment. It does not know
// the head handoff point, and includes the empty prefix for nullable forms.
func contractFragmentMask(b []byte, plan ListFragmentPlan, guard uint64) uint64 {
	var bits uint64
	for i := 0; i <= len(b); i++ {
		out := plan.Forms.Classify(b[:i])
		if guard != 0 && out&guard == 0 {
			continue
		}
		if i < len(b) {
			out &= plan.Prefixes
		}
		bits |= out
	}
	return bits << (plan.First - 1)
}

func TestListContractFragmentDetail(t *testing.T) {
	s, keys := contractListSchema(), contractKeys(t)
	a := ListFragmentPlan{Forms: contractForms(t, "tea", "tea ", "tea *leaf", "([a-z]+)"), First: 1, Prefixes: 2, ContinueAfter: " ,"}
	b := ListFragmentPlan{Forms: contractForms(t, "morning", "morning,", "morning,? *tea", "tea leaf", "tea, .*"), First: 8, Prefixes: 2}
	for i, bad := range []ListFragmentPlan{{}, {Forms: b.Forms, First: 3}, {Forms: b.Forms, First: 63}, {Forms: b.Forms, First: 9, Prefixes: 32}, {Forms: b.Forms, First: 9, ContinueAfter: "t"}} {
		if _, err := CompileListNamesWithFragmentDetail(s, keys, a, bad, 0); err == nil {
			t.Fatalf("accepted detail %d", i)
		}
	}
	if _, err := CompileListNamesWithFragmentDetail(s, keys, a, b, 32); err == nil {
		t.Fatal("accepted unknown guard")
	}
	base, err := CompileListNames(s, keys)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("tea|tea leaf| tea   leaf| tea |tea, paper| morning,|morning,  tea|morning tea| morning, \xff|tea leaf@x|morning, tea@y| tea, green  |morning| green@tea|tea tail")
	// The guard must leave a live output for every declared prefix.
	if _, err := CompileListNamesWithFragmentDetail(s, keys, a, b, 4|8); err == nil {
		t.Fatal("accepted an unreachable prefix class")
	}
	for _, guard := range []uint64{0, 2, 2 | 4 | 8} {
		p, err := CompileListNamesWithFragmentDetail(s, keys, a, b, guard)
		if err != nil {
			t.Fatal(err)
		}
		want := contractBatch(base, raw)
		for i, e := range want {
			if e.Equal >= 0 {
				continue
			}
			text := raw[e.Start:e.End]
			want[i].FragmentFacts = contractFragmentMask(text, a, 0) | contractFragmentMask(text, b, guard)
		}
		contractCuts(t, p, raw, want)
		contractNoAllocs(t, p, raw)
	}
	f := contractForms(t, "tea+", "[a-z]+", "blue|teaa")
	g := selectListOutputs(f, 1)
	if g == nil || g.next[1]['b'] != 0 || f.next[1]['b'] == 0 || selectListOutputs(f, 8) != nil {
		t.Fatal("guard liveness or shared table changed")
	}
	for _, text := range []string{"blue", "tea", "teaa", "teaaaaa", "te", "blue tea", "teas"} {
		want := f.Classify([]byte(text))
		if want&1 == 0 {
			want = 0
		}
		if g.Classify([]byte(text)) != want {
			t.Fatal("lost co-occurring facts", text)
		}
	}
}

func TestListContractFragmentForms(t *testing.T) {
	s, keys := contractListSchema(), contractKeys(t)
	s.Fields.BarePrefixes = []string{"label"}
	s.Fragment = Schema{Words: []Word{{ID: 1, Text: "tea", Match: WordContains}},
		Grammar: Grammar{Rules: []Production{When(1, AllOf(InRole(ListLaterFragment), HasWord(1)))}}}
	f := contractForms(t, "tea(?:[ \t]+[0-9]+)?", "tea.*", "\"iced tea\"")
	for _, first := range []FactID{0, 1, 63, 65} {
		if _, err := CompileListNamesWithFragmentForms(s, keys, f, first); err == nil {
			t.Fatal("accepted output range", first)
		}
	}
	if _, err := CompileListNamesWithFragmentForms(s, keys, nil, 62); err == nil {
		t.Fatal("accepted missing forms")
	}
	base, err := CompileListNames(s, keys)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileListNamesWithFragmentForms(s, keys, f, 62)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		" tea |tea@blue| tea   | tea 3  |tea 3 @x| tea@green|@tea| tea\t12 ",
		"||tea| Tea| tea%20| \"iced tea\" | \"iced|tea\"| \"iced tea|茶|tea\x00|tea|tea 1extra",
		"label: en| label: zh| tea\r \t| tea\r5| t|ea|tea   @| |",
		"tea " + strings.Repeat("3", 600) + "   |tea 5" + strings.Repeat(" ", 700) + "| tea",
	} {
		raw := []byte(text)
		want := contractBatch(base, raw)
		for i, e := range want {
			if e.Equal < 0 {
				want[i].FragmentFacts |= f.Classify(raw[e.Start:e.End]) << 61
			}
		}
		contractCuts(t, p, raw, want)
	}
}

func TestListContractPrefixHandoff(t *testing.T) {
	s, keys := contractListSchema(), contractKeys(t)
	base, err := CompileListNames(s, keys)
	if err != nil {
		t.Fatal(err)
	}
	a := ListFragmentPlan{Forms: contractForms(t, "tea", "tea[ \t]", "tea[ \t]time", "t", "a*"), First: 60, Prefixes: 32}
	if _, err := CompileListNamesWithFragmentPlan(s, keys, a); err == nil {
		t.Fatal("unknown prefix")
	}
	a.Prefixes = 2 | 8 | 16
	raw := []byte("tea| tea\t |tea\ttime|tea time \r| tea 茶|tea\t\x00|tea\xff|Tea| tea @green|tea time@x|@tea| t| | a|tea time  |tea time  z|tea time \t |t | a aaa| teax|")
	want := contractBatch(base, raw)
	for i, e := range want {
		if e.Equal < 0 {
			want[i].FragmentFacts = contractFragmentMask(raw[e.Start:e.End], a, 0)
		}
	}
	for _, cut := range []string{"", "t", "e", " \t", "m", "tx", "a", "|@"} {
		a.ContinueAfter = cut
		contractCuts(t, contractFragments(t, a), raw, want)
	}
	var patterns []string
	for c := 'a'; c <= 'k'; c++ {
		patterns = append(patterns, ".*"+string(c))
	}
	const all = 1<<11 - 1
	p := contractFragments(t, ListFragmentPlan{Forms: contractForms(t, patterns...), First: 1, Prefixes: all})
	contractAddedFacts(t, base, p, []byte("abcdefghijk| a| 茶"), all, all, 1, 0)
}

func TestListContractPrefixFilter(t *testing.T) {
	raw := []byte("June first| tea notes| Tea\tlight| LAkE 读书| June morning| June   | June July@blue| Lake|June7 dawn| June \t \xff| |")
	flags := []bool{false, false, true, false, true, false, false, false, false, true}
	for _, cut := range []string{"", "Jt"} {
		base := contractFragments(t, ListFragmentPlan{Forms: contractForms(t, "[a-zA-Z]+[ \t]", "[a-z]+[0-9]+"), First: 12, Prefixes: 1, ContinueAfter: cut})
		spec := ListPrefixFilter{On: 12, Exact: []string{"tea ", "tea\t"}, FoldASCII: []string{"Lake ", "Lake\t"}}
		p, err := base.WithFragmentPrefixFilter(spec)
		if err != nil {
			t.Fatal(err)
		}
		spec.Exact[0] = "June "
		if _, err := p.WithFragmentPrefixFilter(spec); err == nil {
			t.Fatal("replaced filter")
		}
		for i, bad := range []ListPrefixFilter{{On: 12}, {On: 13, Exact: []string{"tea "}}, {On: 12, Exact: []string{""}}, {On: 12, FoldASCII: []string{"abcdefghijklmnop "}}} {
			if _, err := base.WithFragmentPrefixFilter(bad); err == nil {
				t.Fatalf("accepted filter %d", i)
			}
		}
		want := contractBatch(base, raw)
		if len(want) != len(flags) {
			t.Fatal("prefix event count", len(want))
		}
		for i := range want {
			if want[i].PrefixExcluded {
				t.Fatal("original filter mutated")
			}
			want[i].PrefixExcluded = flags[i]
		}
		contractCuts(t, p, raw, want)
	}
}

func TestListContractPrefixLimit(t *testing.T) {
	base := contractFragments(t, ListFragmentPlan{First: 5, Prefixes: 2, ContinueAfter: " \t\v,>", Forms: contractForms(t, "[a-z \\t\\v,]*>[a-z >]+", "[a-z]+ ", "green")})
	spec := ListPrefixLimit{On: 5, Separator: '>', Trim: " \t\v", MaxBytes: 4}
	p, err := base.WithFragmentPrefixLimit(spec)
	if err != nil {
		t.Fatal(err)
	}
	for i, bad := range []ListPrefixLimit{{5, '>', "\r", 4}, {5, '>', ">", 4}, {6, '>', " ", 4}, {5, ':', " ", 4}, {5, '>', "", 1021}, {33, '>', "", 4}, {1, '>', "", 4}} {
		if _, err := base.WithFragmentPrefixLimit(bad); err == nil {
			t.Fatalf("accepted width spec %d", i)
		}
	}
	if _, err := p.WithFragmentPrefixLimit(spec); err == nil {
		t.Fatal("replaced width counter")
	}
	raw := []byte("tea>green| lake  >blue|earth >green| \v\vlake\t\v> blue| t  a>red| t   a>red| tea    >new| \v\v\t>blue| t,v v>blue>sky| seedling>dry@one|green>2|green>blue|apple >  |green")
	want := contractBatch(base, raw)
	for i, e := range want {
		if e.PrefixWithinLimit {
			t.Fatal("original plan mutated")
		}
		left, _, ok := bytes.Cut(raw[e.Start:e.End], []byte(">"))
		want[i].PrefixWithinLimit = ok && e.Has(5) && len(bytes.Trim(left, spec.Trim)) <= spec.MaxBytes
	}
	contractCuts(t, p, raw, want)
	for _, n := range []int{1, 4, 128, 1020} {
		spec.MaxBytes = n
		q, err := base.WithFragmentPrefixLimit(spec)
		if err != nil {
			t.Fatal(err)
		}
		for _, delta := range []int{-1, 0, 1} {
			for _, trim := range []string{"", strings.Repeat("\v", 1100)} {
				b := []byte("| " + trim + strings.Repeat("a", n+delta) + trim + ">lake")
				events := contractBatch(q, b)
				if len(events) != 1 || !events[0].Has(5) || events[0].PrefixWithinLimit != (delta <= 0) {
					t.Fatalf("width %d delta %d padding %d", n, delta, len(trim))
				}
				contractFeed(t, q, b, events, len(b)/2, nil)
			}
		}
	}
}
