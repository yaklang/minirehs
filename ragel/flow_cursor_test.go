package ragel

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

type flowSample struct {
	Identity                FlowIdentity
	Field                   FieldFacts
	Raw, Derived            uint64
	RawOK, DerivedOK, Alias bool
}
type flowTrace struct {
	fields []flowSample
	events []GrammarEvent
}

func (x *flowTrace) CommitField(o FlowOutput) {
	v := flowSample{Identity: o.Identity(), Field: o.Facts(), Alias: o.Alias()}
	v.Raw, v.RawOK = o.Forms(RawView)
	if v.Field.Derived.View != RawView {
		v.Derived, v.DerivedOK = o.Forms(v.Field.Derived.View)
	}
	x.fields = append(x.fields, v)
}
func (x *flowTrace) ObserveGrammar(e GrammarEvent) { x.events = append(x.events, e) }

func testFlowPlan(t *testing.T) *FlowPlan {
	t.Helper()
	m, err := CompileASCIIClassifier([]string{"[0-9]+", "[a-zA-Z]+", "[^,=]+"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	p, err := fixtureFlow(FlowSchema{
		Grammar: Schema{
			Words: []Word{{ID: 1, Text: "blue", Match: WordBoundary, FoldASCII: true}, {ID: 2, Text: "light", Match: WordPrefix}, {ID: 3, Text: "shade", Match: WordExact}, {ID: 4, Text: "wing", Match: WordSuffix}},
			Grammar: Grammar{
				Triggers: []Trigger{{AnyOf(InRole(2), InRole(4)), ProjectPercent | ProjectGroups}, {InRole(3), ProjectForm | ProjectGroups}, {InRole(5), ProjectJSON | ProjectGroups}},
				Rules:    []Production{{ID: 1, Test: HasWord(3), Export: true}, When(2, AllOf(Prior(1), DecodedWord(1))), When(3, HasWord(2))},
			},
		},
		Bindings: []FlowBinding{
			{Part: FlowContent, Role: 2, Forms: m},
			{Part: entryListName, Role: 1}, {Part: entryListValue, Role: 2, Forms: m},
			{Part: entrySectionsName, Role: 1}, {Part: entrySectionsValue, Role: 4, Forms: m},
			{Part: entryEscapedName, Role: 1}, {Part: entryEscapedValue, Role: 3, Forms: m},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func feedFlowTest(t *testing.T, p *FlowPlan, kind FlowKind, raw string, at, stride int) (flowTrace, FlowStats, GrammarStatus) {
	t.Helper()
	var r FlowCursor
	var sink flowTrace
	if err := r.Reset(p, kind, 31, &sink); err != nil {
		t.Fatal(err)
	}
	if err := r.ObserveGrammar(sink.ObserveGrammar); err != nil {
		t.Fatal(err)
	}
	b := []byte(raw)
	if n, err := r.Feed(b[:at], false); n != at || err != nil {
		t.Fatal(n, err)
	}
	if r.Status()&Partial == 0 {
		t.Fatal("premature message commit")
	}
	if stride > 0 {
		for at < len(b) {
			end := min(len(b), at+stride)
			if n, err := r.Feed(b[at:end], false); err != nil || n != end-at {
				t.Fatal(n, err)
			}
			at = end
		}
	}
	if n, err := r.Feed(b[at:], true); n != len(b)-at || err != nil {
		t.Fatal(n, err)
	}
	if _, err := r.Feed(nil, true); err == nil {
		t.Fatal("accepted input after final")
	}
	if r.Stats().WireBytes != len(b) {
		t.Fatal("wire bytes")
	}
	return sink, r.Stats(), r.Status()
}

func TestFlowChunkAndOwnership(t *testing.T) {
	p := testFlowPlan(t)
	for _, tc := range []struct {
		kind FlowKind
		raw  string
	}{
		{entryPlain, "light(Blue,%62lue)wing"},
		{entryList, " shade=bl%75e \t ; next=blue; empty=; isolated; =7; n=1  2; p=%2; tail=wing"},
		{entrySections, "shade=blue+green&n=11&n=1%32&key&name=%&other=bl%7"},
		{entryEscaped, "shade=blue+green&&next=wing&empty=&tail=%q%61&c=light(blue)"},
		{entryList, "k=a" + strings.Repeat(" \t", 24) + "Z; k=blue; left=light(; right=blue; k=t" + strings.Repeat(" ", 320)},
	} {
		a, count, status := feedFlowTest(t, p, tc.kind, tc.raw, 0, 0)
		for i := -1; i <= len(tc.raw); i++ {
			b, counts, state := feedFlowTest(t, p, tc.kind, tc.raw, max(0, i), max(0, -i))
			if !reflect.DeepEqual(a, b) || count != counts || status != state {
				t.Fatalf("chunk %d in mode %d", i, tc.kind)
			}
		}
	}
	word, stats, status := feedFlowTest(t, p, entryList, "shade=bl%75e; key=blue", 0, 1)
	if status != 0 || len(word.fields) != 4 || word.fields[1].Field.Facts&2 == 0 || word.fields[3].Field.Facts&2 != 0 ||
		!word.fields[3].Alias || word.fields[1].Raw == word.fields[1].Derived ||
		stats.SharedBytes != 6 || stats.DerivedBytes != 2 || stats.DerivedStarts != 1 {
		t.Fatalf("isolation or accounting: %v %v", stats, status)
	}
	found := false
	for _, e := range word.events {
		if e.Word == 1 && e.View == PercentView {
			found = e.RawStart == 37 && e.RawEnd == 43 && e.End == 4
		}
	}
	if !found {
		t.Fatal("incorrect mapped position for transformed witness")
	}
}

// Reference uses independent raw and percent tracks. No one in the
// production graph can invoke this reconstruction.
func TestFlowForkMatchesIndependentGrammar(t *testing.T) {
	p := testFlowPlan(t)
	gen := rand.New(rand.NewSource(50))
	for i := 0; i < 1200; i++ {
		var b strings.Builder
		pieces := []string{"blue", "Blue", "ing", "light", "wing", "%75", "%", "%2", "%2b", "(", ")", " ", "A", "0", "\x00", "_", "'", "%28", "/", "%f2", "%aG", "y", "-", "%20", "%61"}
		for j := gen.Intn(72); j > 0; j-- {
			b.WriteString(pieces[gen.Intn(len(pieces))])
		}
		raw := b.String()
		var full GrammarStream
		full.Reset(p.grammar, nil)
		if err := full.Begin(2, 31); err != nil {
			t.Fatal(err)
		}
		if err := full.Feed([]byte(raw)); err != nil {
			t.Fatal(err)
		}
		ref, err := full.End()
		if err != nil {
			t.Fatal(err)
		}
		got, stats, _ := feedFlowTest(t, p, entryPlain, raw, 0, 1+gen.Intn(11))
		if got.fields[0].Field != ref || stats.FieldBytes != len(raw) || stats.DerivedBytes+stats.SharedBytes != ref.Derived.Bytes {
			t.Fatalf("fork %d status %d expected %d", i, got.fields[0].Field.Status, ref.Status)
		}
	}
}

func TestFlowBudgetsPreserveCommittedFields(t *testing.T) {
	p := testFlowPlan(t)
	p.grammar.limits.DerivedBytes = 5
	source := "shade=blue;x=wing;y=light"
	got, a, status := feedFlowTest(t, p, entryList, source, 0, 1)
	if status&Overflow == 0 || len(got.fields) != 6 || !got.fields[1].DerivedOK ||
		got.fields[3].DerivedOK || got.fields[5].DerivedOK || !got.fields[5].RawOK ||
		got.fields[3].Field.Derived.Bytes != 1 || a.DerivedBytes+a.SharedBytes != 5 || !got.fields[5].Field.Raw.Has(2) {
		t.Fatal("truncated lane changed committed evidence or crossed the view budget", a, status)
	}
	p.maxFields = 2
	got, a, status = feedFlowTest(t, p, entryList, source, 0, 0)
	if status&Overflow == 0 || len(got.fields) != 2 || a.UnboundBytes != 13 || !got.fields[1].DerivedOK {
		t.Fatal("field overflow", a, status)
	}
	if _, err := fixtureFlow(FlowSchema{Bindings: []FlowBinding{{Part: FlowContent}, {Part: FlowContent}}}); err == nil {
		t.Fatal("ambiguous binding")
	}
	var null FlowOutput
	if _, ok := null.Forms(RawView); ok || null.Alias() || null.SharedPrefix() != 0 {
		t.Fatal("unbound view")
	}
}

type countFlow struct{ count, events int }

func (q *countFlow) CommitField(o FlowOutput)      { q.count++ }
func (q *countFlow) ObserveGrammar(e GrammarEvent) { q.events++ }

func TestFlowReuseNoAllocations(t *testing.T) {
	p := testFlowPlan(t)
	data := []byte("shade=bl%75e; day=42; width=123; next=light(blue)")
	var r FlowCursor
	var q countFlow
	listen := q.ObserveGrammar
	f := func() {
		q = countFlow{}
		if r.Reset(p, entryList, 0, &q) != nil || r.ObserveGrammar(listen) != nil {
			t.Fatal("reset")
		}
		if _, err := r.Feed(data, true); err != nil || q.count != 8 || q.events == 0 {
			t.Fatal("incomplete replay")
		}
	}
	if n := testing.AllocsPerRun(250, f); n != 0 {
		t.Fatal("allocations", n)
	}
}

func TestFlowWordFacts(t *testing.T) {
	var spec WordSpec
	spec.Stride = 3
	spec.Code['x'], spec.Code['y'] = 1, 2
	spec.Tags['y'] = 4
	row := make([]uint64, 9)
	row[5] = 1 << 1
	spec.Trigrams = [][]uint64{row}
	word, err := CompileWordPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	p, err := fixtureFlow(FlowSchema{Grammar: Schema{Grammar: Grammar{Triggers: []Trigger{{Always(), ProjectPercent}}}},
		Bindings: []FlowBinding{{Part: FlowContent, WholeWord: word}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"%78yx", "xy%78", "xyx", "xxx", "y", "xyxy/", "", "x=1", "xyz"} {
		var r FlowCursor
		var w flowWords
		if err := r.Reset(p, entryPlain, 0, &w); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Feed([]byte(s), true); err != nil {
			t.Fatal(err)
		}
		for k, v := range [2]string{s, strings.ReplaceAll(s, "%78", "x")} {
			a, b, c := word.MatchWord([]byte(v))
			if w[k] != (FlowWord{a, b, c}) {
				t.Fatalf("track %d, word %q differs", k, v)
			}
		}
	}
}

type flowWords [2]FlowWord

func (w *flowWords) CommitField(f FlowOutput) {
	w[0], _ = f.Word(RawView)
	w[1], _ = f.Word(PercentView)
}
