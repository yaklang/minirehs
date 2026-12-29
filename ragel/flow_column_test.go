package ragel

import (
	"strings"
	"testing"
)

func testColumnPlan(t *testing.T) *FlowPlan {
	t.Helper()
	s := testDistributionSpec(24)
	d, err := CompileDistribution(s)
	if err != nil {
		t.Fatal(err)
	}
	cls, err := CompileASCIIClassifier([]string{"[a-z]+", "[a-zA-Z0-9]+", ".*"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	spec := WordSpec{Stride: 3}
	spec.Code['a'], spec.Code['b'] = 1, 2
	spec.Tags['a'], spec.Tags['b'] = 2, 4
	word, err := CompileWordPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	q := FlowSchema{Grammar: Schema{Grammar: Grammar{Triggers: []Trigger{{When: InRole(1), Enable: ProjectPercent}}}},
		Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Forms: cls, WholeWord: word, Distribution: d}}}
	p, err := fixtureFlow(q)
	if err != nil {
		t.Fatal(err)
	}
	q.Bindings[0].Rollup, _ = CompileRollup(testRollupSpec(24))
	if _, err = fixtureFlow(q); err == nil {
		t.Fatal("duplicate fold accepted")
	}
	return p
}

type columnProbe struct {
	raw, derived ColumnFacts
	ok           bool
}

func (c *columnProbe) CommitField(o FlowOutput) {
	var a, b bool
	c.raw, a = o.Column(RawView)
	c.derived, b = o.Column(PercentView)
	dist, d := o.Distribution(RawView)
	c.ok = a && b && d && dist == c.raw.Distribution
}
func TestFlowColumnSharedPrefix(t *testing.T) {
	p := testColumnPlan(t)
	var out columnProbe
	var cur FlowCursor
	for _, v := range [][2]string{{"a", "a"}, {"abba", "abba"}, {"a%62", "ab"}, {"ab%61aA%62", "abaaAb"}, {"%34", "4"}, {strings.Repeat("a", 129) + "%62", strings.Repeat("a", 129) + "b"}} {
		src := []byte(v[0])
		a, _ := p.ProjectColumn(FlowContent, src)
		b, _ := p.ProjectColumn(FlowContent, []byte(v[1]))
		for k := 0; k <= len(src); k++ {
			out = columnProbe{}
			if err := cur.Reset(p, entryPlain, 75, &out); err != nil {
				t.Fatal(err)
			}
			if _, err := cur.Feed(src[:k], false); err != nil {
				t.Fatal(err)
			}
			if _, err := cur.Feed(src[k:], true); err != nil {
				t.Fatal(err)
			}
			if !out.ok || out.raw != a || out.derived != b {
				t.Fatalf("width %d cut %d mismatch", len(src), k)
			}
			shared := strings.IndexByte(v[0], '%')
			if shared < 0 {
				shared = len(src)
			}
			if cur.Stats().SharedBytes != shared {
				t.Fatal("prefix was replayed")
			}
		}
		kept := out
		clear(src)
		if kept != out {
			t.Fatal("committed evidence changed")
		}
	}
}

func TestTextColumnSpelling(t *testing.T) {
	p := testColumnPlan(t)
	text, e := CompileTextPlan(TextSpec{Forms: p.fields[FlowContent].forms})
	if e != nil {
		t.Fatal(e)
	}
	wire := CompilePercentPlan(PercentOptions{AllowMalformed: true, PlusAsSpace: true})
	var slot ColumnReader
	var storage [512]byte
	for _, v := range [][2]string{{"a", "a"}, {"%42", "B"}, {"%42+", "B "}, {"abc%2bD", "abc+D"}, {"A+B%43", "A BC"}, {strings.Repeat("aB", 98) + "%41b", strings.Repeat("aB", 98) + "Ab"}} {
		src := []byte(v[0])
		want, _ := p.ProjectColumn(FlowContent, src)
		view, _ := p.ProjectColumn(FlowContent, []byte(v[1]))
		for k := 0; k <= len(src); k++ {
			r := text.StartPercent(nil, wire, storage[:], nil)
			if err := r.ObserveColumn(p, FlowContent, &slot, len(src)); err != nil {
				t.Fatal(err)
			}
			r.Feed(src[:k], false, nil)
			if _, ok := r.Column(); ok {
				t.Fatal("uncommitted view")
			}
			if r.Feed(src[k:], true, nil) != 0 {
				t.Fatal("status")
			}
			raw, ok := r.Column()
			sk, ready := r.ViewSketch()
			if !ok || !ready || raw != want || sk != view.Distribution.Sketch {
				t.Fatalf("view or source mismatch at cut %d width %d", k, len(src))
			}
		}
	}
	for i, src := range []string{"a%4", "%GG", "a%41", "aa"} {
		r := text.StartPercent(nil, wire, storage[:1], nil)
		_ = r.ObserveColumn(p, FlowContent, &slot, 0)
		r.Feed([]byte(src), true, nil)
		if _, ok := r.Column(); ok {
			t.Fatal("invalid source", i)
		}
		if _, ok := r.ViewSketch(); ok {
			t.Fatal("partial sketch", i)
		}
	}
	if _, ok := p.ProjectColumn(FlowPart(62), []byte("a")); ok {
		t.Fatal("unsubscribed facts")
	}
	raw := []byte(strings.Repeat("aa", 196))
	want, _ := p.ProjectColumn(FlowContent, raw)
	if n := testing.AllocsPerRun(100, func() {
		r := text.Start(nil)
		if err := r.ObserveColumn(p, FlowContent, &slot, len(raw)); err != nil {
			panic(err)
		}
		r.Feed(raw, true, nil)
		got, ok := r.Column()
		standalone, _ := p.ProjectColumn(FlowContent, raw)
		if !ok || got != want || standalone != want {
			panic("projections differ")
		}
	}); n != 0 {
		t.Fatal("allocations", n)
	}
}
