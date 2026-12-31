package ragel

import "testing"

type valueFormProbe struct {
	plan, other *ColumnForms
	now, wrong  ValueForms
	count       int
}

func (v *valueFormProbe) CommitField(o FlowOutput) {
	v.count++
	v.now, v.wrong = o.ValueForms(v.plan), o.ValueForms(v.other)
}

func TestValueLanguageSpellingAndIsolation(t *testing.T) {
	base := columnProbePlan(t)
	spec := ColumnFormsSpec{Forms: []string{"a b", "a[+]b", "(?i:cat)"}, Limit: 3}
	words, err := CompileColumnForms(spec)
	if err != nil {
		t.Fatal(err)
	}
	other, err := CompileColumnForms(spec)
	if err != nil {
		t.Fatal(err)
	}
	def := ValueLanguage{Parts: 1 << FlowContent, AlternateParts: 1 << FlowContent, Literal: '+', Substitute: ' ', Forms: words}
	plan, err := base.WithValueLanguage(def)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = plan.WithValueLanguage(def); err == nil {
		t.Fatal("replaced subscription")
	}
	var c FlowCursor
	for _, tc := range []struct {
		src            string
		primary, other uint64
		bad            GrammarStatus
	}{
		{"a+b", 2, 1, 0}, {"a%20b", 1, 0, 0}, {"a%2Bb", 2, 0, 0}, {"%2", 0, 0, Invalid}, {"abcd", 0, 0, Overflow}, {"caT", 4, 0, 0}, {"abc", 0, 0, 0},
	} {
		for k := 0; k <= len(tc.src); k++ {
			for _, p := range []*FlowPlan{plan, base} {
				v := valueFormProbe{plan: words, other: other}
				if e := c.Reset(p, entryPlain, 13, &v); e != nil {
					t.Fatal(e)
				}
				x := []byte(tc.src)
				if n, e := c.Feed(x[:k], false); e != nil || n != k {
					t.Fatal(n, e)
				}
				clear(x[:k])
				if n, e := c.Feed(x[k:], true); e != nil || n != len(x)-k {
					t.Fatal(n, e)
				}
				clear(x)
				a := v.now
				if v.count != 1 || v.wrong != (ValueForms{}) || a.Committed != (p == plan) {
					t.Fatalf("invalid delivery %s/%d: %+v", tc.src, k, v)
				}
				if p == base {
					continue
				}
				if a.Status != tc.bad || a.Forms != tc.primary || a.Alternate != tc.other || a.Forked != (tc.other != 0) || a.Advanced > 3 ||
					a.Forked && a.Inherited != 1 || a.Status == 0 && (a.Width != 3 || a.Advanced != 3) {
					t.Fatalf("%s/%d: %+v", tc.src, k, a)
				}
			}
		}
	}
}

type sourceFormProbe struct {
	partitionCheck
	start PartitionOverview
}

func (p *sourceFormProbe) OpenPartitions(h PartitionOverview) {
	p.partitionCheck.OpenPartitions(h)
	p.start = h
}

func TestPartitionSourceLanguage(t *testing.T) {
	base := partitionProbePlan(t)
	words, e := CompileColumnForms(ColumnFormsSpec{Forms: []string{"alpha"}, Limit: 24})
	if e != nil {
		t.Fatal(e)
	}
	plan, e := base.WithSourceForms(words)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = plan.WithSourceForms(words); e == nil {
		t.Fatal("conflicting source language accepted")
	}
	var work PartitionDelivery
	for _, src := range []string{"alpha", "alpha beta", "01234567890123456789012345", "alpha"} {
		for _, p := range []*PartitionDeliveryPlan{plan, base} {
			text := []byte(src)
			want := p.layout.Append(text, 0, nil).Intervals()
			obs := sourceFormProbe{partitionCheck: partitionCheck{t: t, src: text, keys: p.keys, want: want}}
			got, e := work.Deliver(p, text, SyntaxOptions{}, &obs)
			if e != nil || got.Status != 0 || got.Bytes != len(text) || obs.calls != len(want) {
				t.Fatal(got, e)
			}
			clear(text)
			f := obs.start.Forms
			if obs.start.HasForms != (p == plan) || (f.Forms == 1) != (p == plan && src == "alpha") || (f.Status&Overflow != 0) != (p == plan && len(src) > 24) {
				t.Fatalf("source=%q bound=%t got %d status=%d", src, obs.start.HasForms, f.Forms, f.Status)
			}
		}
	}
}
