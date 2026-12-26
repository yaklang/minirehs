package ragel

import (
	"bytes"
	"strings"
	"testing"
)

func exampleQuotedSpec() QuotedSpec {
	s := QuotedSpec{Quote: '"', Escape: '\\', Open: "([", Close: ")]", Space: " \t\r\n",
		Outside: "abc:,-", Literals: []string{"abc", "bc", "aaa", "\\\"", " \""}}
	s.Tags['a'] = 1
	s.Tags['$'] = 2
	return s
}

func TestQuotedPlanSpansAndBoundaries(t *testing.T) {
	spec := exampleQuotedSpec()
	p, err := CompileQuotedPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Tags['a'] = 8
	raw := []byte(`(["a\$\"b"  : "$"])`)
	c := p.Quotes(raw)
	var counts QuoteCounts
	a, ok := c.Next(&counts)
	if !ok || a.Start != 3 || string(raw[a.Start:a.End]) != `a\$\"b` || !a.Closed || !a.Escaped || a.Tags != 1 || raw[a.Next] != ':' {
		t.Fatalf("first: %+v", a)
	}
	b, ok := c.Next(&counts)
	if !ok || string(raw[b.Start:b.End]) != "$" || b.Escaped || b.Tags != 2 || !b.Closed || raw[b.Next] != ']' {
		t.Fatalf("second: %+v", b)
	}
	if _, ok := c.Next(&counts); ok || counts.Count[3] != 1 || counts.Count[4] != 1 || c.Bad != -1 || c.Peak != 2 || counts.OpenBytes != 2 {
		t.Fatalf("shape: %+v, %+v", c, counts)
	}
	d := p.Quotes([]byte(`]"$\`))
	q, ok := d.Next(&counts)
	if !ok || q.Closed || !q.Escaped || q.End != 4 || d.Bad != 0 || d.Peak != 0 || counts != (QuoteCounts{}) {
		t.Fatalf("unfinished: %+v %+v", q, counts)
	}
}

func TestQuotedPrefixAndRawCounts(t *testing.T) {
	p, err := CompileQuotedPlan(exampleQuotedSpec())
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("[(\"abc[abc]]aaaaaaa\" : \"abc\")")
	for limit := -1; limit <= len(data)+1; limit++ {
		c := p.QuotesPrefix(data, limit)
		bound := max(0, min(len(data), limit))
		var cnt QuoteCounts
		calls := 0
		for q, ok := c.Next(&cnt); ok; q, ok = c.Next(&cnt) {
			if q.Start > bound || !q.Closed || q.Start == 3 && q.End != 19 {
				t.Fatalf("limit=%d span=%+v", limit, q)
			}
			calls++
		}
		if (bound <= 2 && calls != 0) || (bound > 2 && calls == 0) {
			t.Fatalf("limit %d: %d", limit, calls)
		}
		for i, lit := range exampleQuotedSpec().Literals {
			if want := bytes.Count(data[:bound], []byte(lit)); int(cnt.Count[i]) != want {
				t.Errorf("limit=%d literal=%q got=%d want=%d", limit, lit, cnt.Count[i], want)
			}
		}
		if want := bytes.Count(data[:bound], []byte("[")) + bytes.Count(data[:bound], []byte("(")); cnt.OpenBytes != want {
			t.Fatalf("opens %d want %d", cnt.OpenBytes, want)
		}
	}
	c := p.Quotes([]byte(strings.Repeat("ABC", 65537)))
	var q QuoteCounts
	c.Next(&q)
	if q.Count[0] != 65535 || q.Count[1] != 65535 {
		t.Fatal(q.Count)
	}
	if n := testing.AllocsPerRun(200, func() {
		x := p.Quotes(data)
		var f QuoteCounts
		for {
			if _, ok := x.Next(&f); !ok {
				break
			}
		}
	}); n != 0 {
		t.Fatalf("allocs %v", n)
	}
}

func TestQuotedPlanInvalid(t *testing.T) {
	for _, s := range []QuotedSpec{{}, {Quote: '"', Open: "[", Close: "["}, {Quote: '"', Space: "\""}, {Quote: '"', Literals: []string{""}}, {Quote: '"', Literals: make([]string, 17)}} {
		if _, err := CompileQuotedPlan(s); err == nil {
			t.Fatal("accepted invalid declaration")
		}
	}
}
