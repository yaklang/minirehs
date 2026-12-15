package ragel

import "testing"

func TestSyntaxSQLValueFlow(t *testing.T) {
	s, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		query string
		want  SQLValueFlow
	}{
		{"SELECT name FROM entries", SQLValueFlow{}},
		{"SELECT count(*), sum(3), f('value') FROM entries", SQLValueFlow{ProjectedCalls: 3}},
		{"SELECT f(p.tag,p.zone,3) cost,price FROM catalog.products p", SQLValueFlow{2, 1, 1, 1, 1}},
		{"SELECT f(p.tag) AS item, g(zone), h(4) FROM entries", SQLValueFlow{2, 2, 3, 2, 2}},
		{"SELECT f(g(amount),2) FROM entries", SQLValueFlow{1, 1, 1, 0, 0}},
		{"SELECT f(g(amount),a) FROM entries", SQLValueFlow{2, 2, 1, 1, 1}},
		{"SELECT f(amount)+1, label FROM entries", SQLValueFlow{1, 1, 0, 0, 0}},
		{"SELECT f(-amount), g(price+tax) FROM entries", SQLValueFlow{0, 0, 2, 0, 0}},
		{"SELECT f(@amount), g($price), h(:tax) FROM entries", SQLValueFlow{0, 0, 3, 0, 0}},
		{"SELECT f(a AND b), g(a OR b,price) FROM entries", SQLValueFlow{1, 1, 2, 1, 1}},
		{"SELECT f(a) AND g(b), h(c) FROM entries", SQLValueFlow{3, 3, 1, 1, 1}},
		{"SELECT f(a).name, g(b) COLLATE abc FROM entries", SQLValueFlow{2, 2, 0, 0, 0}},
		{"SELECT f(price) FROM @entries", SQLValueFlow{1, 1, 1, 1, 0}},
		{"SELECT avg(price) OVER (ORDER BY tag) FROM entries", SQLValueFlow{1, 1, 0, 0, 0}},
		{"SELECT CASE WHEN f(price)>2 THEN g(amount) END FROM entries", SQLValueFlow{2, 2, 0, 0, 0}},
		{"SELECT f(amount) FROM (SELECT amount FROM entries) AS e", SQLValueFlow{1, 1, 1, 1, 0}},
		{"SELECT f(amount) FROM source_table(2) AS e(amount)", SQLValueFlow{1, 1, 1, 1, 0}},
		{"SELECT f(amount) INTO other", SQLValueFlow{1, 1, 1, 1, 0}},
		{"SELECT f(amount); SELECT tag FROM entries", SQLValueFlow{1, 1, 1, 1, 0}},
		{"SELECT f(amount) UNION SELECT tag FROM entries", SQLValueFlow{1, 1, 1, 1, 0}},
		{"SELECT f(amount) SELECT tag FROM entries", SQLValueFlow{1, 1, 1, 1, 0}},
		{"SELECT tag, (SELECT f(amount) FROM archive) FROM entries", SQLValueFlow{1, 1, 1, 1, 1}},
		{"SELECT tag FROM entries WHERE g(amount)>2", SQLValueFlow{1, 1, 0, 0, 0}},
		{"SELECT f(amount) FROM", SQLValueFlow{1, 1, 1, 1, 0}},
		{"SELECT f(amount,price", SQLValueFlow{}},
		{"SELECT f(amount) /* FROM entries */", SQLValueFlow{1, 1, 1, 1, 0}},
		{"SELECT f('g(amount)') FROM entries", SQLValueFlow{0, 0, 1, 0, 0}},
	} {
		raw := []byte(tc.query)
		for i := 0; i <= len(raw); i++ {
			s.Reset()
			s.Push(raw[:i])
			s.Push(raw[i:])
			if got := s.Finish().SQL.Flow; got != tc.want {
				t.Errorf("cut %d %q got %+v want %+v", i, tc.query, got, tc.want)
				break
			}
		}
	}
}

func FuzzSQLValueFlow(f *testing.F) {
	for _, x := range []string{
		"select avg(price),first(when_seen) from events",
		"select outer_fn(inner_fn(x),y) from records",
		"SELECT f(a,) FROM (SELECT t.a from catalog t) q",
		"COUNT(x) OVER(partition by c)", "coalesce(a,b*c,2)", "select f(x) from",
		"SELECT * FROM products WHERE cost > 4 AND sku=? OR left(title,3)='abc'",
		"SELECT item FROM prices WHERE part.id=prices.sku AND a=b=c",
	} {
		f.Add([]byte(x), uint16(10), uint16(120))
	}
	f.Fuzz(func(t *testing.T, b []byte, k, n uint16) {
		if len(b) > 8192 {
			t.Skip()
		}
		s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL, MaxTokens: int(n)}, nil)
		s.Push(b)
		q := s.Finish().SQL
		p := q.Pairs
		bound := int(p.ColumnValues) + int(p.ColumnCalls) + int(p.ColumnParameters) +
			int(p.ColumnPairs) + int(p.CallValues) + int(p.LiteralPairs)
		if bound > int(q.Operators) || int(p.Scoped) > bound || p.Linked > 0 && int(p.Linked) >= bound {
			t.Fatalf("invalid operand pairs %+v in %+v", p, q)
		}
		v := q.Flow
		if v.SourcedComputations > v.Computations || v.Computations > v.ProjectedCalls || v.ProjectedCalls > q.Calls || v.Computations > v.ColumnCalls || v.ColumnCalls > v.ColumnArguments || v.ColumnArguments > q.Arguments || v.ColumnCalls > q.Calls || v.SourcedComputations > 0 && q.Bindings.Sources == 0 {
			t.Fatalf("invalid flow %+v in %+v", v, q)
		}
		i := int(k) % (len(b) + 1)
		s.Reset()
		s.Push(b[:i])
		s.Push(b[i:])
		if s.Finish().SQL != q {
			t.Fatal("inconsistent field state")
		}
	})
}
