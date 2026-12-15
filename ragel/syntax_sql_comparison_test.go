package ragel

import "testing"

func TestSyntaxSQLComparisonFlow(t *testing.T) {
	s, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		query string
		want  SQLComparisonFlow
	}{
		{"SELECT a=b, 4<=x, t.id=? FROM items", SQLComparisonFlow{ColumnPairs: 1, ColumnValues: 1, ColumnParameters: 1}},
		{"SELECT 3!=5 OR price >= 2", SQLComparisonFlow{LiteralPairs: 1, ColumnValues: 1, Linked: 1}},
		{"SELECT a FROM t WHERE enabled IS NOT NULL AND ?=t.code OR t.name LIKE 'A%'", SQLComparisonFlow{ColumnValues: 2, ColumnParameters: 1, Linked: 2, Scoped: 3}},
		{"SELECT count(*) FROM t JOIN u ON u.id=t.key HAVING count(*)>1", SQLComparisonFlow{ColumnPairs: 1, CallValues: 1, Scoped: 2}},
		{"SELECT * FROM items WHERE ((flag=true) AND (owner.id=1 OR owner.id=2))", SQLComparisonFlow{ColumnValues: 3, Scoped: 3, Linked: 1}},
		{"SELECT * FROM items WHERE size(a=2) > x", SQLComparisonFlow{ColumnValues: 1, ColumnCalls: 1, Scoped: 1}},
		{"SELECT * FROM items WHERE price=(SELECT avg(amount) FROM data WHERE status='ok')", SQLComparisonFlow{ColumnValues: 1, Scoped: 1}},
		{"SELECT id FROM items WHERE price > ANY (SELECT amount FROM data WHERE status='ok')", SQLComparisonFlow{ColumnValues: 1, Scoped: 1}},
		{"WHERE quantity = SOME (SELECT n FROM data) AND price < avg(value)", SQLComparisonFlow{ColumnCalls: 1, Scoped: 1}},
		{"WHERE quantity = coalesce((SELECT n FROM data WHERE id=5), 1)", SQLComparisonFlow{ColumnCalls: 1, ColumnValues: 1, Scoped: 2}},
		{"SELECT price>5 AS large, CASE WHEN x=2 THEN 3 WHEN x=4 THEN 5 ELSE 0 END AS num FROM items", SQLComparisonFlow{ColumnValues: 3}},
		{"SELECT CASE WHEN region=1 AND status=? THEN 1 ELSE 0 END FROM items", SQLComparisonFlow{ColumnValues: 1, ColumnParameters: 1, Linked: 1}},
		{"SELECT CASE WHEN a+b=4 THEN id ELSE price END = 0", SQLComparisonFlow{}},
		{"SELECT * FROM items WHERE sold=3 AND description='a=b and 2=3' /* b=1 */", SQLComparisonFlow{ColumnValues: 2, Scoped: 2, Linked: 1}},
		{"UPDATE items SET enabled=1 WHERE id=?", SQLComparisonFlow{ColumnParameters: 1, Scoped: 1}},
		{"SELECT 1=a+2, a*b=1, price=-2, tax=fee*2, f(x).y=3, a<b<c", SQLComparisonFlow{}},
		{"SELECT id FROM t WHERE col BETWEEN 1 AND 2 OR code IN ('A', 'B')", SQLComparisonFlow{}},
		{"SELECT a!b, a==, x=?, z=q /* value */", SQLComparisonFlow{ColumnParameters: 1, ColumnPairs: 1}},
		{"SELECT a>2, b=1; SELECT a FROM t WHERE x=", SQLComparisonFlow{ColumnValues: 2}},
		{"SELECT @user=1, $scope=2, price=:value, x=y.z", SQLComparisonFlow{ColumnPairs: 1}},
		{"WHERE price>2 AND quantity+tax=7 OR status='backorder'", SQLComparisonFlow{ColumnValues: 2, Scoped: 2}},
		{"SELECT x FROM shipments WHERE col='unclosed", SQLComparisonFlow{}},
		{"WHERE city NOT LIKE 'A%' OR title NOT /* gap */ ILIKE 'B%' OR x RLIKE pat", SQLComparisonFlow{ColumnValues: 2, ColumnPairs: 1, Linked: 2, Scoped: 3}},
		{"SELECT a NOT IN ('a','b'), b NOT BETWEEN 1 AND 3, x NOT LIKE", SQLComparisonFlow{}},
		{"SELECT cast(not x > 2 as int), not price > 1, a IS NOT NULL", SQLComparisonFlow{ColumnValues: 3}},
		{"SELECT a IS DISTINCT FROM b, a IS NOT DISTINCT FROM 1 FROM t", SQLComparisonFlow{ColumnPairs: 1, ColumnValues: 1}},
		{"WHERE a IS /* annotation */ NOT DISTINCT -- line\n FROM ? AND b IS NULL", SQLComparisonFlow{ColumnParameters: 1, ColumnValues: 1, Scoped: 2, Linked: 1}},
		{"SELECT a IS DISTINCT 3, b IS DISTINCT 'z', b IS NOT NOT NULL, x IS DISTINCT FROM", SQLComparisonFlow{}},
		{"SELECT a IS DISTINCT; SELECT b FROM x WHERE c IS NOT NULL", SQLComparisonFlow{ColumnValues: 1, Scoped: 1}},
		{"SELECT CAST(x=1 AS int) = 2, y = CAST(z AS text), f(x) = 4", SQLComparisonFlow{ColumnValues: 1, CallValues: 1}},
		{"WHERE CAST(lower(s) AS text)='s' OR a IS DISTINCT FROM b + c", SQLComparisonFlow{}},
		{"SELECT archived IS NULL hidden, price>3 costly FROM t", SQLComparisonFlow{ColumnValues: 2}},
		{"SELECT a+b=1 bad, x=y*z skip FROM t", SQLComparisonFlow{}},
		{"SELECT * FROM x JOIN y ON x.id=y.id LEFT OUTER JOIN z ON z.id=y.id", SQLComparisonFlow{ColumnPairs: 2, Scoped: 2}},
		{"CREATE TABLE t(a INT CHECK(a>0), b INT, CHECK(a<b), UNIQUE(a,b))", SQLComparisonFlow{ColumnPairs: 1, ColumnValues: 1}},
	} {
		raw := []byte(tc.query)
		for i := 0; i <= len(raw); i++ {
			s.Reset()
			s.Push(raw[:i])
			s.Push(raw[i:])
			if got := s.Finish().SQL.Pairs; got != tc.want {
				t.Errorf("cut %d %q got %+v want %+v", i, tc.query, got, tc.want)
				break
			}
		}
	}
}
