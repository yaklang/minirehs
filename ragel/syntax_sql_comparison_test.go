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
