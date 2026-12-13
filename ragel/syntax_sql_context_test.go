package ragel

import (
	"slices"
	"strings"
	"testing"
)

func TestSyntaxSQLContext(t *testing.T) {
	type match struct {
		role SyntaxRole
		span string
	}
	for _, tc := range []struct {
		query      string
		want, skip []match
	}{
		{"SELECT p.*, p.title AS heading FROM parts p LEFT OUTER JOIN vendors v ON v.id=p.vendor WHERE p.id>1",
			[]match{{RoleReference, "p.*"}, {RoleOperator, "*"}, {RoleIdentifier, "heading"}, {RoleTerm, "p.title AS heading"}, {RoleReference, "parts p"}, {RoleReference, "vendors v"}, {RoleClause, "LEFT OUTER JOIN vendors v ON v.id=p.vendor"}, {RoleExpression, "v.id=p.vendor"}, {RoleClause, "WHERE p.id>1"}},
			[]match{{RoleReference, "heading"}, {RoleClause, "ON v.id=p.vendor"}, {RoleReference, "parts p LEFT OUTER"}, {RoleCall, "LEFT OUTER JOIN vendors v"}}},
		{"WITH recent AS (SELECT id FROM logs) SELECT name FROM records JOIN recent ON records.id=recent.id",
			[]match{{RoleStatement, "SELECT id FROM logs"}, {RoleReference, "name"}, {RoleClause, "SELECT name"}, {RoleClause, "JOIN recent ON records.id=recent.id"}},
			[]match{{RoleStatement, "SELECT name FROM records JOIN recent ON records.id=recent.id"}}},
		{"CREATE TABLE items (id INT, title VARCHAR(64), cost DECIMAL(10,2), PRIMARY KEY (id))",
			[]match{{RoleReference, "items"}, {RoleIdentifier, "title"}, {RoleKeyword, "VARCHAR"}, {RoleDeclaration, "(64)"}, {RoleDeclaration, "(10,2)"}},
			[]match{{RoleReference, "title"}, {RoleCall, "VARCHAR(64)"}, {RoleCall, "KEY (id)"}, {RoleArgument, "64"}}},
		{"CREATE VIEW titles AS SELECT LEFT(title,2) AS prefix FROM items",
			[]match{{RoleCall, "LEFT(title,2)"}, {RoleReference, "title"}, {RoleClause, "SELECT LEFT(title,2) AS prefix"}},
			[]match{{RoleReference, "prefix"}}},
		{"SELECT CAST(price AS DECIMAL(9,2)), CAST(code AS custom_type) FROM stock",
			[]match{{RoleKeyword, "DECIMAL"}, {RoleReference, "custom_type"}, {RoleReference, "code"}, {RoleDeclaration, "(9,2)"}},
			[]match{{RoleCall, "DECIMAL(9,2)"}, {RoleArgument, "9"}}},
		{"INSERT INTO orders (id, amount) SELECT id, round(price) FROM cart",
			[]match{{RoleDeclaration, "(id, amount)"}, {RoleReference, "orders"}, {RoleClause, "SELECT id, round(price)"}, {RoleCall, "round(price)"}, {RoleClause, "FROM cart"}},
			[]match{{RoleCall, "orders (id, amount)"}, {RoleReference, "amount"}, {RoleClause, "INTO orders (id, amount)"}, {RoleRecovery, "INSERT"}}},
		{"UPDATE inventory SET price=amount WHERE id=15", []match{{RoleClause, "WHERE id=15"}, {RoleReference, "price"}}, nil},
		{"DELETE FROM archive WHERE expired=true", []match{{RoleClause, "DELETE"}, {RoleReference, "archive"}}, []match{{RoleRecovery, "DELETE"}}},
		{"SELECT decimal(4,2), date, a.type FROM log AS l", []match{{RoleCall, "decimal(4,2)"}, {RoleReference, "date"}, {RoleReference, "a.type"}, {RoleReference, "log AS l"}}, []match{{RoleReference, "l"}}},
		{"SELECT a FROM catalog FULL JOIN logs ON logs.key=catalog.key INNER JOIN keys ON logs.id=keys.id",
			[]match{{RoleClause, "FULL JOIN logs ON logs.key=catalog.key"}, {RoleClause, "INNER JOIN keys ON logs.id=keys.id"}}, nil},
		{"SELECT a.id FROM a LEFT OUTER JOIN b USING (id, code) WHERE a.id>0",
			[]match{{RoleClause, "LEFT OUTER JOIN b USING (id, code)"}, {RoleReference, "id"}, {RoleReference, "code"}},
			[]match{{RoleCall, "USING (id, code)"}, {RoleReference, "USING"}}},
		{"WITH names AS (SELECT name FROM t), ids AS (SELECT id FROM t) SELECT name FROM names",
			[]match{{RoleStatement, "SELECT name FROM t"}, {RoleStatement, "SELECT id FROM t"}}, nil},
	} {
		t.Run(tc.query, func(t *testing.T) {
			var events, ref []SyntaxEvent
			state, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL}, func(e SyntaxEvent) { events = append(events, e) })
			if err != nil {
				t.Fatal(err)
			}
			b := []byte(tc.query)
			var want SyntaxSummary
			for cut := 0; cut <= len(b); cut++ {
				state.Reset()
				events = events[:0]
				state.Push(b[:cut])
				state.Push(b[cut:])
				result := *state.Finish()
				if cut != 0 {
					if want != result || !slices.Equal(ref, events) {
						t.Fatalf("split %d changed syntax", cut)
					}
					continue
				}
				ref = slices.Clone(events)
				want = result
				if result.SQL.Status != SyntaxComplete {
					t.Fatalf("status %v", result.SQL.Status)
				}
				found := map[match]bool{}
				for _, e := range ref {
					if e.From >= e.To || e.To > uint32(len(b)) {
						t.Fatalf("invalid span %+v", e)
					}
					found[match{e.Role, tc.query[e.From:e.To]}] = true
				}
				tc.want = append(tc.want, match{RoleStatement, tc.query})
				if strings.HasPrefix(tc.query, "INSERT ") || strings.HasPrefix(tc.query, "UPDATE ") {
					tc.want = append(tc.want, match{RoleClause, tc.query})
				}
				for _, m := range tc.want {
					if !found[m] {
						t.Errorf("missing %+v", m)
					}
				}
				for _, m := range tc.skip {
					if found[m] {
						t.Errorf("spurious %+v", m)
					}
				}
			}
		})
	}
}

func TestSyntaxSQLContextBounds(t *testing.T) {
	for _, tc := range []struct {
		text       string
		incomplete bool
	}{
		{"WITH recent AS (SELECT k FROM items)", true},
		{"WITH recent AS (SELECT k FROM items);", true},
		{"WITH names(name) AS (SELECT label FROM users)", true},
		{"With fresh data", false},
	} {
		state, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL}, nil)
		state.Push([]byte(tc.text))
		v := state.Finish()
		if (v.SQL.Status&SyntaxPartial != 0) != tc.incomplete || tc.incomplete && (v.SQL.Statements != 1 || v.SQL.Recoveries != 1) {
			t.Errorf("%q status=%v statements=%d recovery=%d", tc.text, v.SQL.Status, v.SQL.Statements, v.SQL.Recoveries)
		}
	}
	for _, q := range []string{"SELECT a FROM t LEFT JOIN x ON", "INSERT INTO", "DELETE FROM", "CREATE TABLE t (v VARCHAR(20)", "CREATE VIEW items AS", "SELECT CAST(price AS"} {
		state, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL}, nil)
		state.Push([]byte(q))
		v := state.Finish()
		if v.SQL.Status&SyntaxPartial == 0 || v.SQL.Statements != 0 {
			t.Errorf("%q partial status=%v statements=%d", q, v.SQL.Status, v.SQL.Statements)
		}
	}
	p := syntaxProgram(t)
	defer p.Close()
	for _, q := range []string{"SELECT * FROM a LEFT /* x */ JOIN b ON a.id=b.id; SELECT LEFT(x,1) FROM c", "WITH sales(x) AS (SELECT 1) SELECT x FROM sales", "CREATE TABLE log (n INT, total DECIMAL(10,2))", "SELECT CAST(x AS varchar(7)) AS name FROM orders", "INSERT INTO customers (name) VALUES ('one')"} {
		checkSyntax(t, p, SyntaxOptions{Languages: SyntaxAll}, []byte(q), len(q)/2)
	}
}
