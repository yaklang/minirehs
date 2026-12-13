package ragel

import "testing"

func TestSyntaxSQLBindings(t *testing.T) {
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL}, nil)
	for _, tc := range []struct {
		text string
		want SQLBindings
	}{
		{"SELECT a,b FROM products WHERE 4=5", SQLBindings{Sources: 1, LiteralComparisons: 1}},
		{"SELECT a FROM catalogue WHERE a=5 AND b+1=3", SQLBindings{Sources: 1}},
		{"SELECT a FROM products WHERE 4=5+tax", SQLBindings{Sources: 1}},
		{"SELECT a FROM products UNION SELECT b FROM prices", SQLBindings{Sources: 2, Sets: 1}},
		{"SELECT title FROM library.books", SQLBindings{Sources: 1, QualifiedSources: 1}},
		{"SELECT library.title FROM books", SQLBindings{Sources: 1}},
		{"SELECT a FROM books WHERE length(title) > 6", SQLBindings{Sources: 1, ComparedMeasures: 1}},
		{"SELECT length(title), pages=10 FROM books", SQLBindings{Sources: 1}},
		{"SELECT length(title) FROM books WHERE pages=10", SQLBindings{Sources: 1}},
		{"SELECT code FROM books WHERE price>(SELECT max(price) FROM sale)", SQLBindings{Sources: 2, Subqueries: 1, ComparedSubqueries: 1}},
		{"price>(SELECT max(price) FROM sale WHERE day=7)", SQLBindings{Sources: 1, Subqueries: 1, ComparedSubqueries: 1}},
		{"price>(SELECT max(price) FROM)", SQLBindings{Sources: 1, Subqueries: 1}},
		{"price>(DELETE FROM sale WHERE day=7)", SQLBindings{Sources: 1, Mutations: 1}},
		{"SELECT code FROM books WHERE price>(SELECT max(price) FROM sale", SQLBindings{Sources: 2, Subqueries: 1}},
		{"choose(length(title),price=5)", SQLBindings{NestedCalls: 1}},
		{"length(title='test')", SQLBindings{}},
		{"length(title='test')=4", SQLBindings{ComparedMeasures: 1}},
		{"choose(length(title)>5,price)", SQLBindings{NestedCalls: 1, ComparedMeasures: 1}},
		{"SELECT substring(title,1,2)='AA'", SQLBindings{SliceCalls: 1, ComparedSlices: 1}},
		{"price=hex(substr(code,1,2))", SQLBindings{NestedCalls: 1, ConversionCalls: 1, SliceCalls: 1, ComparedConversions: 1, ComparedSlices: 1}},
		{"price=substr(hex(code),1,2)", SQLBindings{NestedCalls: 1, ConversionCalls: 1, SliceCalls: 1, ComparedSlices: 1}},
		{"choose(hex(code),price=substr(name,1,2))", SQLBindings{NestedCalls: 1, ConversionCalls: 1, SliceCalls: 1, ComparedSlices: 1}},
		{"choose(price=substr(name,1,2),hex(code))", SQLBindings{NestedCalls: 1, ConversionCalls: 1, SliceCalls: 1, ComparedSlices: 1}},
		{"SELECT a FROM (SELECT title FROM books)", SQLBindings{Sources: 2, Subqueries: 1}},
		{"INSERT INTO report VALUES (4)", SQLBindings{Targets: 1, Mutations: 1}},
		{"SELECT '@@label', '@value' /* @field */", SQLBindings{}},
		{"SELECT @variable, @@locale, @ @ x, @@@other", SQLBindings{Variables: 1, SystemVariables: 1}},
		{"SELECT hex(substr(version(),1,3))", SQLBindings{ContextCalls: 1, SliceCalls: 1, ConversionCalls: 1, ContextSlices: 1, ConvertedSlices: 1, NestedCalls: 2}},
		{"SELECT hex(left(user(),1))", SQLBindings{ContextCalls: 1, SliceCalls: 1, ConversionCalls: 1, ContextSlices: 1, ConvertedSlices: 1, NestedCalls: 2}},
		{"SELECT hex(label), substr(version(),1,3)", SQLBindings{ContextCalls: 1, SliceCalls: 1, ConversionCalls: 1, ContextSlices: 1, NestedCalls: 1}},
		{"SELECT version(), hex(substr(name,1,3))", SQLBindings{ContextCalls: 1, SliceCalls: 1, ConversionCalls: 1, NestedCalls: 1}},
		{"SELECT hex('substr(version(),1,3)')", SQLBindings{ConversionCalls: 1}},
		{"SELECT hex(substr(version(),1,3)", SQLBindings{ContextCalls: 1, SliceCalls: 1, ContextSlices: 1, NestedCalls: 1}},
	} {
		b := []byte(tc.text)
		for i := 0; i <= len(b); i++ {
			s.Reset()
			s.Push(b[:i])
			s.Push(b[i:])
			if got := s.Finish().SQL.Bindings; got != tc.want {
				t.Errorf("cut %d %q: %+v, want %+v", i, tc.text, got, tc.want)
				break
			}
		}
	}
}
