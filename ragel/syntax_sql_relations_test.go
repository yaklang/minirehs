package ragel

import (
	"strings"
	"testing"
	"unsafe"
)

func checkSQLRelations(t testing.TB, v *SyntaxSummary, r *SQLRelations) {
	t.Helper()
	if r == nil || int(r.ComparisonCount) > len(r.Comparisons) || int(r.ScopeCount) > len(r.Scopes) {
		t.Fatal("missing or unbounded SQL relations")
	}
	p := v.SQL.Pairs
	n := uint32(p.ColumnPairs) + uint32(p.ColumnValues) + uint32(p.ColumnCalls) + uint32(p.ColumnParameters) + uint32(p.CallValues) + uint32(p.LiteralPairs)
	if uint32(r.ComparisonCount)+r.OmittedComparisons != n {
		t.Fatalf("comparison accounting differs: %+v vs %d + %d", p, r.ComparisonCount, r.OmittedComparisons)
	}
	g := r.Geometry
	if g.Count < uint16(r.ComparisonCount) || uint32(g.Count) > n || g.Nested > g.Count ||
		g.Adjacent > g.Count || g.Negated > g.Count || g.And+g.Or > p.Linked ||
		g.Last > v.Processed || g.First > g.Last || g.MaxWidth > g.Last-g.First || g.MaxGap > g.MaxWidth ||
		g.Count == 0 && g != (SQLComparisonGeometry{}) || g.Count > 0 && g.MaxWidth == 0 ||
		uint32(g.Count) == n && g.And+g.Or != p.Linked {
		t.Fatalf("invalid SQL geometry %+v for %+v", g, p)
	}
	var predicates, links uint16
	for i, c := range r.Comparisons[:r.ComparisonCount] {
		if c.LeftStart < g.First || c.RightEnd > g.Last || c.RightEnd-c.LeftStart > g.MaxWidth ||
			c.OperatorStart-c.LeftEnd > g.MaxGap || c.RightStart-c.OperatorEnd > g.MaxGap {
			t.Fatalf("comparison outside aggregate %+v for %+v", c, g)
		}
		if c.LeftStart >= c.LeftEnd || c.LeftEnd > c.OperatorStart || c.OperatorStart >= c.OperatorEnd || c.OperatorEnd > c.RightStart ||
			c.RightStart >= c.RightEnd || c.RightEnd > v.Processed || c.Depth > v.SQL.Depth || c.FrameStart > c.LeftStart || c.Operator == 0 ||
			c.PredicateStart > c.LeftStart || c.Left == RoleUnknown || c.Right == RoleUnknown {
			t.Fatalf("invalid comparison %+v within %d bytes", c, v.Processed)
		}
		if c.Predicate != SQLNoScope {
			predicates++
		}
		if c.Linked {
			links++
			if int(c.Previous) >= i || c.Previous < 0 && r.OmittedComparisons == 0 ||
				c.LinkStart >= c.LinkEnd || c.LinkEnd > c.LeftStart {
				t.Fatalf("invalid link %+v", c)
			}
			if c.Previous >= 0 {
				a := r.Comparisons[c.Previous]
				if a.RightEnd > c.LinkStart || a.Depth != c.Depth || a.FrameStart != c.FrameStart || a.PredicateStart != c.PredicateStart {
					t.Fatalf("cross-frame link %+v to %+v", a, c)
				}
			}
		} else if c.Previous != -1 || c.LinkStart != 0 || c.LinkEnd != 0 {
			t.Fatalf("leaked link %+v", c)
		}
	}
	if r.OmittedComparisons == 0 && (p.Scoped != predicates || p.Linked != links) {
		t.Fatalf("wrong scope counts %+v vs %d/%d", p, predicates, links)
	}
	for _, f := range r.Scopes[:r.ScopeCount] {
		if f.Start >= f.End || f.End > v.Processed || f.Depth > v.SQL.Depth || f.Kind == SQLNoScope {
			t.Fatalf("invalid scope %+v", f)
		}
	}
}

func TestSyntaxSQLGeometry(t *testing.T) {
	const input = "WHERE 12.50<=amount AND round(cost, 2) > 0.75 OR price=9.0"
	s, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, SQLRelations: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= len(input); i++ {
		s.Reset()
		s.Push([]byte(input[:i]))
		s.Push([]byte(input[i:]))
		v := s.Finish()
		r := s.SQLRelations()
		checkSQLRelations(t, v, r)
		if v.SQL.Pairs != (SQLComparisonFlow{ColumnValues: 2, CallValues: 1, Scoped: 3, Linked: 2}) ||
			r.Geometry != (SQLComparisonGeometry{First: 6, Last: uint32(len(input)), MaxWidth: uint32(len("round(cost, 2) > 0.75")), MaxGap: 1, Count: 3, Adjacent: 2, And: 1, Or: 1}) {
			t.Fatalf("cut %d: %+v, %+v", i, v.SQL.Pairs, r.Geometry)
		}
		c, d := r.Comparisons[0], r.Comparisons[1]
		if input[c.LeftStart:c.LeftEnd] != "12.50" || input[d.RightStart:d.RightEnd] != "0.75" {
			t.Fatal("wrong decimal coordinates")
		}
	}
	const n = MaxSyntaxEvidence + 3
	raw := "WHERE " + strings.Repeat("v=1 AND ", n-1) + "item   >=    4.0600"
	s.Reset()
	s.Push([]byte(raw))
	v := s.Finish()
	r := s.SQLRelations()
	checkSQLRelations(t, v, r)
	g := r.Geometry
	if r.OmittedComparisons != 3 || g.Count != n || g.MaxGap != 4 || g.And != n-1 ||
		g.MaxWidth != uint32(len("item   >=    4.0600")) || g.Last != uint32(len(raw)) {
		t.Fatalf("lost geometry after capacity: %+v", g)
	}
	for _, bad := range []string{"1.2.3", "v.2", "null.1", "'3'.1", "1 .2", "1. 2", "1./**/2", "1.2+3", "x+1.2", "1.2.3.4", "1.2.3abc"} {
		s.Reset()
		s.Push([]byte("WHERE amount=" + bad))
		v = s.Finish()
		if v.SQL.Pairs != (SQLComparisonFlow{}) || s.SQLRelations().Geometry != (SQLComparisonGeometry{}) {
			t.Fatalf("joined a compound operand %q", bad)
		}
	}
}

func TestSyntaxSQLRelations(t *testing.T) {
	if _, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxHTML, SQLRelations: true}, nil); err == nil {
		t.Fatal("missing SQL grammar accepted")
	}
	q := "SELECT f(a=1) AS x FROM t JOIN u ON t.id<>u.id WHERE (t.name IS /*test*/ NOT DISTINCT FROM 'ok' AND cost>=?) OR score=round(y) HAVING count(*)>2"
	raw := []byte(q)
	plain, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL}, nil)
	plain.Push(raw)
	v := *plain.Finish()
	if plain.SQLRelations() != nil || plain.relations != nil {
		t.Fatal("disabled observer allocated")
	}
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL, SQLRelations: true}, nil)
	for i := 0; i <= len(raw); i++ {
		s.Reset()
		s.Push(raw[:i])
		if s.SQLRelations() != nil {
			t.Fatal("early exposure")
		}
		s.Push(raw[i:])
		if got := *s.Finish(); got != v {
			t.Fatalf("summary changed at cut %d", i)
		}
		r := s.SQLRelations()
		checkSQLRelations(t, &v, r)
		want := []struct {
			l, o, r   string
			op        SQLComparator
			predicate SQLScopeKind
			depth     uint8
			linked    bool
		}{
			{"a", "=", "1", SQLEqual, SQLNoScope, 1, false},
			{"t.id", "<>", "u.id", SQLNotEqual, SQLJoinOn, 0, false},
			{"t.name", "IS /*test*/ NOT DISTINCT FROM", "'ok'", SQLIsNotDistinctFrom, SQLWhere, 1, false},
			{"cost", ">=", "?", SQLGreaterEqual, SQLWhere, 1, true},
			{"score", "=", "round(y)", SQLEqual, SQLWhere, 0, false},
			{"count(*)", ">", "2", SQLGreater, SQLHaving, 0, false},
		}
		if int(r.ComparisonCount) != len(want) {
			t.Fatalf("cut %d: %+v", i, r)
		}
		for j, k := range want {
			c := r.Comparisons[j]
			if q[c.LeftStart:c.LeftEnd] != k.l || q[c.RightStart:c.RightEnd] != k.r || q[c.OperatorStart:c.OperatorEnd] != k.o ||
				c.Operator != k.op || c.Predicate != k.predicate || c.Depth != k.depth || c.Linked != k.linked {
				t.Fatalf("cut %d comparison %d: %+v", i, j, c)
			}
		}
		if int(r.Comparisons[3].PredicateStart) != strings.Index(q, "WHERE") || int(r.Comparisons[2].FrameStart) != strings.Index(q, "(t.name") {
			t.Fatal("group ownership")
		}
		wantScopes := map[SQLScopeKind]string{SQLProjection: "SELECT f(a=1) AS x", SQLJoinOn: "ON t.id<>u.id", SQLHaving: "HAVING count(*)>2", SQLStatement: q}
		for _, f := range r.Scopes[:r.ScopeCount] {
			if x, ok := wantScopes[f.Kind]; ok && x == q[f.Start:f.End] {
				delete(wantScopes, f.Kind)
			}
		}
		if len(wantScopes) > 0 {
			t.Fatalf("missing scopes: %v", wantScopes)
		}
	}
}

func TestSyntaxSQLRelationLinks(t *testing.T) {
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL, SQLRelations: true}, nil)
	s.Push([]byte("WHERE NOT flag=1 AND id=3 OR name NOT LIKE 'x'"))
	checkSQLRelations(t, s.Finish(), s.SQLRelations())
	z := s.SQLRelations()
	if z.ComparisonCount != 3 || !z.Comparisons[0].PrefixNot || z.Comparisons[1].PrefixNot || z.Comparisons[2].PrefixNot {
		t.Fatal("prefix negation leaked across terms")
	}
	s.Reset()
	q := "WHERE a=1 AND f(id=3) NOT /*note*/ LIKE 'y' OR c IS DISTINCT FROM 2"
	s.Push([]byte(q))
	v := s.Finish()
	r := s.SQLRelations()
	checkSQLRelations(t, v, r)
	c, d := r.Comparisons[2], r.Comparisons[3]
	if r.ComparisonCount != 4 || c.Previous != 0 || d.Previous != 2 || q[c.LinkStart:c.LinkEnd] != "AND" ||
		q[d.LinkStart:d.LinkEnd] != "OR" || c.Operator != SQLNotLike || q[c.OperatorStart:c.OperatorEnd] != "NOT /*note*/ LIKE" ||
		d.Operator != SQLIsDistinctFrom || q[d.OperatorStart:d.OperatorEnd] != "IS DISTINCT FROM" {
		t.Fatalf("incorrect local links %+v", r.Comparisons[:r.ComparisonCount])
	}
}

func TestSyntaxSQLRelationsResetAtRequestBody(t *testing.T) {
	head := "POST /item HTTP/1.1\r\nX-Test: a=2\r\n\r\n"
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, SQLRelations: true}, nil)
	s.Push([]byte(head + "SELECT b=3 FROM t"))
	v := s.Finish()
	x := s.SQLRelations()
	checkSQLRelations(t, v, x)
	if v.Request.HeadEnd != uint32(len(head)) || x.ComparisonCount != 1 || x.Comparisons[0].LeftStart != uint32(len(head)+7) {
		t.Fatalf("head leaked into body %+v", x.Comparisons[:x.ComparisonCount])
	}
}

func TestSyntaxSQLRelationsLimits(t *testing.T) {
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL, SQLRelations: true}, nil)
	s.Push([]byte("x IS NOT DISTINCT FROM"))
	if v := s.Finish(); v.Languages&SyntaxSQL == 0 || v.SQL.Status&SyntaxPartial == 0 || v.SQL.Bindings.Sources != 0 || s.SQLRelations().ComparisonCount != 0 {
		t.Fatal("unfinished operator invented a source or a completed comparison")
	}
	s.Reset()
	s.Push([]byte(strings.Repeat("SELECT a FROM t WHERE id=1; ", 21)))
	v := s.Finish()
	r := s.SQLRelations()
	checkSQLRelations(t, v, r)
	if int(r.OmittedComparisons) != 21-len(r.Comparisons) || int(r.OmittedScopes) != 21*4-len(r.Scopes) {
		t.Fatalf("accounting: %+v", r)
	}
	s.Reset()
	s.Finish()
	if *s.SQLRelations() != (SQLRelations{}) {
		t.Fatal("stale data")
	}
	for _, o := range []SyntaxOptions{{MaxBytes: 20}, {MaxTokens: 6}, {MaxDepth: 1}} {
		o.Languages, o.SQLRelations = SyntaxSQL, true
		s, _ = NewSyntaxState(o, nil)
		s.Push([]byte("WHERE a=1 AND ((b='remaining'))"))
		v = s.Finish()
		r = s.SQLRelations()
		checkSQLRelations(t, v, r)
		if !(v.Status | v.SQL.Status).Incomplete() || r.ComparisonCount != 1 {
			t.Errorf("lost limit or invented comparison %+v, %#x", o, v.Status|v.SQL.Status)
		}
	}
}

func TestSyntaxSQLRelationTracks(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	o := SyntaxOptions{Languages: SyntaxAll, Field: FieldPercent, SQLRelations: true, InnerLanguages: SyntaxSQL}
	s, _ := NewSyntaxState(o, nil)
	raw := []byte("SELECT a=1 FROM t WHERE b%3D2 AND c=3")
	for i := 0; i <= len(raw); i++ {
		s.Reset()
		s.Push(raw[:i])
		s.Push(raw[i:])
		v := s.Finish()
		a, b := s.SQLRelations(), s.FieldSQLRelations()
		checkSQLRelations(t, v, a)
		checkSQLRelations(t, s.FieldSyntax().Summary, b)
		if a == b || b.ComparisonCount != 3 || a.ComparisonCount != 2 || a.Comparisons[0] != b.Comparisons[0] {
			t.Fatalf("field fork at %d", i)
		}
		c := b.Comparisons[1]
		l, h, ok := s.FieldSyntax().RawRange(c.OperatorStart, c.OperatorEnd)
		if !ok || string(raw[l:h]) != "%3D" {
			t.Fatalf("wrong field mapping at %d", i)
		}
	}
	for _, program := range []*Program{p, p.PureGoView()} {
		sc, err := program.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, enable := range []bool{true, false, true} {
			o.SQLRelations = enable
			if err = sc.SetSyntax(o); err != nil {
				t.Fatal(err)
			}
			if sc.SQLRelations(TrackRaw) != nil || sc.FieldSQLRelations() != nil {
				t.Fatal("stale track after switch")
			}
			if _, err = program.ScanStream(raw, 0, StreamOptions{EnableInlineDecode: true, SkipLegacyMaterialize: true}, sc); err != nil {
				t.Fatal(err)
			}
			a, b := sc.SQLRelations(TrackRaw), sc.FieldSQLRelations()
			if !enable {
				if a != nil || b != nil || sc.SQLRelations(TrackDecoded) != nil {
					t.Fatal("disabled track")
				}
				continue
			}
			if a == nil || b == nil || *a != *s.SQLRelations() || *b != *s.FieldSQLRelations() {
				t.Fatal("different backend relations")
			}
			checkSQLRelations(t, sc.TrackSyntax(TrackDecoded), sc.SQLRelations(TrackDecoded))
			if sc.SQLRelations(TrackBase64) != nil {
				t.Fatal("unexpected third track")
			}
		}
	}
}

func FuzzSyntaxSQLRelations(f *testing.F) {
	for _, raw := range []string{
		"SELECT x IS NOT DISTINCT FROM 'y' AS b FROM records WHERE id%3D2 AND enabled=true",
		"WHERE ((x.id=y.id) AND (a IS NULL OR b=round(c)))",
		"SELECT CASE WHEN n=? THEN x=1 ELSE y<>2 END FROM t",
		"SELECT * FROM logs WHERE f(x=1)=z AND id=(SELECT id FROM t WHERE status=4)",
		"WHERE n>2 OR (num IS DISTINCT -- line\n FROM 1 OR id=%3F)",
		"SELECT a=1 FROM t JOIN u ON u.id=t.id HAVING count(*)>=2",
		"WHERE 1.23<x AND NOT amount>3.75 OR other=8.0",
		"WHERE z=1 AND a=2 AND x=3 AND y=4 AND b=5 AND c=6 OR f=7 AND g=8 AND h=9",
		"SELECT CAST(x=1 AS int) AS flag, x IS NOT NULL",
	} {
		f.Add([]byte(raw), uint16(len(raw)+3), uint8(0))
	}
	f.Fuzz(func(t *testing.T, b []byte, n uint16, m uint8) {
		if len(b) > 4096 {
			t.Skip()
		}
		o := SyntaxOptions{Languages: SyntaxSQL, Field: FieldPercent, MaxBytes: int(n), MaxTokens: int(m), MaxDepth: int(m) % MaxSyntaxDepth}
		a, _ := NewSyntaxState(o, nil)
		o.SQLRelations = true
		d, _ := NewSyntaxState(o, nil)
		a.Push(b)
		i := int(n) % (len(b) + 1)
		d.Push(b[:i])
		d.Push(b[i:])
		if *a.Finish() != *d.Finish() || *a.FieldSyntax().Summary != *d.FieldSyntax().Summary {
			t.Fatal("observer changed result")
		}
		checkSQLRelations(t, d.Finish(), d.SQLRelations())
		checkSQLRelations(t, d.FieldSyntax().Summary, d.FieldSQLRelations())
	})
}

func BenchmarkSyntaxSQLRelations(b *testing.B) {
	raw := []byte(strings.Repeat("SELECT f(id) FROM orders WHERE id=? AND (count>=2 OR status IS NOT NULL); ", 12))
	for _, k := range []string{"off", "on"} {
		b.Run(k, func(b *testing.B) {
			s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL, SQLRelations: k == "on"}, nil)
			b.ReportAllocs()
			b.SetBytes(int64(len(raw)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				s.Reset()
				s.Push(raw)
				s.Finish()
			}
			if s.relations != nil {
				b.ReportMetric(float64(unsafe.Sizeof(*s.relations)), "extra-B")
			}
		})
	}
}
