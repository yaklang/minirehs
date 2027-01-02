package ragel

import "testing"

func TestWorkLedgerContinuationAndDuplicate(t *testing.T) {
	l := WorkLedger{}
	a := WorkView{WorkOrigin: WorkOrigin{Field: 1, Role: 7, Start: 10, End: 20, Mapped: true}}
	step := WorkOperation{Kind: 1, Plan: 4}
	other := WorkOperation{Kind: 1, Plan: 9}
	for range 2 {
		l.Begin()
		l.Visit(a, step, 5, 10)
		l.Visit(a, step, 0, 5)
		l.Visit(a, step, 5, 5)
		l.Close()
	}
	if s := l.Total; !s.Verified() || s.Visits != 20 || s.ViewUnion != 20 || s.SourceUnion != 20 || s.DifferentOperations != 0 {
		t.Fatal(s)
	}
	l.Reset()
	l.Begin()
	l.Visit(a, step, 0, 6)
	l.Visit(a, step, 4, 8)
	l.Visit(a, other, 5, 10)
	b := a
	b.Transform = 1
	l.Visit(b, step, 0, 8)
	b = a
	b.Field = 2
	b.Start = 13
	l.Visit(b, step, 0, 5)
	l.Close()
	if s := l.Total; s.Verified() || s.SameOperation != 2 || s.DifferentOperations != 3 || s.Visits != 28 || s.ViewUnion != 23 || s.OperationUnion != 26 || s.SourceVisits != 20 || s.SourceUnion != 10 {
		t.Fatal(s)
	}
	l.Reset()
	l.Limit = 1
	l.Begin()
	a.Mapped = false
	l.Visit(a, step, 0, 3)
	l.Visit(a, step, 0, 6)
	l.Unknown(9)
	l.Close()
	if s := l.Total; s.Verified() || s.Dropped.Bytes != 6 || s.Unknown.Bytes != 9 || s.Unmapped.Bytes != 3 || s.SourceVisits != 0 {
		t.Fatal(s)
	}
}
