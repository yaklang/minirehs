package ragel

import (
	"strings"
	"testing"
)

func testCalls() CallSpec {
	return CallSpec{MaxBytes: 256, MaxDepth: 48, Separators: " \t", Forbidden: "#", Rules: []CallRule{
		{Head: "book[.]mark"},
		{Head: "print", After: "; '\""},
		{Head: "choose", Argument: "[ \t]*[1-9][0-9]{0,4}[ \t]*"},
		{Head: "join", QuotedEdge: '-'},
		{Head: "read", Bind: 1, Literal: "collection|series"},
		{Head: "(?:[A-Za-z0-9_.]*[.])?title", Require: 1},
		{Head: "visit", Endpoint: &EndpointSpec{Hosts: AddressSet{Any: AddressAlphaEnd}, Form: EndpointTuple}},
	}}
}

func TestCallScopeAndIntervals(t *testing.T) {
	spec := testCalls()
	p, err := CompileCalls(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Rules[6].Endpoint.Hosts.Any = 0
	for i, tc := range []struct {
		text, argument string
		status         GrammarStatus
	}{
		{"book.mark(a(b))", "a(b)", 0},
		{"book.mark()", "", 0},
		{"book.mark(a)z)", "", Invalid},
		{"'other(\"book.mark(p)\")'", "", 0},
		{"'book.mark(\"(\")'", "\"(\"", 0},
		{"'book.mark(  )'", "", 0},
		{"'book.mark(  ) book.mark(4)'", "4", 0},
		{"book.mark(\"abc#", "", Invalid},
		{"'print( x )'", " x ", 0},
		{"'A.print(a)'", "", 0},
		{"A.book.mark(item)", "", 0},
		{"notbook.mark(item)", "", 0},
		{"'choose( 99 )'", " 99 ", 0},
		{"choose(0)", "", 0},
		{"choose(a(book.mark(n)))", "", 0},
		{"choose(3)(#)", "", Invalid},
		{"join('-')", "", 0},
		{"join('a-')", "'a-'", 0},
		{"join(('-a'))", "", 0},
		{"read('collection').title(1)", "1", 0},
		{"read('collect').title(1)", "", 0},
		{"'read( \"collection\").title(1)'", "", 0},
		{"other.read('series').title(1)", "", 0},
		{"title(1)", "", 0},
		{"visit(('lake.example',80))", "('lake.example',80)", 0},
		{"visit(('lake.example',00))", "", 0},
		{"'book.mark(a)'abc", "", Invalid},
		{"book.mark(a)(", "", Invalid},
		{strings.Repeat("(", 49), "", Overflow},
		{strings.Repeat("x", 257), "", Overflow},
	} {
		input := []byte(tc.text)
		for cut := 0; cut <= len(input); cut++ {
			r := p.Start(' ')
			r.Feed(input[:cut])
			other := r
			r.Feed(input[cut:])
			for _, c := range input[cut:] {
				other.Put(c)
			}
			f := r.Facts()
			if f != other.Facts() || f.Matched != (tc.argument != "") || f.Status != tc.status || string(input[f.Start:f.End]) != tc.argument {
				t.Fatalf("case %d cut %d got %+v", i, cut, f)
			}
		}
	}
}

func TestCallActivation(t *testing.T) {
	p, err := CompileCalls(testCalls())
	if err != nil {
		t.Fatal(err)
	}
	q, err := CompilePhrase(PhraseSpec{MaxBytes: 400, Separators: " \t", States: []PhraseState{
		{Name: "start", Rules: []PhraseRule{{Pattern: "read", Next: "body", Entered: 1}}},
		{Name: "body", SkipSeparators: true, Tail: &PhraseTail{Calls: p, Output: 4}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	b := []byte("read print(42)")
	if a := testing.AllocsPerRun(500, func() {
		r := q.Start()
		if r.Feed(b, true) != (PhraseFacts{Entered: 1, Output: 4}) {
			panic("call not committed")
		}
	}); a != 0 {
		t.Fatal("allocs", a)
	}
	for _, in := range []string{"read\tprint(4)", "read print(4))", "read verify(4)", "read  \tprint(2)"} {
		r := q.Start()
		if f := r.Feed([]byte(in), true); f != (PhraseFacts{Entered: 1}) {
			t.Fatal(in, f)
		}
	}
	r := q.Start()
	if got := r.Feed([]byte("read "+strings.Repeat("(", 59)), true); got != (PhraseFacts{Status: Overflow}) {
		t.Fatal(got)
	}
}
func TestCallCompilationBounds(t *testing.T) {
	for _, rule := range []CallRule{{Head: ""}, {Head: "x*"}, {Head: "(", Bind: 1, Literal: "test"}, {Head: "n", Literal: "abc"}, {Head: "n", Require: 4}, {Head: "n", QuotedEdge: 254}, {Head: "n", QuotedEdge: '-', Argument: "x"}, {Head: "n", Endpoint: &EndpointSpec{}}} {
		s := testCalls()
		s.Rules = []CallRule{rule}
		if _, err := CompileCalls(s); err == nil {
			t.Fatal(rule)
		}
	}
}
