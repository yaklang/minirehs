package ragel

import (
	"reflect"
	"testing"
)

func subordinateSpec() MachineSpec {
	return MachineSpec{Start: "register", States: States{
		"register": {On(":", "data", SealToken()), Otherwise("", SaveToken())},
		"data":     {Otherwise("", Delimited(1)), AtEnd(Flush(), Report(Partial))},
		"head":     {On("~", "data", Mark(1)), Otherwise("data", Take(1))},
		"child":    {On(",", "", Emit(2)), Otherwise("", Take(2)), AtEnd(Flush())},
		"done":     {Otherwise(""), AtEnd()},
	}, Delimiter: &DelimiterSpec{Prefix: "=", Final: "!", LineEnd: '|', Limit: 4, RecoveryLimit: 16, Continue: "head", End: "done", Tag: 7, Clear: 1, Child: DelimiterChild{Role: 1, Start: "child", Require: 1}}}
}
func TestDelimiterChildClosure(t *testing.T) {
	for _, op := range []Op{Delimited(1), Stop(), SaveToken(), Bound(), OpenExtent(), Jump("register")} {
		s := subordinateSpec()
		s.States["child"] = []Edge{Otherwise("", op)}
		if _, err := CompileMachine(s); err == nil {
			t.Fatalf("accepted framing operation %v", op.kind)
		}
	}
}
func TestDelimiterChildDelivery(t *testing.T) {
	s := subordinateSpec()
	p, err := CompileMachine(s)
	if err != nil {
		t.Fatal(err)
	}
	var c MachineCursor
	type field struct {
		r  Role
		id int
		v  string
	}
	for _, tc := range []struct {
		mark, token string
		status      GrammarStatus
	}{{"aa", "aa", 0}, {"aBc", "AbC", Invalid | Recovered}, {"longer", "longer", Invalid | Recovered}} {
		data := []byte(tc.mark + ":=" + tc.token + "|~a,b|=" + tc.token + "|c,d|=" + tc.token + "!|")
		for step := 1; step <= len(data); step++ {
			var fields []field
			if err := c.Reset(p, 0, func(f MachineField) {
				fields = append(fields, field{f.Role, f.Scope.ID, string(data[f.RawStart:f.RawEnd])})
			}); err != nil {
				t.Fatal(err)
			}
			for j := 0; j < len(data); j += step {
				end := min(j+step, len(data))
				if n, e := c.Feed(data[j:end], end == len(data)); n != end-j || e != nil {
					t.Fatalf("short feed at %d: %v", j, e)
				}
			}
			if got := c.delim.facts; got.Status != tc.status || !got.Closed || got.Sections != 2 || c.nesting.depth != 0 || !reflect.DeepEqual(fields, []field{{2, 1, "a"}, {2, 1, "b"}, {1, 2, "c,d"}}) {
				t.Fatalf("step=%d selector=%s facts=%+v fields=%v", step, tc.mark, got, fields)
			}
		}
	}
}
