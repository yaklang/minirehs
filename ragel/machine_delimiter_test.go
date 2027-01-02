package ragel

import (
	"reflect"
	"strings"
	"testing"
)

func TestRegisterBinding(t *testing.T) {
	// A non-protocol grammar. The first word supplies an arbitrary
	// terminator for each subsequent section.
	spec := MachineSpec{Start: "key", States: States{
		"key":  {On(":", "data", SealToken()), Otherwise("", SaveToken())},
		"data": {Otherwise("", Delimited(1)), AtEnd(Flush(), Report(Partial))},
		"done": {Otherwise(""), AtEnd()},
	}, Delimiter: &DelimiterSpec{Prefix: "=", Final: "!", LineEnd: '|', Padding: " ", Limit: 8, Continue: "data", End: "done", EmitEmpty: true}}
	p, e := CompileMachine(spec)
	if e != nil {
		t.Fatal(e)
	}
	var c MachineCursor
	for _, tc := range []struct {
		input  string
		fields []string
		status GrammarStatus
	}{
		{"bye:tea|=bye|juice|=bye!|", []string{"tea", "juice"}, 0},
		{"x:|=x|=x!|", []string{"", ""}, 0},
		{"z:sample|=zz|test|=z! ", []string{"sample|=zz|test"}, 0},
		{"ex:one|=exx|=ex!|", []string{"one|=exx"}, 0},
		{"a:1|=a|2|=a!", []string{"1", "2"}, 0},
		{"x:hello|=x", []string{"hello"}, Partial},
		{strings.Repeat("z", 12) + ":abc|=zzzzzzzz!|", nil, Overflow},
	} {
		for cut := 1; cut <= len(tc.input); cut++ {
			var got []string
			if err := c.Reset(p, 5, func(f MachineField) {
				text := tc.input[f.RawStart-5 : f.RawEnd-5]
				if len(text) != f.Raw.Bytes {
					t.Errorf("wrong span for %q", text)
				}
				got = append(got, text)
			}); err != nil {
				t.Fatal(err)
			}
			for at := 0; at < len(tc.input); {
				b := []byte(tc.input[at:min(len(tc.input), at+cut)])
				n, err := c.Feed(b, at+len(b) == len(tc.input))
				clear(b)
				if err != nil || n != len(b) {
					t.Fatalf("bad cut %d", cut)
				}
				at += n
			}
			if tc.status != 0 && c.Status()&tc.status == 0 || tc.status == 0 && c.Status() != 0 || tc.fields != nil && !reflect.DeepEqual(got, tc.fields) {
				t.Fatalf("len=%d cut=%d status=%v, fields=%q want=%q", len(tc.input), cut, c.Status(), got, tc.fields)
			}
		}
	}
}
