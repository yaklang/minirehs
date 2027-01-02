package ragel

import (
	"strings"
	"testing"
)

func TestEndpointGrammar(t *testing.T) {
	const ip = AddressIPv4 | AddressIPv6
	for _, v := range []struct {
		form           EndpointForm
		valid, invalid []string
	}{
		{EndpointWords, []string{"lake.example 80", "2001:db8::2\t65535", "192.0.2.1  1"},
			[]string{"x 1", "lake.example 0", "lake.example 01", "lake.example 65536", "lake.example 5 ", ":: 2", "a.b9 1", "192.0.2.1:2", "192.0.2.1 1 x"}},
		{EndpointList, []string{`"lake.example", 80`, " '192.0.2.1' , 1\t"}, []string{"a.b,2", "('a.b', 1)", "'a.b'", "'a.b',1,2", "'a.b', +1", "'a.b\",1", "'::', 4"}},
		{EndpointTuple, []string{"( 'a.b', 7 ) ", "('2001:db8::a',443)"}, []string{"'a.b',1", "('a.b', 1", "('a.b', 1 )x", "(('a.b',1))", "('a.b',)"}},
	} {
		s := EndpointSpec{Hosts: AddressSet{Any: ip | AddressAlphaEnd, Exclude: AddressUnspecified}, Form: v.form}
		spec := PhraseSpec{MaxBytes: 120, Separators: " 	", States: []PhraseState{
			{Name: "lead", Rules: []PhraseRule{{Pattern: "blue", Next: "pair", Entered: 4}}},
			{Name: "pair", SkipSeparators: true, Tail: &PhraseTail{Endpoint: &s, Output: 8}},
		}}
		p, err := CompilePhrase(spec)
		if err != nil {
			t.Fatal(err)
		}
		s.Hosts.Any = 0
		if _, err = CompilePhrase(spec); err == nil {
			t.Fatal("invalid spec accepted")
		}
		for pass, rows := range [][]string{v.valid, v.invalid} {
			for _, raw := range rows {
				input := []byte("blue  " + raw)
				for i := 0; i <= len(input); i++ {
					r := p.Start()
					r.Feed(input[:i], false)
					got := r.Feed(input[i:], true)
					if got.Status != 0 || got.Entered != 4 || (got.Output == 8) != (pass == 0) {
						t.Fatalf("%q at %d gives %+v", raw, i, got)
					}
				}
			}
		}
		data := []byte("blue " + v.valid[0])
		if a := testing.AllocsPerRun(1000, func() {
			r := p.Start()
			if r.Feed(data, true).Output != 8 {
				panic("pair")
			}
		}); a != 0 {
			t.Fatalf("allocs %g", a)
		}
		r := p.Start()
		if got := r.Feed([]byte("blue "+strings.Repeat("x", 120)), true); got != (PhraseFacts{Status: Overflow}) {
			t.Fatal(got)
		}
	}
}
