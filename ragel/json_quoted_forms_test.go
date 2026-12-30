package ragel

import (
	"reflect"
	"testing"
)

func TestJSONQuotedFormOwnership(t *testing.T) {
	k, err := CompileASCIIClassifier([]string{"entry", "status", "[a-z]+"}, 128)
	if err != nil {
		t.Fatal(err)
	}
	v, err := CompileASCIIClassifier([]string{"OK", "[A-Z]+", "x[0-9]+", ""}, 128)
	if err != nil {
		t.Fatal(err)
	}
	base := jsonTestPlan(t, JSONContainerSpec{Records: JSONQuotedRecord})
	if _, err := jsonTestPlan(t, JSONContainerSpec{}).WithQuotedForms(k, v); err == nil {
		t.Fatal("wrong dialect accepted")
	}
	if _, err := base.WithQuotedForms(&ASCIIClassifier{}, nil); err == nil {
		t.Fatal("empty classifier accepted")
	}
	both, err := base.WithQuotedForms(k, v)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := both.WithQuotedForms(k, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire := []byte(`{\"status\":\"OK\",\"entry\":[\"x123\",\"\",\"other\",\"中文\"],\"other\":11}`)
	type record struct {
		kind   JSONEventKind
		forms  uint64
		active bool
	}
	want := []record{{JSONKey, 6, true}, {JSONStringValue, 3, true}, {JSONKey, 5, true}, {JSONStringValue, 4, true}, {JSONStringValue, 8, true}, {JSONStringValue, 0, true}, {JSONStringValue, 0, true}, {JSONKey, 4, true}}
	var r JSONContainerReader
	for cut := 0; cut <= len(wire); cut++ {
		for _, p := range []*JSONContainerPlan{both, base, keys} {
			if err := r.Reset(p, 11); err != nil {
				t.Fatal(err)
			}
			if _, ok := r.QuotedForms(); ok {
				t.Fatal("retained a sibling token")
			}
			var got []record
			for step, chunk := range [][]byte{wire[:cut], wire[cut:]} {
				for {
					var ev JSONEvent
					used, ok, err := r.Next(chunk, step == 1, &ev)
					if err != nil {
						t.Fatal(err)
					}
					chunk = chunk[used:]
					bits, active := r.QuotedForms()
					if !ok {
						if active || len(chunk) != 0 {
							t.Fatal("partial exported")
						}
						break
					}
					if ev.Kind == JSONKey || ev.Kind == JSONStringValue {
						if p == both || p == keys && ev.Kind == JSONKey {
							got = append(got, record{ev.Kind, bits, active})
						} else if active {
							t.Fatal("undeclared role exported")
						}
					} else if active {
						t.Fatal("nontext token retained DFA state")
					}
				}
			}
			var expected []record
			for _, q := range want {
				if p == both || p == keys && q.kind == JSONKey {
					expected = append(expected, q)
				}
			}
			if !reflect.DeepEqual(got, expected) {
				t.Fatalf("split %d forms %v want %v", cut, got, expected)
			}
		}
	}
	if err := r.Reset(both, 0); err != nil {
		t.Fatal(err)
	}
	b := []byte(`{\"status\":\"OK`)
	for {
		var e JSONEvent
		n, ok, err := r.Next(b, true, &e)
		if err != nil {
			t.Fatal(err)
		}
		b = b[n:]
		if _, a := r.QuotedForms(); a && e.Kind != JSONKey {
			t.Fatal("truncation acted as closure")
		}
		if !ok {
			break
		}
	}
}
