package ragel

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func exampleKeys(t *testing.T) *JSONKeyPlan {
	t.Helper()
	names, err := CompileASCIIClassifier([]string{"(?i:label)", "Count"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileJSONKeys(JSONKeySpec{Strings: names, Initial: [256]uint64{'@': 2}, Depth: 4, MaxBytes: 4096, MaxKeys: 70, MaxPunctuation: 200})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestJSONKeysEverySplit(t *testing.T) {
	p := exampleKeys(t)
	for _, tc := range []struct {
		raw    string
		layout bool
		want   JSONKeyFacts
	}{
		{` {"@note":"label","Count":[{"Label":1},{"Label":2}]} `, false, JSONKeyFacts{Strings: 3, Keys: 3, Depth: 3, Initial: 2}},
		{`{\"Count\":\"Label\",\"name\":0}`, true, JSONKeyFacts{Strings: 3, Keys: 2, Depth: 1}},
		{`{"one":1,"one":2}`, false, JSONKeyFacts{Depth: 1, Repeated: true}},
		{`{"a\b":0}`, false, JSONKeyFacts{Depth: 1, Status: Invalid}},
		{`{"a":"item\" 123"*`, false, JSONKeyFacts{Depth: 1, Status: Invalid}},
		{`[[[[]]]]`, false, JSONKeyFacts{Depth: 4}},
		{`[[[[[]]]]]`, false, JSONKeyFacts{Depth: 4, Status: Overflow}},
	} {
		data := []byte(tc.raw)
		for cut := 0; cut <= len(data); cut++ {
			r := p.Begin(tc.layout)
			r.Feed(data[:cut])
			r.Feed(data[cut:])
			if got := r.Finish(); got != tc.want || r.Finish() != got {
				t.Fatalf("%q cut %d: %+v", data, cut, got)
			}
		}
	}
	var b strings.Builder
	b.WriteString("{")
	for i := 0; i < 70; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, "\"n%d\":%d", i, i)
	}
	if got := p.Project([]byte(b.String()+"}"), false); got != (JSONKeyFacts{Depth: 1}) {
		t.Fatal(got)
	}
	if got := p.Project([]byte(b.String()+`,"last":0}`), false); got.Status != Overflow {
		t.Fatal(got)
	}
	if got := p.Project([]byte(strings.Repeat(" ", 4097)), false); got.Status != Overflow {
		t.Fatal(got)
	}
}

func TestJSONKeysActivation(t *testing.T) {
	p := exampleKeys(t)
	l, _ := CompileLexemeProjection(labelPlan(t), 3)
	plan, _ := l.CompileActivation(teaActivation())
	sm, _ := CompileSymbolMap(SymbolValue{Class: ActivationNatural}, SymbolValue{Class: ActivationInvalid}, nil)
	d, _ := CompileSymbolPlan(sm, SymbolOptions{JSONEscapes: true, PercentUTF8: true})
	var buf LexemeBuffer
	for _, text := range []string{
		` {"Label":12,"Count":45, "T%65a":"abc\n"} `,
		`{"items":[{"Label":"中文"},{"Label":"Tea"}],"@note":"Ice"}`,
		`{"special":"a \\ and b\n","Count":12,"name":"%20"}`,
		`{"x":"\u00b2","z":"q"}`, `{"a":[{"x":1,"x":2}]}`,
		"[" + strings.Repeat(`{"abc":0,"def":"Tea"},`, 31) + `{"Count":0}]`,
	} {
		data := []byte(text)
		for _, decoder := range []*SymbolPlan{nil, d} {
			expected := p.Project(data, false)
			f := l.Begin(data, 2, RunIndex{}, &buf, nil)
			f.RequestJSONKeys(p, false)
			if _, ok := f.Activate(plan, decoder, nil); !ok {
				t.Fatal("activation")
			}
			if got, ok := f.JSONKeys(p, data, false); !ok || got != expected {
				t.Fatalf("%s: %+v vs %+v", text, got, expected)
			}
			if _, ok := f.JSONKeys(p, bytes.Clone(data), false); ok {
				t.Fatal("different source")
			}
			if _, ok := f.JSONKeys(p, data, true); ok {
				t.Fatal("independent spelling")
			}
			_ = l.Begin(data, 2, RunIndex{}, &buf, nil)
			if _, ok := f.JSONKeys(p, data, false); ok {
				t.Fatal("stale projection")
			}
		}
	}
	data := []byte(`{"name":"Tea","Count":1}`)
	if alloc := testing.AllocsPerRun(1000, func() {
		f := l.Begin(data, 0, RunIndex{}, &buf, nil)
		f.RequestJSONKeys(p, false)
		f.Activate(plan, nil, nil)
	}); alloc != 0 {
		t.Fatalf("keys allocated: %v", alloc)
	}
}
