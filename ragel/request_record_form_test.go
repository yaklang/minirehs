package ragel

import (
	"reflect"
	"strings"
	"testing"
)

func testRequestForm(t *testing.T, limit int) *RequestFormPlan {
	t.Helper()
	var spec FormSpec
	spec.Root, spec.ValueFlags[' '] = '/', 7
	form, err := CompileFormPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileRequestFormPlan(form, CompilePercentPlan(PercentOptions{AllowMalformed: true, PlusAsSpace: true}), limit)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRequestRecordFormSplits(t *testing.T) {
	p := testRequestForm(t, 32)
	strict := CompilePercentPlan(PercentOptions{PlusAsSpace: true, RequireUTF8: true})
	const base = 37
	type pair struct {
		start, eq, end int
		raw, text      string
		status         GrammarStatus
	}
	for _, tc := range []struct {
		src    string
		fields []string
		values []string
	}{
		{"q=green+tea&note=red%20kite&month=%E6%9C%88", []string{"q=green+tea", "note=red%20kite", "month=%E6%9C%88"}, []string{"green tea", "red kite", "月"}},
		{"q=May&amp;June&#65;&#x42;&contact=Lee&busy", []string{"q=May&amp;June&#65;&#x42;", "contact=Lee", "busy"}, []string{"May&amp;June&#65;&#x42;", "Lee", ""}},
		{"a=b&c&d=e&&f=&", []string{"a=b", "c", "d=e", "", "f="}, []string{"b", "", "e", "", ""}},
		{"a=x%&b=blue&c=%A&d=Tuesday", []string{"a=x%", "b=blue", "c=%A", "d=Tuesday"}, []string{"", "blue", "", "Tuesday"}},
		{"x=/A+B&abcdefghij=1234&a=&#0000065;&b=&#x000041;&z=one=two", []string{"x=/A+B", "abcdefghij=1234", "a=&#0000065;", "b=&#x000041;", "z=one=two"}, []string{"/A B", "1234", "&#0000065;", "&#x000041;", "one=two"}},
		{"early=May&late=June&bare", []string{"early=May", "late=June", "bare"}, []string{"May", "June", ""}},
	} {
		read := func(split int) (out []pair) {
			var r RequestFormReader
			if err := r.Reset(p, base, make([]byte, 64), make([]uint16, 64)); err != nil {
				t.Fatal(err)
			}
			for pos := 0; !r.Done(); {
				end := len(tc.src)
				if split < 0 {
					end = min(pos+1, end)
				} else if pos < split {
					end = split
				}
				b := []byte(tc.src[pos:end])
				var e RequestPair
				n, ok, err := r.Next(b, pos == len(tc.src), &e)
				if err != nil || n > len(b) || n == 0 && !ok && !r.Done() {
					t.Fatalf("%q split=%d pos=%d %d %v %v", tc.src, split, pos, n, ok, err)
				}
				clear(b)
				pos += n
				if !ok {
					continue
				}
				raw := tc.src[e.Start-base : e.End-base]
				q := pair{start: e.Start, eq: e.Equal, end: e.End, raw: raw, status: e.Value.Status}
				if e.Equal >= 0 {
					b, _, valid := e.Value.Text(strict)
					if valid != (e.Value.Status == 0) {
						t.Fatalf("value %q: %+v", raw, e.Value)
					}
					if valid {
						q.text = string(b)
						span, ok := e.Value.Span(0, len(b))
						if !ok || span.RawStart != e.Equal+1 || span.RawEnd != e.End {
							t.Fatal(raw, span)
						}
						if raw == "note=red%20kite" {
							s, ok := e.Value.Span(3, 4)
							if !ok || tc.src[s.RawStart-base:s.RawEnd-base] != "%20" {
								t.Fatal(raw, s)
							}
						}
					}
					if raw == "x=/A+B" && (!e.Plus || !e.Rooted || e.ValueFlags != 7) {
						t.Fatal(raw, e)
					}
				}
				out = append(out, q)
			}
			return
		}
		want := read(0)
		if len(want) != len(tc.fields) {
			t.Fatalf("unexpected fields for %q %+v", tc.src, want)
		}
		for i, f := range want {
			eq := strings.IndexByte(f.raw, '=')
			if eq >= 0 {
				eq += f.start
			}
			if f.raw != tc.fields[i] || f.text != tc.values[i] || f.eq != eq {
				t.Fatal(tc.src, i, f)
			}
		}
		for cut := -1; cut <= len(tc.src); cut++ {
			if got := read(cut); !reflect.DeepEqual(got, want) {
				t.Fatalf("%q split=%d %+v want %+v", tc.src, cut, got, want)
			}
		}
	}
}

func TestRequestRecordFormBudgets(t *testing.T) {
	p := testRequestForm(t, 2)
	var r RequestFormReader
	var e RequestPair
	if err := r.Reset(p, 0, make([]byte, 4), make([]uint16, 4)); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := r.Next([]byte("a=ma%"), false, &e); err != nil || ok || n != 5 || r.Status() != Partial|Pending {
		t.Fatal(n, ok, err, r.Status())
	}
	tail := []byte("79day&b=June&c=July")
	n, ok, err := r.Next(tail, true, &e)
	if err != nil || !ok || e.Value.Status&Overflow == 0 {
		t.Fatal(n, ok, err, e)
	}
	if _, _, ok := e.Value.Text(p.wire); ok {
		t.Fatal("accepted a truncated projection")
	}
	tail = tail[n:]
	n, ok, err = r.Next(tail, true, &e)
	if err != nil || !ok || e.Value.Status != 0 {
		t.Fatal(n, ok, err, e)
	}
	if b, _, ok := e.Value.Text(p.wire); !ok || string(b) != "June" {
		t.Fatal(string(b), ok)
	}
	if _, ok, err := r.Next(tail[n:], true, &e); err != nil || ok || !r.Done() || r.Status()&Overflow == 0 {
		t.Fatal(ok, err, r.Status())
	}
}

func TestRequestRecordValueLayers(t *testing.T) {
	p := testRequestForm(t, 8)
	var data, out [64]byte
	var idx [64]uint16
	for _, tc := range []struct {
		raw, text string
		unicode   bool
	}{
		{"May+and%2BJune", "May and+June", false},
		{"May%20%u0041", "May A", true},
		{"%25u0041", "%u0041", false},
		{"%u00%341", "%u0041", false},
	} {
		v := p.Value([]byte(tc.raw), data[:], idx[:])
		b, ok := v.UnicodeASCII(out[:])
		if ok != tc.unicode {
			t.Fatal(tc, ok)
		}
		if !ok {
			b, _, ok = v.Text(p.wire)
		}
		if !ok || string(b) != tc.text {
			t.Fatal(tc, string(b), ok)
		}
	}
	v := p.Value([]byte("note%3Dhello"), data[:], idx[:])
	if !v.Identifier || v.Equal != 4 || !v.Changed() {
		t.Fatal(v)
	}
	n, ok := FoldRequestEntities([]byte("tea&AMP;milk&#65;&#x42;"), out[:])
	if !ok || string(out[:n]) != "tea&milkAB" {
		t.Fatal(n, ok, string(out[:n]))
	}
}
