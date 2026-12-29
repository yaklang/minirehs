package ragel

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

func testMIMEPlan(t *testing.T, n int) *MIMEPlan {
	t.Helper()
	names, err := CompileNamePlan(NameSpec{Contains: []string{"red"}, Exact: []string{"Blue"}, Special: "?"})
	if err != nil {
		t.Fatal(err)
	}
	s := MIMESpec{Syntax: fixtureQualified(),
		Keys:     []MIMEKey{{Name: "name", Role: 1, ValueName: names, Unique: true}, {Name: "boundary", Role: 2, CommaList: true, Unique: true}, {Name: "file*0*", Role: 3, Class: 17}},
		Essences: []string{"multipart/mixed", "form-data"}, MaxParams: n, SingleQuotes: true, DoubledQuotes: true,
	}
	s.ValueTags['%'] = 2
	p, err := CompileMIMEPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	s.Keys[0].Role = 42
	s.Essences[0] = "changed"
	return p
}

func collectParams(t *testing.T, p *MIMEPlan, chunks ...string) ([]MIMEParameter, MIMEFacts) {
	t.Helper()
	const offset = 27
	var r MIMEReader
	if err := r.Reset(p, offset); err != nil {
		t.Fatal(err)
	}
	var fields []MIMEParameter
	whole := strings.Join(chunks, "")
	for i, s := range chunks {
		b := []byte(s)
		for {
			var e MIMEParameter
			n, ok, err := r.Next(b, i == len(chunks)-1, &e)
			if err != nil || n == 0 && len(b) != 0 {
				t.Fatal(s, n, err)
			}
			if ok {
				if e.Start < offset || e.End > len(whole)+offset || e.NameStart < e.Start || e.NameEnd > e.Equal || e.Equal >= e.ValueStart || e.ValueStart > e.ValueEnd || e.ValueEnd > e.End {
					t.Fatal("span", e)
				}
				if e.Role == 1 {
					raw := whole[e.ValueStart-offset : e.ValueEnd-offset]
					if want := p.entries[e.ID].ValueName.Inspect([]byte(raw)); e.Name != want {
						t.Fatalf("name %q got %+v want %+v", raw, e.Name, want)
					}
				}
				fields = append(fields, e)
			}
			b = b[n:]
			if len(b) == 0 {
				break
			}
		}
	}
	if !r.Done() || r.Facts().End != offset+len(whole) {
		t.Fatal("lifecycle", r.Facts())
	}
	return fields, r.Facts()
}

func TestMIMEParamSplits(t *testing.T) {
	p := testMIMEPlan(t, 0)
	const wire = "  Multipart/MIXED \t; NaMe = \"red; %\\\"bird\" ; boundary=CaseZ; file*0*=blue"
	for _, s := range []string{wire, "", "plain", "form-data; name=Blue \t", "form-data; name='two;parts'; note=ok", "text;name=\"\"; name=b", "type;name=\"\"red\"\"; boundary=AbC, mixed", "type; name=   ", "note;name=\"tail\\", "a;bad;no=1;name=Blue", "type; name=b;", "type; ; ;x=y;", "type;" + strings.Repeat("x", 65) + "=red;name=Blue"} {
		want, f := collectParams(t, p, s)
		check := func(parts ...string) {
			got, status := collectParams(t, p, parts...)
			if !reflect.DeepEqual(want, got) || status != f {
				t.Fatalf("%q got %+v %+v want %+v %+v", parts, got, status, want, f)
			}
		}
		for i := 0; i <= len(s); i++ {
			check(s[:i], "", s[i:])
		}
		check(append(strings.Split(s, ""), "")...)
	}
	got, f := collectParams(t, p, wire)
	if len(got) != 3 || f.Status != 0 || f.EssenceID != 1 || f.Assignments != 3 || !got[0].Escaped || got[0].Role != 1 || !got[0].Name.Contains || got[0].ValueTags != 2 || got[2].Class != 17 {
		t.Fatal(got, f)
	}
	if x := wire[got[1].ValueStart-27 : got[1].ValueEnd-27]; x != "CaseZ" {
		t.Fatal(x)
	}
}

func TestMIMEParamRecoveryAndBudget(t *testing.T) {
	p := testMIMEPlan(t, 2)
	got, f := collectParams(t, p, "form-data; name=\"\";name=Blue;name=third")
	if len(got) != 2 || got[0].ValueEnd != got[0].ValueStart || !got[1].Duplicate || !got[1].Name.Exact || f.Status != Invalid|Recovered|Overflow || f.Assignments != 3 {
		t.Fatal(got, f)
	}
	const s = "a;boundary=Ab \t, other;name=red"
	got, f = collectParams(t, p, s)
	if len(got) != 2 || f.Status != Invalid|Recovered || s[got[0].ValueStart-27:got[0].ValueEnd-27] != "Ab" {
		t.Fatal(got, f)
	}
	got, f = collectParams(t, p, "a;name=\"red; tail")
	if len(got) != 1 || f.Status != Partial|Invalid || got[0].Status != f.Status {
		t.Fatal(got, f)
	}
	for _, spec := range []MIMESpec{{}, {Keys: []MIMEKey{{Name: "a"}, {Name: "A"}}}, {Keys: []MIMEKey{{Name: "bad key"}}}, {Keys: []MIMEKey{{Name: "a"}}, MaxParams: -1}, {Keys: make([]MIMEKey, 65)}} {
		spec.Syntax = fixtureQualified()
		if _, err := CompileMIMEPlan(spec); err == nil {
			t.Fatal("accepted", spec)
		}
	}
	var r MIMEReader
	var e MIMEParameter
	if r.Reset(nil, 0) == nil || r.Reset(p, -1) == nil || r.Reset(p, math.MaxInt) != nil {
		t.Fatal("reset")
	}
	if n, _, err := r.Next([]byte("x"), true, &e); n != 0 || err == nil {
		t.Fatal("offset")
	}
	r.Reset(p, 3)
	r.Next([]byte("type; name=\"blue"), false, &e)
	if r.Status() != Partial|Pending {
		t.Fatal(r.Status())
	}
	r.Reset(p, 8)
	r.Next([]byte("type; name=Blue"), true, &e)
	if !e.Name.Exact || e.Duplicate || r.Status() != 0 {
		t.Fatal(e, r.Status())
	}
	if _, _, err := r.Next(nil, true, &e); err == nil {
		t.Fatal("reused")
	}
}

func TestMIMEParamTerminatorAndImportedQuotes(t *testing.T) {
	p := testMIMEPlan(t, 0)
	for _, tc := range []struct {
		wire, value string
		terms       int
		terminated  bool
	}{
		{"text; name=", "", 1, false},
		{"text; name= ;name=next", "", 2, true},
		{"text; name=\"\"a;b\"\"; file*0*=x", "\"a;b\"", 2, true},
		{"text; name=\"\"book; file*0*=next", "", 2, true},
		{"text; boundary=,B, C", ",B, C", 1, false},
	} {
		want, f := collectParams(t, p, tc.wire)
		if len(want) != tc.terms || want[0].Terminated != tc.terminated || tc.wire[want[0].ValueStart-27:want[0].ValueEnd-27] != tc.value {
			t.Fatal(tc, want)
		}
		for i := 0; i <= len(tc.wire); i++ {
			es, fs := collectParams(t, p, tc.wire[:i], tc.wire[i:])
			if !reflect.DeepEqual(want, es) || f != fs {
				t.Fatalf("cut %d %+v %+v", i, es, fs)
			}
		}
	}
}
