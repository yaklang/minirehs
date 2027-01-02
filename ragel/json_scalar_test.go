package ragel

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func scalarPlan(t testing.TB) *JSONScalarPlan {
	t.Helper()
	p, err := CompileJSONScalars(JSONScalarSpec{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestJSONScalarNumbers(t *testing.T) {
	p := scalarPlan(t)
	for _, x := range []struct {
		data      string
		end       int
		c         uint64
		e         int16
		neg, real bool
		status    GrammarStatus
	}{
		{"0]", 1, 0, 0, false, false, 0},
		{"-0", 2, 0, 0, true, false, 0},
		{"010", 1, 0, 0, false, false, 0},
		{"-12.34e+2/", 9, 1234, 0, true, true, 0},
		{"0.0500E-2", 9, 500, -6, false, true, 0},
		{"18446744073709551615", 20, math.MaxUint64, 0, false, false, 0},
		{"18446744073709551616", 20, 0, 0, false, false, Overflow},
		{"0.1234567890123", 15, 0, 0, false, true, Overflow},
		{"1e-9999", 7, 1, -9999, false, true, 0},
		{"1e10000", 7, 0, 0, false, true, Overflow},
		{"1.e+2]", 5, 1, 2, false, true, Invalid},
		{"1e- ", 3, 1, 0, false, true, Invalid},
		{"-", 1, 0, 0, true, false, Invalid},
		{"-.1", 1, 0, 0, true, false, Invalid},
	} {
		got := p.Scalar([]byte(x.data))
		if got.Status != x.status || got.End != x.end || got.Kind != JSONNumber || got.Negative != x.neg || got.Real != x.real ||
			x.status&Overflow == 0 && (got.Coefficient != x.c || got.Power != x.e) {
			t.Errorf("%s got %+v", x.data, got)
		}
	}
	for _, x := range []struct {
		s     string
		k     JSONScalarKind
		end   int
		valid bool
	}{
		{"true[", JSONTrue, 4, true}, {"falsehood", JSONFalse, 5, true}, {"null ", JSONNull, 4, true},
		{"fa]", JSONFalse, 2, false}, {"nullx", JSONNull, 4, true}, {"false", JSONFalse, 5, true},
		{"tru", JSONTrue, 3, false}, {"tr y,ok", JSONTrue, 4, false},
	} {
		got := p.Scalar([]byte(x.s))
		if got.Kind != x.k || got.End != x.end || (got.Status == 0) != x.valid {
			t.Errorf("%s got %+v", x.s, got)
		}
	}
	for _, bad := range []JSONScalarSpec{{-1, 2}, {1, -1}, {32767, 1}, {999999999, 1}} {
		if _, e := CompileJSONScalars(bad); e == nil {
			t.Fatal("invalid decimal limit")
		}
	}
}

func checkJSONScalar(t testing.TB, p *JSONScalarPlan, b []byte, cut int) {
	t.Helper()
	want := p.Scalar(b)
	if want.End < 0 || want.End > len(b) {
		t.Fatal("span")
	}
	if want.Status&Invalid == 0 && !json.Valid(b[:want.End]) {
		t.Fatalf("unexpected validity %q %+v", b, want)
	}
	const base = 37
	want.Start, want.End = base, want.End+base
	var r JSONScalarReader
	if err := r.Reset(p, base); err != nil {
		t.Fatal(err)
	}
	var got JSONScalar
	n, ok, err := r.Next(b[:cut], false, &got)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		if n != cut || r.Status()&Partial == 0 {
			t.Fatalf("unfinished %q %d %+v", b, cut, r)
		}
		m, done, err := r.Next(b[cut:], true, &got)
		if err != nil || !done {
			t.Fatal("failed final")
		}
		n += m
	}
	if n != want.End-base || got != want || r.Status() != want.Status {
		t.Fatalf("cut=%d got %+v/%d want %+v", cut, got, n, want)
	}
}

func TestJSONScalarChunking(t *testing.T) {
	p := scalarPlan(t)
	for _, s := range []string{"", "1", "-0.03e-5]", "0.2E+12,rest", "02", "1.", "-.", "1e-", "true", "fals,more", "null]", "nullish", "x", strings.Repeat("9", 257) + "e-1"} {
		for i := 0; i <= len(s); i++ {
			checkJSONScalar(t, p, []byte(s), i)
		}
	}
	raw := []byte("-1.00094E-2}")
	if n := testing.AllocsPerRun(500, func() {
		if p.Scalar(raw).Power != -7 {
			panic("decimal power")
		}
	}); n != 0 {
		t.Fatalf("allocations %g", n)
	}
}

func FuzzJSONScalarChunking(f *testing.F) {
	p := scalarPlan(f)
	for _, s := range []string{"-1.03e+5,", "false", "00", "t", "-", "1e-", "0.0000000000003"} {
		f.Add([]byte(s), uint16(2))
	}
	f.Fuzz(func(t *testing.T, b []byte, cut uint16) {
		if len(b) > 4096 {
			t.Skip()
		}
		checkJSONScalar(t, p, b, int(cut)%(len(b)+1))
	})
}
