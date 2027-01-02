package ragel

import (
	"encoding/json"
	"strings"
	"testing"
)

func recordExample() RecordSpec {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const ident = letters + "0123456789_-"
	const chars = ident + ".:/ "
	s := RecordSpec{
		KeyInitial: letters, KeyBytes: ident, MemberBytes: chars, ElementBytes: chars,
		RootInfix: ";", KeyNames: []string{"owner"}, KeyParts: []string{"hold"},
		Spaces: true, NestedArrays: true, Signed: true, EmptyRoot: true, RootArray: true, RootScalars: true,
		MaxBytes: 4096, KeyLimit: 48, ObjectDepth: 5, ArrayObjectDepth: 3,
		IntegerDigits: 16, MemberFraction: 10, ElementFraction: 8, MaxKeys: 64, MaxElements: 32, MaxObjectIndex: 16,
		StringPrefixes: []LiteralBit{{Text: "cat", Bit: 0}, {Text: "catalog", Bit: 1}},
	}
	s.Tags['/'] = 1
	s.Tags['.'] = 2
	return s
}

func matchRecord(p *RecordPlan, b []byte) bool {
	r := p.Read(b)
	var v RecordString
	for r.Next(&v) {
	}
	return r.Accepted()
}

func TestRecordShape(t *testing.T) {
	spec := recordExample()
	p, err := CompileRecordPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.KeyNames[0] = "changed"
	for _, s := range []string{
		"{}", "[]", `{"a":0}`, `{"A":{"a":-1.5,"b":[-0.125,"x",null,true,false]},"b":[],"c":{}}`,
		`[{"a":1},{"a":2},-1.2,"x;4"]`, `{"myowner":true,"own":false}`,
		`{"ab":[{"cd":1},{"cd":2}],"cd":"string"}`,
	} {
		if !matchRecord(p, []byte(s)) {
			t.Errorf("unexpected refusal %s", s)
		}
	}
	for _, s := range []string{
		"", `{"A":1,"a":2}`, `{"a":1,"b":{"a":2},"A":3}`, `{"OWNER":0}`, `{"WithHoLd":0}`,
		`{"1a":true}`, `{"a":null0}`, `{"a":"unfinished}`, `{"a":"\t"}`, `["x;;y"]`, `{"a":["x;4"]}`,
		`[[]]`, `{"a":[1,]}`, `{"a":01}`, `{"a":-.2}`, `{"a":0.}`, `[0.123456789]`, `["value" true]`,
		`{"a":"x","b":}`, `{"a":"x"}{}`, `{"a":"x","b":tru}`, `{"a":["x"]x}`,
		strings.Repeat(`{"a":[`, 17) + "0" + strings.Repeat(`]}`, 17),
		"[" + strings.Repeat("0,", 32) + "1]",
	} {
		if matchRecord(p, []byte(s)) {
			t.Errorf("unsupported shape accepted %s", s)
		}
	}
}

func TestRecordReaderFacts(t *testing.T) {
	p, err := CompileRecordPlan(recordExample())
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(`{"labels":["Catalog//././","Bobcat////",""]}`)
	r := p.Read(data)
	var s RecordString
	if !r.Next(&s) || s.Start != 12 || string(data[s.Start:s.End]) != "Catalog//././" || s.Prefixes != 3 || s.Tags != 3 ||
		s.Repeated != 1 || s.RepeatedAgain != 0 || !s.Element || s.Mask[1]&(1<<('C'-64)) == 0 || r.Accepted() {
		t.Fatalf("first: %+v", s)
	}
	if !r.Next(&s) || s.Prefixes != 0 || s.RepeatedAgain != 1 || s.Tags != 1 {
		t.Fatalf("second: %+v", s)
	}
	if !r.Next(&s) || s.Start != s.End || s.Tags != 0 || s.Mask != [4]uint64{} || r.Accepted() {
		t.Fatalf("third: %+v", s)
	}
	if r.Next(&s) || !r.Accepted() || r.Next(&s) {
		t.Fatal("missing terminal result")
	}
	r = p.Read([]byte(`{"k":["catalog"],"k":0}`))
	if !r.Next(&s) || r.Accepted() || r.Next(&s) || r.Accepted() {
		t.Fatal("incomplete evidence escaped")
	}
	if n := testing.AllocsPerRun(100, func() {
		if !matchRecord(p, data) {
			panic("match")
		}
	}); n != 0 {
		t.Fatal(n)
	}
}

func TestRecordCompileBounds(t *testing.T) {
	for i, mut := range []func(*RecordSpec){
		func(s *RecordSpec) { s.KeyInitial += "!" }, func(s *RecordSpec) { s.MaxKeys = 65 },
		func(s *RecordSpec) { s.KeyParts = []string{""} }, func(s *RecordSpec) { s.KeyNames = []string{"a\x00"} },
		func(s *RecordSpec) { s.StringPrefixes[0].Bit = 64 }, func(s *RecordSpec) { s.ElementBytes += "\\" },
		func(s *RecordSpec) { s.ObjectDepth = 32 }, func(s *RecordSpec) { s.MaxBytes = 65536 },
	} {
		s := recordExample()
		mut(&s)
		if _, err := CompileRecordPlan(s); err == nil {
			t.Errorf("invalid spec %d", i)
		}
	}
}

func FuzzRecordPlan(f *testing.F) {
	p, err := CompileRecordPlan(recordExample())
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{`{"a":1}`, `["a",4]`, `{"a":[{"b":"z"}]}`, "[", `{"x":"y","B":0}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r := p.Read(b)
		var s RecordString
		offset := 0
		for r.Next(&s) {
			if s.Start <= offset || s.End < s.Start || s.End >= len(b) || b[s.Start-1] != '"' || b[s.End] != '"' {
				t.Fatal("invalid span")
			}
			offset = s.End
		}
		if r.Accepted() && !json.Valid(b) {
			t.Fatal("accepted malformed JSON")
		}
	})
}

func BenchmarkRecordPlan(b *testing.B) {
	p, err := CompileRecordPlan(recordExample())
	if err != nil {
		b.Fatal(err)
	}
	data := []byte(`{"a":[{"b":"hello","c":0},{"b":"second"}],"d":"catalog/001","e":["x","ABC",true,false]}`)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !matchRecord(p, data) {
			b.Fatal("lost match")
		}
	}
}

func TestRecordRootShapeAndDialects(t *testing.T) {
	s := recordExample()
	s.AllowArrayTrailingComma = true
	s.AllowPaddedNestedIntegers = true
	p, err := CompileRecordPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		data             string
		accepted, scalar bool
	}{
		{`[{"key":[01,]}]`, true, false},
		{`[{"key":1},2]`, true, true},
		{`{"key":[2]}`, true, false},
		{`[01]`, false, false},
		{`[0,]`, true, true},
		{`[{"key":1,}]`, false, false},
	} {
		r := p.Read([]byte(tc.data))
		var v RecordString
		for r.Next(&v) {
		}
		if r.Accepted() != tc.accepted || r.Accepted() && r.HasRootScalar() != tc.scalar {
			t.Errorf("wrong root for %s", tc.data)
		}
	}
}

func TestRecordProfiles(t *testing.T) {
	base := recordExample()
	alt := RecordProfile{KeyInitial: base.KeyInitial + "_", KeyBytes: base.KeyBytes + ".", KeyNames: []string{"visible"}, KeyParts: []string{"lock"}, RootInfix: "+"}
	third := RecordProfile{KeyInitial: "az", KeyBytes: "az", KeyParts: []string{"zz"}}
	p, err := CompileRecordProfiles(base, alt, third)
	if err != nil {
		t.Fatal(err)
	}
	check := func(src string, want uint64) {
		t.Helper()
		r := p.Read([]byte(src))
		var v RecordString
		for r.Next(&v) {
			if r.AcceptedProfiles() != 0 {
				t.Fatal("early profile result")
			}
		}
		if got := r.AcceptedProfiles(); got != want || r.Accepted() != (want != 0) {
			t.Fatalf("%q got %b want %b", src, got, want)
		}
	}
	check("{}", 7)
	check("{\"a\":1}", 7)
	check("{\"zz\":1}", 3)
	check("{\"ownER\":1}", 2)
	check("{\"OWNER1\":1}", 3)
	check("{\"other\":{\"visiBle\":1}}", 1)
	check("{\"_a.z\":1}", 2)
	check("{\"abc.LOck\":1}", 0)
	check("{\"a.HoLD\":1}", 2)
	check("{\"a\":{\"az\":1},\"a\":2}", 0)
	check("{\"a\":1,}", 0)
	check("[\"a;b\"]", 1)
	check("[\"a+b\"]", 2)
	check("{\"a\":1,\"owner\":\"x\",\"visible\":2}", 0)
	if _, err := CompileRecordProfiles(base, RecordProfile{KeyInitial: "a", KeyBytes: "b"}); err == nil {
		t.Fatal("invalid alternative accepted")
	}
	if _, err := CompileRecordProfiles(base, make([]RecordProfile, 64)...); err == nil {
		t.Fatal("excessive profile count")
	}
	v := make([]RecordProfile, 63)
	for i := range v {
		v[i] = alt
	}
	p, err = CompileRecordProfiles(base, v...)
	if err != nil {
		t.Fatal(err)
	}
	check("{\"_a\":1}", ^uint64(1))
	check("{\"a\":1}", ^uint64(0))
}
