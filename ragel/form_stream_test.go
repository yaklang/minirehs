package ragel

import (
	"bytes"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func testFormComponents(t testing.TB) FormComponents {
	t.Helper()
	const key, value Role = 41, 42
	p, err := CompileSchema(Schema{
		Words: []Word{
			{ID: 1, Text: "query", Match: WordExact, FoldASCII: true},
			{ID: 2, Text: "red fox", Match: WordContains},
			{ID: 3, Text: "book", Match: WordBoundary},
		},
		Grammar: Grammar{
			Rules: []Production{
				{ID: 1, Test: AllOf(InRole(key), HasWord(1)), Export: true},
				When(2, AllOf(InRole(value), DecodedWord(2))),
			},
			Triggers: []Trigger{{AllOf(InRole(value), Prior(1)), ProjectForm | ProjectGroups}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return FormComponents{Plan: p, Key: key, Value: value}
}

type formOutput struct {
	events []FormEvent
	detail []GrammarEvent
	stats  GrammarStats
}

func runForm(t testing.TB, p *FormPlan, x FormComponents, base int, chunks ...[]byte) formOutput {
	t.Helper()
	var r FormReader
	var out formOutput
	if err := r.Reset(p, base, x, func(e GrammarEvent) { out.detail = append(out.detail, e) }); err != nil {
		t.Fatal(err)
	}
	for i, b := range chunks {
		for {
			var e FormEvent
			used, ok, err := r.Next(b, i == len(chunks)-1, &e)
			if err != nil || used < 0 || used > len(b) || !ok && used != len(b) || used == 0 && len(b) != 0 {
				t.Fatalf("consumed %d/%d ok=%v err=%v", used, len(b), ok, err)
			}
			b = b[used:]
			if ok {
				out.events = append(out.events, e)
			}
			if len(b) == 0 {
				break
			}
		}
	}
	if r.Status()&(Partial|Pending) != 0 {
		t.Fatalf("open state %v", r.Status())
	}
	out.stats = r.Stats()
	return out
}

func TestFormKeyScopeAndDerivedSpans(t *testing.T) {
	p, x := newFormProjection(t), testFormComponents(t)
	raw := []byte("Query=book%28red+f%6fx%29&later=red+fox&query=red%20fox%26&query=%&query=&end&")
	full := runForm(t, p, x, 100, raw)
	if len(full.events) != 6 || full.stats.Fields != 11 || full.stats.RawBytes != len(raw)-6-5 {
		t.Fatalf("framing %d %+v", len(full.events), full.stats)
	}
	for _, i := range []int{0, 2} {
		v := &full.events[i].Value
		if b, k := v.Get(2); !b || !k || v.Derived.View != FormView {
			t.Fatalf("value %d %+v", i, v)
		}
	}
	if _, known := full.events[1].Value.Get(2); known || full.events[1].Value.Active != 0 {
		t.Fatal("prior crossed pair boundary")
	}
	if full.events[3].Status&(Invalid|Recovered) != (Invalid|Recovered) || full.events[4].Status != 0 || full.events[4].Value.Role != x.Value || full.events[5].Value.Role != 0 {
		t.Fatal("invalid escape, empty, bare")
	}
	var found, call bool
	for _, e := range full.detail {
		if e.Word == 2 && e.View == FormView && !found {
			found = string(raw[e.RawStart-100:e.RawEnd-100]) == "red+f%6fx"
		}
		if e.Kind == GrammarCall && e.View == FormView {
			call = true
		}
	}
	if !found || !call {
		t.Fatalf("source mapping or call %+v", full.detail)
	}
	for split := 0; split <= len(raw); split++ {
		got := runForm(t, p, x, 100, raw[:split], nil, raw[split:])
		if !reflect.DeepEqual(got, full) {
			t.Fatalf("split %d %+v want %+v", split, got, full)
		}
	}
}

func TestFormReaderBudgetAndOffset(t *testing.T) {
	p := newFormProjection(t)
	grammar := testGrammar(t, Schema{Grammar: Grammar{Triggers: []Trigger{{InRole(2), ProjectForm}}}, Limits: GrammarLimits{DerivedBytes: 2}})
	tiny := runForm(t, p, FormComponents{Plan: grammar, Key: 1, Value: 2}, 0, []byte("a=xy&b=zzz&c=more"))
	if len(tiny.events) != 3 || tiny.events[0].Status != 0 || tiny.events[1].Status&Overflow == 0 || tiny.events[2].Value.Raw.Bytes != 4 || tiny.stats.DerivedBytes != 2 {
		t.Fatalf("budget %+v", tiny)
	}
	var r FormReader
	var e FormEvent
	if r.Reset(nil, 0, FormComponents{}, nil) == nil || r.Reset(p, -1, FormComponents{}, nil) == nil {
		t.Fatal("accepted invalid lifecycle")
	}
	if err := r.Reset(p, int(^uint(0)>>1)-1, FormComponents{}, nil); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := r.Next([]byte("ab"), true, &e); n != 0 || ok || err == nil {
		t.Fatal("offset overflow")
	}
	if n, ok, err := r.Next([]byte("a"), true, &e); n != 1 || !ok || err != nil || e.End != int(^uint(0)>>1) {
		t.Fatal("overflow modified state")
	}
	if _, _, err := r.Next([]byte("a"), true, &e); err == nil {
		t.Fatal("read after final")
	}
}

func checkFormProjection(t testing.TB, p *FormPlan, raw []byte, split int) {
	t.Helper()
	q := p.Read(raw)
	parts := runForm(t, p, FormComponents{}, 0, raw[:split], nil, raw[split:])
	var item FormPair
	var idx FormIndex
	var n int
	for q.Next(&item, &idx) {
		if n >= len(parts.events) {
			t.Fatal("missing pair")
		}
		event := parts.events[n]
		n++
		if event.FormPair != item || event.FormDetails != q.Details() || event.Projected {
			t.Fatalf("cut %d event=%+v cursor=%+v %+v", split, event, item, q.Details())
		}
		pair := raw[item.Start:item.End]
		key, v, ok := bytes.Cut(pair, []byte("="))
		label := key
		if !p.literalPlus {
			label = bytes.ReplaceAll(key, []byte("+"), []byte(" "))
		}
		want := FormDetails{KeyPlus: bytes.IndexByte(key, '+') >= 0, ValuePlus: bytes.IndexByte(v, '+') >= 0, PaddingOnly: ok && (len(v) == 0 || string(v) == "="), Introduced: len(key) > 0 && key[0] == '?'}
		if q.Details() != want || item.Name != p.names.Inspect(label) || (item.Equal >= 0) != ok || item.Plus != (want.KeyPlus || want.ValuePlus) {
			t.Fatalf("projection %q got %+v want %+v", pair, q.Details(), want)
		}
		var wantDepth uint8
		object := false
		if p.objects != nil && len(v) > 0 {
			length, _, depth := p.objects.fieldEnd(v, '&')
			object = length >= 0
			wantDepth = depth
		}
		if item.AssignmentDepth != wantDepth || item.Observed != (ok && !object) {
			t.Fatalf("object %q %+v want %d", v, item, wantDepth)
		}
		dst := make([]byte, len(pair))
		for _, off := range []int{item.Start, max(item.Start, item.Equal+1), max(item.Start, item.End-2)} {
			changed, success := q.Copy(dst, off, item.End)
			spelling := raw[off:item.End]
			expected := spelling
			if !p.literalPlus {
				expected = bytes.ReplaceAll(spelling, []byte("+"), []byte(" "))
			}
			if !success || changed == bytes.Equal(expected, spelling) || !bytes.Equal(expected, dst[:len(spelling)]) {
				t.Fatalf("copy %q got %q", spelling, dst[:len(spelling)])
			}
		}
	}
	if n != len(parts.events) {
		t.Fatal("extra pair")
	}
}

func TestFormRandomChunkAndQuerySemantics(t *testing.T) {
	p := newFormProjection(t)
	spec := FormSpec{Names: p.names, Objects: p.objects, Root: '/', MaxDepth: 3, MaxPartBytes: 6}
	spec.ValueFlags['+'] = 32
	q, err := CompileQueryPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	if uint16(q.value['+']) != 32 || uint16(p.value['+']) != 1 {
		t.Fatal("plus semantics")
	}
	if _, err := CompileQueryPlan(FormSpec{Root: '&'}); err == nil {
		t.Fatal("accepted delimiter as root")
	}
	if !p.names.WholeFirst(p.names.Inspect([]byte("TeSt")), 0, 4) || p.names.WholeFirst(p.names.Inspect([]byte("aTEST")), 0, 5) || p.names.WholeFirst(NameFacts{}, -1, 0) {
		t.Fatal("name bounds")
	}
	rng := rand.New(rand.NewSource(2026))
	alphabet := "xTat-eS+[]1&=%23b7+?/#"
	for k := 0; k < 4800; k++ {
		buf := make([]byte, rng.Intn(132))
		for i := range buf {
			buf[i] = alphabet[rng.Intn(len(alphabet))]
		}
		if k%3 == 0 {
			buf = append([]byte("?x="+"%7b%22tag="), buf...)
		}
		if k%5 == 0 {
			buf = append([]byte("ab[2][4]=%257b%2522tag%253d"), buf...)
		}
		split := rng.Intn(len(buf) + 1)
		checkFormProjection(t, p, buf, split)
		checkFormProjection(t, q, buf, split)
	}
}

func FuzzFormChunkProjection(f *testing.F) {
	p := newFormProjection(f)
	for _, s := range []string{"", "a=x+b&x=y&", "k=%257b%2522x%253d", strings.Repeat("+", 21) + "==&b=%7b%22tag+="} {
		f.Add([]byte(s), uint16(7))
	}
	f.Fuzz(func(t *testing.T, b []byte, cut uint16) {
		if len(b) > 4096 {
			t.Skip()
		}
		checkFormProjection(t, p, b, int(cut)%(len(b)+1))
	})
}

func TestFormAssignmentObjectCuts(t *testing.T) {
	base := newFormProjection(t)
	spec := FormSpec{Names: base.names, Objects: base.objects, Root: '%'}
	spec.ValueFlags['%'], spec.ValueFlags[' '], spec.ValueFlags['+'] = 1, 2, 4
	var padding [256]bool
	padding[' '], padding['\t'] = true, true
	a := tripleAssignments(t).WithKeyMap(asciiLowerLUT)
	lex := testFormComponents(t)
	for _, compile := range []func(FormSpec) (*FormPlan, error){CompileFormPlan, CompileQueryPlan} {
		p, err := compile(spec)
		if err != nil {
			t.Fatal(err)
		}
		p, err = p.WithAssignments(a).WithAssignmentPadding(padding)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{
			"  CoLoR=%7B%22tag%3D%2B+%2&?TeSt+%2=%2b12345678&bare%2 \t",
			"Type=%257b%2522tag%253D%2b%2 \t",
			"a=%&b=%7b%2&c=+12345678%2B&d=abcdefg+%2b+12345678&=&&color=",
		} {
			raw := []byte(s)
			for cut := 0; cut <= len(raw); cut++ {
				// A component lexer forces ordered transitions for both fields.
				var fast, ordered FormReader
				if err := fast.Reset(p, 13, FormComponents{}, nil); err != nil {
					t.Fatal(err)
				}
				if err := ordered.Reset(p, 13, lex, nil); err != nil {
					t.Fatal(err)
				}
				for j, part := range [][]byte{raw[:cut], raw[cut:]} {
					for {
						var got, want FormEvent
						n, ok, err := fast.Next(part, j == 1, &got)
						m, more, refErr := ordered.Next(part, j == 1, &want)
						if err != nil || refErr != nil || n != m || ok != more || got.FormPair != want.FormPair ||
							got.FormDetails != want.FormDetails || fast.Assignment() != ordered.Assignment() ||
							fast.AssignmentEdges() != ordered.AssignmentEdges() {
							t.Fatalf("%q cut %d part %d: %+v/%+v want %+v/%+v", s, cut, j,
								got.FormPair, fast.Assignment(), want.FormPair, ordered.Assignment())
						}
						if n == len(part) {
							break
						}
						if n <= 0 {
							t.Fatal("reader stalled")
						}
						part = part[n:]
					}
				}
			}
		}
	}
}

func TestFormReaderNoAlloc(t *testing.T) {
	p := newFormProjection(t)
	data := []byte("query=book%28red+fox%29&x=y&v[a]=ab+c")
	x := testFormComponents(t)
	var r FormReader
	var e FormEvent
	if n := testing.AllocsPerRun(500, func() {
		if err := r.Reset(p, 100, x, nil); err != nil {
			panic(err)
		}
		for b := data; len(b) > 0; {
			n, ok, err := r.Next(b, true, &e)
			if !ok || err != nil {
				panic("read")
			}
			b = b[n:]
		}
	}); n != 0 {
		t.Fatalf("allocations %g", n)
	}
}

func TestCompiledObjectContinuation(t *testing.T) {
	rng := rand.New(rand.NewSource(417))
	for _, limit := range []int{1, 6, 9, 11, 21, 128} {
		for _, veto := range []string{"", "7", "%", "\"", "{", "=", "("} {
			p, err := CompileEncodedObjectPlan(EncodedObjectSpec{Prefix: "tag", Limit: limit, SingleVeto: veto, RepeatedVeto: veto})
			if err != nil {
				t.Fatal(err)
			}
			for _, prefix := range []string{"%7B%22", "%257b%2522"} {
				for j := 0; j < 160; j++ {
					const alphabet = "1x%32d5D+TAg&;\" "
					buf := []byte(prefix + []string{"tag=", "item", "%22tagExtra%3d", "item%253d", ""}[j%5])
					for n := rng.Intn(40); n > 0; n-- {
						buf = append(buf, alphabet[rng.Intn(len(alphabet))])
					}
					for _, sep := range []byte{'&', ';'} {
						repeated := len(prefix) == 10
						end, plus, hint := p.Scan(buf, sep, repeated)
						n, more, depth := p.fieldEnd(buf, sep)
						if end != n || more != plus || hint != (depth != 0) || depth != 0 && repeated != (depth == 2) {
							t.Fatalf("limit %d veto %q input %q compact=%d,%v,%d reference=%d,%v,%v", limit, veto, buf, n, more, depth, end, plus, hint)
						}
					}
				}
			}
		}
	}
}

func TestSplitFormIndexAndSpelling(t *testing.T) {
	p := newFormProjection(t)
	raw := []byte("a-b[2][field][]=x&invalid[0a]=ok&?k[x]=foo&abc[][7]=z")
	var r FormReader
	if err := r.Reset(p, 73, FormComponents{}, nil); err != nil {
		t.Fatal(err)
	}
	c := p.Read(raw)
	var f FormPair
	var idx FormIndex
	var out FormEvent
	for i := range raw {
		n, ok, err := r.Next(raw[i:i+1], i+1 == len(raw), &out)
		if err != nil || n != 1 {
			t.Fatal("progress")
		}
		if !ok {
			continue
		}
		if !c.Next(&f, &idx) {
			t.Fatal("extra event")
		}
		seen := r.Index()
		if idx.Invalid != seen.Invalid || idx.Depth != seen.Depth || idx.Bytes != seen.Bytes || idx.Joins != seen.Joins || !reflect.DeepEqual(seen.Parts[:seen.Depth], idx.Parts[:idx.Depth]) || out.Start != f.Start+73 || out.End != f.End+73 {
			t.Fatalf("index %d %+v vs %+v", i, *seen, idx)
		}
	}
	if c.Next(&f, nil) {
		t.Fatal("missing pair")
	}
}

func BenchmarkFormPlanContinuation(b *testing.B) {
	p := newFormProjection(b)
	for _, tc := range []struct{ name, query string }{
		{"small", "name=red+shirt&qty=1&color=blue&section=front&page=4"},
		{"long", "msg=" + strings.Repeat("ordinary", 128)},
		{"plus", "text=" + strings.Repeat("blue+sky+", 96)},
		{"object", "a=%7b%22tag=one&b=%257b%2522tag%253dtwo"},
	} {
		raw := []byte(tc.query)
		b.Run(tc.name, func(b *testing.B) {
			buf := make([]byte, len(raw))
			var idx FormIndex
			var e FormPair
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				c := p.Read(raw)
				for c.Next(&e, &idx) {
					if e.Plus {
						c.Copy(buf, e.Equal+1, e.End)
					}
				}
			}
		})
	}
	b.Run("keyTriggered", func(b *testing.B) {
		raw := []byte("page=3&query=book%28red+fox%29&x=y")
		x := testFormComponents(b)
		var reader FormReader
		var e FormEvent
		b.SetBytes(int64(len(raw)))
		b.ReportAllocs()
		b.ResetTimer()
		for n := 0; n < b.N; n++ {
			if err := reader.Reset(p, 0, x, nil); err != nil {
				b.Fatal(err)
			}
			for buf := raw; len(buf) > 0; {
				k, ok, err := reader.Next(buf, true, &e)
				if err != nil || !ok {
					b.Fatal("failed to consume a pair")
				}
				buf = buf[k:]
			}
		}
	})
}
