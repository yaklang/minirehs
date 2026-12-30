package ragel

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func buildTestFormPlans(t testing.TB) []*FormPlan {
	t.Helper()
	names, err := CompileNamePlan(NameSpec{
		Contains: []string{"select", "union", "admin"},
		Exact:    []string{"__proto__", "constructor"},
		Special:  " \t/%=<>'\"`${}();|\\",
	})
	if err != nil {
		t.Fatal(err)
	}
	objs, err := CompileEncodedObjectPlan(EncodedObjectSpec{
		Prefix:       "on",
		MinSingle:    10,
		MinRepeated:  16,
		Limit:        512,
		SingleVeto:   "<>",
		RepeatedVeto: "<>",
	})
	if err != nil {
		t.Fatal(err)
	}
	var valFlags [256]uint16
	for i := 0; i < 256; i++ {
		c := byte(i)
		switch {
		case c == '\'' || c == '"':
			valFlags[i] = 1 << 0
		case c == '<' || c == '>':
			valFlags[i] = 1 << 1
		case c == '%' || c == '\\':
			valFlags[i] = 1 << 2
		case c == ' ':
			valFlags[i] = 1 << 3
		case c == '/':
			valFlags[i] = 1 << 4
		case c == ';':
			valFlags[i] = 1 << 5
		}
	}
	base, err := CompileFormPlan(FormSpec{
		Names:        names,
		Objects:      objs,
		ValueFlags:   valFlags,
		Root:         '/',
		MaxDepth:     16,
		MaxPartBytes: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	query, err := CompileQueryPlan(FormSpec{
		Names:      names,
		ValueFlags: valFlags,
		Root:       '/',
	})
	if err != nil {
		t.Fatal(err)
	}

	var aspec AssignmentSpec
	aspec.Keys = []Word{
		{ID: 1, Text: "_method", Match: WordExact, Class: 1, FoldASCII: true},
		{ID: 2, Text: "role", Match: WordExact, Class: 2, FoldASCII: true},
		{ID: 3, Text: "admin", Match: WordExact, Class: 4, FoldASCII: true},
		{ID: 4, Text: "content-length", Match: WordExact, Class: 8, FoldASCII: true},
	}
	aspec.Tags['%'] = 1 << 0
	aspec.Tags['+'] = 1 << 1
	aspec.Tags[','] = 1 << 2
	aspec.Tags[';'] = 1 << 3
	aspec.Tags['='] = 1 << 4
	aspec.Tags[' '] = 1 << 5
	aspec.Tags['\r'] = 1 << 6
	aspec.Tags['\n'] = 1 << 6
	aspec.Fragments = []LiteralBit{
		{Bit: 0, Text: "%26"},
		{Bit: 1, Text: "%3d"},
		{Bit: 2, Text: "%2526"},
		{Bit: 8, Text: "%0"},
		{Bit: 8, Text: "%2"},
		{Bit: 8, Text: "%3"},
	}
	aspec.Followed = 1 << 8
	ap, err := CompileAssignments(aspec)
	if err != nil {
		t.Fatal(err)
	}
	var km [256]byte
	for i := range km {
		km[i] = asciiLowerLUT[i]
		if km[i] == '-' {
			km[i] = '_'
		}
	}
	var pad [256]bool
	pad[' '] = true
	pad['\t'] = true
	pad['\r'] = true
	pad['\n'] = true

	withAssign := base.WithAssignments(ap)
	withPadded, err := withAssign.WithAssignmentPadding(pad)
	if err != nil {
		t.Fatal(err)
	}
	withMapped := base.WithAssignments(ap.WithKeyMap(km))
	withMappedPadded, err := withMapped.WithAssignmentPadding(pad)
	if err != nil {
		t.Fatal(err)
	}
	return []*FormPlan{base, query, withAssign, withPadded, withMapped, withMappedPadded}
}

type capturedFormPair struct {
	pair        FormPair
	details     FormDetails
	assign      Assignment
	edges       AssignmentEdges
	hasIdx      bool
	idxBytes    uint16
	idxDepth    uint8
	idxJoins    uint8
	idxInvalid  bool
	idxParts    []FormPart
	copyChanged bool
	copyOut     []byte
}

func runFormGoRef(p *FormPlan, raw []byte, track bool) []capturedFormPair {
	// Use FormReader (which always uses pure Go formScan.read without native batching)
	// as the ground-truth reference, plus FormCursor.Copy verification on a separate scan.
	var r FormReader
	_ = r.Reset(p, 0, FormComponents{}, nil)
	var out []capturedFormPair
	pos := 0
	var ev FormEvent
	for {
		used, ok, err := r.Next(raw[pos:], true, &ev)
		if err != nil {
			panic(err)
		}
		pos += used
		if !ok {
			break
		}
		cp := capturedFormPair{
			pair:    ev.FormPair,
			details: ev.FormDetails,
			assign:  r.Assignment(),
			edges:   r.AssignmentEdges(),
		}
		if track {
			idx := r.Index()
			cp.hasIdx = true
			cp.idxBytes = idx.Bytes
			cp.idxDepth = idx.Depth
			cp.idxJoins = idx.Joins
			cp.idxInvalid = idx.Invalid
			if idx.Depth > 0 {
				cp.idxParts = append([]FormPart(nil), idx.Parts[:idx.Depth]...)
			}
		}
		out = append(out, cp)
	}
	return out
}

func runFormCursor(p *FormPlan, raw []byte, track bool) []capturedFormPair {
	var c FormCursor
	var buf FormBatchBuf
	c.UseBatchBuf(&buf)
	p.ReadInto(raw, &c)
	var out []capturedFormPair
	var f FormPair
	var idx FormIndex
	var idxPtr *FormIndex
	if track {
		idxPtr = &idx
	}
	dst := make([]byte, len(raw)+16)
	for c.Next(&f, idxPtr) {
		changed, ok := c.Copy(dst[:f.End-f.Start], f.Start, f.End)
		if !ok {
			panic("Copy failed")
		}
		// Verify Copy matches pure form '+' translation semantics.
		wantCopy := append([]byte(nil), raw[f.Start:f.End]...)
		wantChanged := false
		if !p.literalPlus {
			for j := range wantCopy {
				if wantCopy[j] == '+' {
					wantCopy[j] = ' '
					wantChanged = true
				}
			}
		}
		if changed != wantChanged || !bytes.Equal(dst[:f.End-f.Start], wantCopy) {
			panic(fmt.Sprintf("Copy mismatch on %q: got (%v,%q) want (%v,%q)",
				raw[f.Start:f.End], changed, dst[:f.End-f.Start], wantChanged, wantCopy))
		}
		cp := capturedFormPair{
			pair:        f,
			details:     c.Details(),
			assign:      c.Assignment(),
			edges:       c.AssignmentEdges(),
			copyChanged: changed,
			copyOut:     wantCopy,
		}
		if track {
			cp.hasIdx = true
			cp.idxBytes = idx.Bytes
			cp.idxDepth = idx.Depth
			cp.idxJoins = idx.Joins
			cp.idxInvalid = idx.Invalid
			if idx.Depth > 0 {
				cp.idxParts = append([]FormPart(nil), idx.Parts[:idx.Depth]...)
			}
		}
		out = append(out, cp)
	}
	return out
}

func TestFormFastParity(t *testing.T) {
	plans := buildTestFormPlans(t)

	var bigQuery strings.Builder
	for i := 0; i < 30; i++ {
		if i > 0 {
			bigQuery.WriteByte('&')
		}
		if i%5 == 0 {
			fmt.Fprintf(&bigQuery, "arr[%d][name]=val+%d%%26x", i, i)
		} else {
			fmt.Fprintf(&bigQuery, "param_%02d=value_%02d_0123456789abcdef", i, i)
		}
	}

	inputs := []string{
		"",
		"&",
		"&&",
		"a=1",
		"a=1&",
		"&a=1&b=2",
		"a=1&&b=2",
		"   ",
		"   &a=1",
		"  role=admin&user=bob  ",
		"  _method=DELETE&content-length=42  ",
		"   =   ",
		"a=1&   ",
		"foo%2   ",
		"a=b%2   ",
		"a=b%2&c=d",
		"?q=hello+world+more+pluses+here+1+2+3+4+5+6+7+8+9+10&k+1=v+1",
		"+lead=val&k+=v",
		"select=1&union=2&__proto__=x&constructor=y&x=a+b",
		"path=/api/v1/users&plain=abc&eq==&empty=&b64=QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
		"x[0]=a&x[1][foo]=b&x-y=c&x[0][1][2]=d&bad[=e&bad[]=f&x[01]=g&-lead=h&x--y=i",
		"obj=%7B%22onclick=1%22%7D&after=ok",
		"obj2=%257B%2522onclick%253d1%2522%257D&after2=ok",
		"pct=%26%3d%2526%20%0a%3c&long=" + strings.Repeat("abcdefghij0123456789", 10),
		bigQuery.String(),
	}

	for pi, p := range plans {
		for _, in := range inputs {
			raw := []byte(in)
			for _, track := range []bool{false, true} {
				ref := runFormGoRef(p, raw, track)
				got := runFormCursor(p, raw, track)
				if len(ref) != len(got) {
					t.Fatalf("plan=%d track=%v raw=%q: len mismatch ref=%d got=%d", pi, track, in, len(ref), len(got))
				}
				for i := range ref {
					r, g := ref[i], got[i]
					if r.pair != g.pair {
						t.Fatalf("plan=%d track=%v raw=%q pair[%d]:\n  ref=%+v\n  got=%+v", pi, track, in, i, r.pair, g.pair)
					}
					if r.details != g.details {
						t.Fatalf("plan=%d track=%v raw=%q details[%d]:\n  ref=%+v\n  got=%+v", pi, track, in, i, r.details, g.details)
					}
					if r.assign != g.assign {
						t.Fatalf("plan=%d track=%v raw=%q assign[%d]:\n  ref=%+v\n  got=%+v", pi, track, in, i, r.assign, g.assign)
					}
					if r.edges != g.edges {
						t.Fatalf("plan=%d track=%v raw=%q edges[%d]:\n  ref=%+v\n  got=%+v", pi, track, in, i, r.edges, g.edges)
					}
					if track {
						if r.idxBytes != g.idxBytes || r.idxDepth != g.idxDepth || r.idxJoins != g.idxJoins || r.idxInvalid != g.idxInvalid || len(r.idxParts) != len(g.idxParts) {
							t.Fatalf("plan=%d raw=%q idx[%d] mismatch:\n  ref=(%d,%d,%d,%v,%+v)\n  got=(%d,%d,%d,%v,%+v)",
								pi, in, i, r.idxBytes, r.idxDepth, r.idxJoins, r.idxInvalid, r.idxParts,
								g.idxBytes, g.idxDepth, g.idxJoins, g.idxInvalid, g.idxParts)
						}
						for j := range r.idxParts {
							if r.idxParts[j] != g.idxParts[j] {
								t.Fatalf("plan=%d raw=%q idx[%d].Parts[%d] mismatch: ref=%+v got=%+v", pi, in, i, j, r.idxParts[j], g.idxParts[j])
							}
						}
					}
				}
			}
		}
	}
}

func BenchmarkFormCursorDrain(b *testing.B) {
	plans := buildTestFormPlans(b)
	paddedAssign := plans[3] // matches screenAssignmentFields!
	cases := []struct {
		name string
		raw  []byte
	}{
		{"Small_16B", []byte("id=42&mode=view")},
		{"Medium_180B", []byte("page=1&limit=50&sort=created_at&order=desc&category=electronics&filter=in_stock&locale=en_US&session=deadbeefcafebabe0123456789abcdef&utm_source=newsletter&utm_medium=email")},
		{"LongVals_1KB", []byte("token=" + strings.Repeat("abcdef0123456789", 24) + "&payload=" + strings.Repeat("hello_world_1234", 24) + "&sig=" + strings.Repeat("9876543210fedcba", 16))},
		{"ManyPairs_1KB", []byte(strings.Repeat("param_alpha=value_0123456789&param_beta=text_abcdef&", 20) + "end=1")},
	}

	// Warm up cloned plan cache once outside timing.
	{
		var c FormCursor
		var buf FormBatchBuf
		c.UseBatchBuf(&buf)
		paddedAssign.ReadInto(cases[1].raw, &c)
		var f FormPair
		var idx FormIndex
		for c.Next(&f, &idx) {
		}
	}

	for _, tc := range cases {
		b.Run(tc.name+"/FormCursor_BatchBuf", func(b *testing.B) {
			var c FormCursor
			var buf FormBatchBuf
			c.UseBatchBuf(&buf)
			var f FormPair
			var idx FormIndex
			paddedAssign.ReadInto(tc.raw, &c)
			for c.Next(&f, &idx) {
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				paddedAssign.ReadInto(tc.raw, &c)
				for c.Next(&f, &idx) {
				}
			}
		})
		b.Run(tc.name+"/FormCursor_Stack", func(b *testing.B) {
			var f FormPair
			var idx FormIndex
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				c := paddedAssign.Read(tc.raw)
				for c.Next(&f, &idx) {
				}
			}
		})
		b.Run(tc.name+"/FormReader", func(b *testing.B) {
			var r FormReader
			var ev FormEvent
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = r.Reset(paddedAssign, 0, FormComponents{}, nil)
				pos := 0
				for {
					used, ok, _ := r.Next(tc.raw[pos:], true, &ev)
					pos += used
					if !ok {
						break
					}
				}
			}
		})
	}
}
