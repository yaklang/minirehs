package ragel

import (
	"bytes"
	"hash/fnv"
	"strings"
	"testing"
)

func assignmentExample(t testing.TB) *FormPlan {
	t.Helper()
	s := AssignmentSpec{Keys: []Word{
		{1, "page", WordExact, 1, true},
		{2, "sort", WordExact, 2, true},
		{3, "age", WordExact, 4, true},
	}, Fragments: []LiteralBit{{0, "%2"}, {1, "%2f"}, {2, "On"}, {3, "rr"}}, Followed: 1}
	s.Tags['+'] = 1
	s.Tags['%'] = 2
	s.Tags['='] = 4
	s.Tags['/'] = 8
	p, err := CompileAssignments(s)
	if err != nil {
		t.Fatal(err)
	}
	return newFormProjection(t).WithAssignments(p)
}

func refAssignment(b []byte, more bool) Assignment {
	low := bytes.Clone(b)
	for i, c := range low {
		if c >= 'A' && c <= 'Z' {
			low[i] = c + 32
		}
	}
	k, v, _ := bytes.Cut(low, []byte("="))
	var a Assignment
	h := fnv.New32a()
	h.Write(k)
	a.KeyHash = h.Sum32()
	switch string(k) {
	case "page":
		a.KeyClass = 1
	case "sort":
		a.KeyClass = 2
	case "age":
		a.KeyClass = 4
	}
	for i, part := range [][]byte{k, v} {
		var tags uint16
		for j, c := range []byte("+%=/") {
			if bytes.IndexByte(part, c) >= 0 {
				tags |= 1 << j
			}
		}
		var mask uint64
		for j, q := range []string{"%2", "%2f", "on", "rr"} {
			if pos := strings.Index(string(part), q); pos >= 0 && (j != 0 || pos+2 < len(part) || more || i == 0 && len(k) < len(low)) {
				mask |= 1 << j
			}
		}
		if i == 0 {
			a.KeyTags, a.KeyTokens = tags, mask
		} else {
			a.ValueTags, a.ValueTokens = tags, mask
		}
	}
	return a
}

func checkAssignmentProjection(t testing.TB, p *FormPlan, b []byte, cut int) {
	t.Helper()
	ref := p.WithAssignments(nil).Read(b)
	cur := p.Read(b)
	var streaming FormReader
	if streaming.Reset(p, 11, FormComponents{}, nil) != nil {
		t.Fatal("reset")
	}
	for i, block := range [][]byte{b[:cut], b[cut:]} {
		for {
			var event FormEvent
			n, ok, err := streaming.Next(block, i == 1, &event)
			if err != nil || n > len(block) || n == 0 && len(block) != 0 {
				t.Fatal("read", err)
			}
			block = block[n:]
			if !ok {
				if len(block) > 0 {
					t.Fatal("dropped tail")
				}
				break
			}
			var got, want FormPair
			if !ref.Next(&want, nil) || !cur.Next(&got, nil) || got != want || cur.Details() != ref.Details() {
				t.Fatalf("framing changed %+v/%+v", got, want)
			}
			expected := refAssignment(b[got.Start:got.End], got.End < len(b))
			if cur.Assignment() != expected || streaming.Assignment() != expected {
				t.Fatalf("split %d field %q one=%+v streamed=%+v want=%+v", cut, b[got.Start:got.End], cur.Assignment(), streaming.Assignment(), expected)
			}
			if len(block) == 0 {
				break
			}
		}
	}
	if cur.Next(new(FormPair), nil) || ref.Next(new(FormPair), nil) {
		t.Fatal("uncommitted input")
	}
}
func TestFormAssignmentProjection(t *testing.T) {
	p := assignmentExample(t)
	for _, s := range []string{"", "PAGE=/a+b&sort=down&Age=23", "Page=rrra+rR&On=one", "a=%2f&b=%2", "%2=F&term=x%2&x=%2", "none&&keyonly&b==c&", "%22tAg%3D=x&k=%22tag%3dq%22", "age==&aGe=/%2F", "A+%2R=Y&o=n&z=R&r=+"} {
		for i := 0; i <= len(s); i++ {
			checkAssignmentProjection(t, p, []byte(s), i)
		}
	}
	for _, decl := range []AssignmentSpec{{Keys: []Word{{ID: 1, Text: "nn"}}}, {Followed: 1}, {Fragments: []LiteralBit{{67, "key"}}}} {
		if _, err := CompileAssignments(decl); err == nil {
			t.Fatal("invalid assignment program")
		}
	}
	raw := []byte("PAGE=/a+b&sort=down&Age=23")
	if n := testing.AllocsPerRun(200, func() {
		c := p.Read(raw)
		var f FormPair
		for c.Next(&f, nil) {
			if c.Assignment().KeyClass == 0 {
				panic("missing class")
			}
		}
	}); n != 0 {
		t.Fatalf("allocs %.2f", n)
	}
}
func FuzzFormAssignmentProjection(f *testing.F) {
	p := assignmentExample(f)
	for _, s := range []string{"page=one&age=%2F", "&&a==&", "o=n&%2=R&k=%2", "a=%22tag%3dON%22", "sort=a+b&b=RR"} {
		f.Add([]byte(s), uint16(2))
	}
	f.Fuzz(func(t *testing.T, b []byte, cut uint16) {
		if len(b) > 2048 {
			t.Skip()
		}
		checkAssignmentProjection(t, p, b, int(cut)%(len(b)+1))
	})
}

func TestFormProjectionResetAndIsolation(t *testing.T) {
	p := assignmentExample(t)
	var r FormReader
	var e FormEvent
	for i, plan := range []*FormPlan{p, p.WithAssignments(nil), p} {
		if err := r.Reset(plan, 0, FormComponents{}, nil); err != nil {
			t.Fatal(err)
		}
		b := []byte("PAGE=/%2F+rr")
		if _, ok, err := r.Next(b, true, &e); !ok || err != nil {
			t.Fatal(err)
		}
		if (r.Assignment() == (Assignment{})) != (i == 1) {
			t.Fatal("previous field survived reset")
		}
		if e.ValueFlags != 5 || !e.Rooted {
			t.Fatalf("wrong translated tags: %+v", e)
		}
	}
}

func TestFormValueInstructionsAcrossChunks(t *testing.T) {
	spec := FormSpec{}
	spec.ValueFlags['+'], spec.ValueFlags[' '], spec.ValueFlags['&'] = 1, 2, 4
	var a AssignmentSpec
	a.Tags['+'], a.Tags[' '], a.Tags['&'] = 8, 16, 32
	a.Fragments = []LiteralBit{{0, "+x"}, {1, "x+"}, {2, "++"}, {3, "r+"}, {4, "&x"}}
	a.Followed = 1 << 2
	actions, err := CompileAssignments(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, compile := range []func(FormSpec) (*FormPlan, error){CompileFormPlan, CompileQueryPlan} {
		base, err := compile(spec)
		if err != nil {
			t.Fatal(err)
		}
		plan := base.WithAssignments(actions)
		b := []byte("a=x+Xr++&b=++")
		for _, p := range []*FormPlan{base, plan, plan.WithAssignments(nil)} {
			for cut := 0; cut <= len(b); cut++ {
				var r FormReader
				if r.Reset(p, 0, FormComponents{}, nil) != nil {
					t.Fatal("reset")
				}
				count := 0
				for part, chunk := range [][]byte{b[:cut], b[cut:]} {
					for {
						var e FormEvent
						n, ok, err := r.Next(chunk, part == 1, &e)
						if err != nil {
							t.Fatal(err)
						}
						chunk = chunk[n:]
						if !ok {
							break
						}
						want := uint16(2)
						if p.literalPlus {
							want = 1
						}
						if e.ValueFlags != want || !e.Plus {
							t.Fatalf("split %d tags %+v", cut, e)
						}
						var tokens uint64
						var tags uint16
						if p == plan {
							tags = 8
							if count == 0 {
								tokens = 15
							}
						}
						got := r.Assignment()
						if got.ValueTags != tags || got.ValueTokens != tokens {
							t.Fatalf("split %d value %d: %+v", cut, count, got)
						}
						count++
						if len(chunk) == 0 {
							break
						}
					}
				}
				if count != 2 {
					t.Fatalf("split %d count %d", cut, count)
				}
			}
		}
	}
}

func TestAssignmentAlternateKeyProjection(t *testing.T) {
	assignments, err := CompileAssignments(AssignmentSpec{})
	if err != nil {
		t.Fatal(err)
	}
	base, _ := CompileFormPlan(FormSpec{})
	var mapping [256]byte
	for i := range mapping {
		mapping[i] = byte(i) | 32
	}
	with := base.WithAssignments(assignments.WithKeyMap(mapping))
	without := base.WithAssignments(assignments)
	mapping = [256]byte{}
	raw := []byte("A_X=one&a_x=two&bi.b=three")
	cur, plain := with.Read(raw), without.Read(raw)
	var pair FormPair
	var prev Assignment
	for j := 0; cur.Next(&pair, nil); j++ {
		v := cur.Assignment()
		if !plain.Next(&pair, nil) {
			t.Fatal("missing base")
		}
		orig := plain.Assignment()
		if v.KeyHash != orig.KeyHash || orig.MappedHash != 0 || v.MappedHash == 0 || j == 0 && v.KeyHash == v.MappedHash {
			t.Fatal(j, v, orig)
		}
		if j == 1 && v.MappedHash != prev.MappedHash {
			t.Fatal("case changed")
		}
		prev = v
	}
	var r FormReader
	if err := r.Reset(with, 0, FormComponents{}, nil); err != nil {
		t.Fatal(err)
	}
	var e FormEvent
	for i, c := range raw {
		_, ok, err := r.Next([]byte{c}, i == len(raw)-1, &e)
		if err != nil {
			t.Fatal(err)
		}
		if i == len(raw)-1 && (!ok || prev != r.Assignment()) {
			t.Fatal("split projection")
		}
	}
}

func TestAssignmentKeyCandidates(t *testing.T) {
	long := strings.Repeat("b", 64)
	a, err := CompileAssignments(AssignmentSpec{
		Keys: []Word{
			{1, "page", WordExact, 1, true}, {2, "PAGE", WordExact, 2, true},
			{3, "pages", WordExact, 4, true}, {4, "page+size", WordExact, 8, true},
			{63, "age", WordExact, 16, true}, {64, long, WordExact, 32, true},
		},
		Fragments: []LiteralBit{{0, "age"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var pad [256]bool
	pad[' '], pad['\t'] = true, true
	p, err := newFormProjection(t).WithAssignments(a).WithAssignmentPadding(pad)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		want Class
	}{
		{"", 0}, {"PaGe", 3}, {"Pag", 0}, {"pAGEs", 4}, {"page+size", 8},
		{"page size", 0}, {"pXpage", 0}, {"age", 16}, {long, 32}, {long + "b", 0},
	} {
		// Trailing padding at EOF restores a snapshot of the pending key.
		// At '=' it is interior and must participate in the comparison.
		for _, tail := range []string{"\t ", "=blue", "\t =blue"} {
			raw := []byte("  " + tc.name + tail)
			want := tc.want
			if tail == "\t =blue" {
				want = 0
			}
			c := p.Read(raw)
			var pair FormPair
			if !c.Next(&pair, nil) || c.Assignment().KeyClass != want || pair.Start != 0 || pair.End != len(raw) {
				t.Fatalf("key %q got %+v want class %d", raw, c.Assignment(), want)
			}
			if tc.name == "pXpage" && c.Assignment().KeyTokens != 1 {
				t.Fatal("key miss disabled independent fragment matching")
			}
			for cut := 0; cut <= len(raw); cut++ {
				var r FormReader
				var e FormEvent
				if err := r.Reset(p, 9, FormComponents{}, nil); err != nil {
					t.Fatal(err)
				}
				if n, ok, err := r.Next(raw[:cut], false, &e); n != cut || ok || err != nil {
					t.Fatal("prefix", cut, err)
				}
				n, ok, err := r.Next(raw[cut:], true, &e)
				if err != nil || !ok || n != len(raw)-cut || r.Assignment() != c.Assignment() || r.AssignmentEdges() != c.AssignmentEdges() || e.Start != 9 || e.End != len(raw)+9 {
					t.Fatalf("key %q cut %d got %+v want %+v", raw, cut, r.Assignment(), c.Assignment())
				}
			}
		}
	}
}

func TestAssignmentKeyLimits(t *testing.T) {
	key := Word{ID: 1, Text: "key", Match: WordExact, FoldASCII: true}
	for _, keys := range [][]Word{
		{key, key}, {{0, "key", WordExact, 1, true}}, {{65, "key", WordExact, 1, true}},
		{{1, "", WordExact, 1, true}}, {{1, strings.Repeat("a", 65), WordExact, 1, true}},
		make([]Word, 65),
	} {
		if _, err := CompileAssignments(AssignmentSpec{Keys: keys}); err == nil {
			t.Fatal("accepted invalid key declaration")
		}
	}
}

func TestFormValueBlocksAndPlusLedger(t *testing.T) {
	var spec FormSpec
	spec.Root, spec.MaxDepth, spec.MaxPartBytes = '/', 4, 12
	var a AssignmentSpec
	for i := range spec.ValueFlags {
		spec.ValueFlags[i] = 1 << (i & 15)
		a.Tags[i] = 1 << ((i >> 4) & 15)
	}
	a.Fragments = []LiteralBit{{0, "+x"}, {1, "%2"}, {2, "%20"}, {3, "xy"}}
	a.Followed = 1 << 1
	assignment, err := CompileAssignments(a)
	if err != nil {
		t.Fatal(err)
	}
	var pad [256]bool
	pad[' '] = true
	for _, compile := range []func(FormSpec) (*FormPlan, error){CompileFormPlan, CompileQueryPlan} {
		base, err := compile(spec)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := base.WithAssignments(assignment).WithAssignmentPadding(pad)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []*FormPlan{plan, plan.WithAssignments(nil)} {
			for n := 0; n < 4; n++ {
				// Vary the alignment of the delimiter, pending match and
				// padding. Overflow the ledger in both the key and value.
				raw := []byte("?book-item[1]=/" + strings.Repeat("z", n) +
					"=a?b[xy]%2&+++++++++=a+b&k=++++++++++x%20xy%2  ")
				cur := p.Read(raw)
				var reader FormReader
				if err := reader.Reset(p, 0, FormComponents{}, nil); err != nil {
					t.Fatal(err)
				}
				var pair FormPair
				var index FormIndex
				for pos := range raw {
					// A one-byte feed cannot use a four-byte action group.
					var e FormEvent
					used, ok, err := reader.Next(raw[pos:pos+1], pos+1 == len(raw), &e)
					if err != nil || used != 1 {
						t.Fatal("scalar feed", pos, err)
					}
					if !ok {
						continue
					}
					if !cur.Next(&pair, &index) || pair != e.FormPair || cur.Details() != e.FormDetails ||
						cur.Assignment() != reader.Assignment() || cur.AssignmentEdges() != reader.AssignmentEdges() ||
						index != *reader.Index() {
						t.Fatalf("projection mismatch at %d, alignment %d", pos, n)
					}
					for _, start := range []int{pair.Start, pair.Equal + 1, pair.End - 2} {
						want := raw[start:pair.End]
						dst := make([]byte, len(want))
						changed, valid := cur.Copy(dst, start, pair.End)
						if !p.literalPlus {
							want = bytes.ReplaceAll(want, []byte("+"), []byte(" "))
						}
						if !valid || !bytes.Equal(dst, want) || changed != !bytes.Equal(want, raw[start:pair.End]) {
							t.Fatalf("copy mismatch at %d, start %d", pos, start)
						}
					}
				}
				if cur.Next(&pair, &index) {
					t.Fatal("extra field")
				}
			}
		}
	}
}
