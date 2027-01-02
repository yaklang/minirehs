package ragel

import (
	"bytes"
	"encoding/base64"
	"math/rand"
	"strings"
	"testing"
)

func TestRecordTextProjection(t *testing.T) {
	spec := recordExample()
	spec.Tags = Base64WordTags()
	spec.Tags['.'] |= 8
	spec.Tags['/'] |= 16
	spec.Tags['C'] |= 32
	base, err := CompileRecordPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	tails, err := CompileLiteralMask([]LiteralBit{{0, "OK"}, {1, ".ok"}, {72, "k"}, {3, "green"}})
	if err != nil {
		t.Fatal(err)
	}
	path := testLabelPlan(t)
	p, err := base.WithText(RecordTextSpec{Terminal: tails, TerminalFrom: '.', Path: path, FollowedBy: 1, MemberPreviewMax: 128})
	if err != nil {
		t.Fatal(err)
	}
	if base.flags['.']&recProject != 0 || base.textPlan != nil {
		t.Fatal("mutated base grammar")
	}
	seenPreview := false
	check := func(raw []byte) {
		t.Helper()
		r, old, legacy := p.Read(raw), base.Read(raw), p.Read(raw)
		var v, w, z RecordString
		var f RecordTextFacts
		for {
			ok := r.NextText(&v, &f)
			if ok != old.Next(&w) || ok != legacy.Next(&z) || v != w || v != z || r.AcceptedProfiles() != old.AcceptedProfiles() || r.HasRootScalar() != old.HasRootScalar() {
				t.Fatalf("projection changed grammar at position %d of %d", r.pos, len(raw))
			}
			if !ok {
				if f != (RecordTextFacts{}) || r.NextText(&v, &f) {
					t.Fatal("late or stale event")
				}
				break
			}
			src := raw[v.Start:v.End]
			var want RecordTextFacts
			if len(src) > 0 {
				want.FirstTags = spec.Tags[src[0]]
				want.LastTags = spec.Tags[src[len(src)-1]]
			}
			if i := bytes.IndexByte(src, '.'); i >= 0 {
				want.Terminal[0], want.Terminal[1] = tails.Terminal(src[i:])
			}
			want.Preview = !v.Element && len(src) <= 128 && Base64WordPreview(src, v.Tags)
			seenPreview = seenPreview || want.Preview
			if i := bytes.LastIndexByte(src, '/'); i >= 0 {
				labels := path.Read(src)
				want.Separators = uint16(bytes.Count(src, []byte{'/'}))
				want.SingleDirectories = uint16(labels.SingleDirectories)
				want.LeafWidth = uint16(labels.End - labels.Leaf)
				want.LeafSeparators = uint16(labels.Count - 1)
				want.LeafStartsSeparator = i+1 < len(src) && src[i+1] == '.'
				want.LongestRepeat = uint16(labels.LongestRepeat)
				want.LabelStatus = labels.Status
				if labels.Status == 0 {
					for j := labels.Count - 2; j >= 1 && labels.Parts[j+1]&1 != 0; j-- {
						want.InnerClasses |= labels.Parts[j]
					}
				}
			}
			if f != want {
				t.Fatalf("string width %d element %t got %+v want %+v", len(src), v.Element, f, want)
			}
		}
		if r.RootArray() != (r.Accepted() && raw[0] == '[') {
			t.Fatal("root form mismatch")
		}
	}
	for _, s := range []string{"", "{}", "[]", "[", "{\"a\":\"\"}", "{\"a\":\"Catalog.oK\",\"b\":\"ok\",\"c\":\"a/b/.Green\"}", "[\"a;b\",\"a/b/c/AAa.b.c\",\"b/\",\".\"]", "{\"a\":\"a/.ok\",\"a\":0}", "{\"a\":\"a/.ok\",\"b\":\"open}", "[\"a//b.oK\",\"note / item\"]"} {
		check([]byte(s))
	}
	for _, s := range []string{"a/root.xxx.abc.def", "a/root.xxx.note.def", "x/y.xxx.abc/a.def.abc", "x./leaf.a.b.def.abc", "x/0.xxx.def", "p/a..b.def", "x/end.", "p/.abc.def", "p/x" + strings.Repeat(".abc", 15), "p/x" + strings.Repeat(".abc", 16)} {
		check([]byte("[\"" + s + "\"]"))
	}
	for _, n := range []int{12, 14, 15, 16, 17, 18, 19, 22, 23, 24, 25, 30, 96, 97, 128} {
		v := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte("book club "), 1+n/10)[:n])
		check([]byte("{\"kind\":\"" + v + "\"}"))
		check([]byte("[\"" + v + "\"]"))
	}
	if !seenPreview {
		t.Fatal("preview positive not exercised")
	}
	random := rand.New(rand.NewSource(44))
	for j := 0; j < 450; j++ {
		alphabet := "ABCDEFGHabcdefgh1234_-"
		if j%2 != 0 {
			alphabet += "./"
		}
		v := make([]byte, j%145)
		for i := range v {
			v[i] = alphabet[random.Intn(len(alphabet))]
		}
		check([]byte("{\"kind\":\"" + string(v) + "\",\"more\":\"a/b/c.OK\"}"))
	}
}

func TestRecordTextBudgetAndReuse(t *testing.T) {
	spec := recordExample()
	spec.MaxBytes = 65535
	q, err := CompileRecordPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	p, err := q.WithText(RecordTextSpec{Path: testLabelPlan(t), MemberPreviewMax: 128})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("[\"a/" + strings.Repeat("F", 65529) + "\"]")
	run := func() {
		r := p.Read(data)
		var v RecordString
		var f RecordTextFacts
		if !r.NextText(&v, &f) || f.LongestRepeat != 65529 || f.LeafWidth != 65529 || f.SingleDirectories != 1 || r.NextText(&v, &f) || !r.Accepted() {
			t.Fatal("incorrect maximum-length projection")
		}
	}
	if n := testing.AllocsPerRun(4, run); n != 0 {
		t.Fatalf("reader allocated %v", n)
	}
	tooLong := p.Read(append(data, ' '))
	if tooLong.NextText(new(RecordString), new(RecordTextFacts)) || tooLong.Accepted() {
		t.Fatal("accepted over budget")
	}
	for _, bad := range []RecordTextSpec{{MemberPreviewMax: -1}, {MemberPreviewMax: 681}, {TerminalFrom: '.'}, {Terminal: new(LiteralMask)}, {Path: new(LabelPlan)}, {FollowedBy: 1}} {
		if _, err := q.WithText(bad); err == nil {
			t.Fatal("invalid subscription accepted")
		}
	}
	if _, err := p.WithText(RecordTextSpec{}); err == nil {
		t.Fatal("duplicate subscription accepted")
	}
}

func TestRecordTextSelection(t *testing.T) {
	base, err := CompileRecordPlan(recordExample())
	if err != nil {
		t.Fatal(err)
	}
	dict, err := CompileLiteralMask([]LiteralBit{{0, "book"}, {65, "ok"}})
	if err != nil {
		t.Fatal(err)
	}
	full, err := base.WithText(RecordTextSpec{Terminal: dict})
	if err != nil {
		t.Fatal(err)
	}
	dotted, err := base.WithText(RecordTextSpec{Terminal: dict, TerminalFrom: '.'})
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range []*RecordPlan{base, full, dotted} {
		r := p.Read([]byte("{\"a\":\"/book\",\"b\":\"a.Book\",\"c\":\"\"}"))
		var v RecordString
		var x RecordTextFacts
		for k := 0; k < 3; k++ {
			if !r.NextText(&v, &x) {
				t.Fatalf("no event %d", k)
			}
			var want RecordTextFacts
			if k == 0 {
				want.FirstTags = 1
			}
			if i == 1 && k == 0 || i > 0 && k == 1 {
				want.Terminal = [2]uint64{1, 2}
			}
			if x != want {
				t.Fatalf("plan %d string %d got %+v want %+v", i, k, x, want)
			}
		}
		if r.NextText(&v, &x) || !r.Accepted() {
			t.Fatal("missing commit")
		}
	}
}
