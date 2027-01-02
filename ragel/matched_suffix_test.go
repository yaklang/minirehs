package ragel

import (
	"strings"
	"testing"
)

func TestMatchedSuffixCommit(t *testing.T) {
	b := NewBuilder()
	word := b.LitI("cmd:")
	id := b.Chain("cmd", 0, Step(word))
	head, err := CompileASCIIClassifier([]string{" *[a-z][a-z0-9]*"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileMatchedSuffix(SuffixSpec{Head: head, AtStart: true, Tracks: TrackMaskRaw | TrackMaskDecoded, Group: &SuffixGroup{Open: '[', Close: ']', Quotes: "'\"", Escape: '\\', Trailing: " ;"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ObserveFirstSuffix("empty", b.Lit(""), p); err == nil {
		t.Fatal("non-consuming trigger")
	}
	g, err := b.ObserveFirstSuffix("group", word, p)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := CompileASCIIClassifier([]string{"(ok)?;?", "(ok)?;?,"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := CompileMatchedSuffix(SuffixSpec{Head: plain, Prefix: 2, Tracks: TrackMaskRaw | TrackMaskDecoded})
	if err != nil {
		t.Fatal(err)
	}
	tag, err := b.ObserveFirstSuffix("field", b.Lit("tag="), plan)
	if err != nil {
		t.Fatal(err)
	}
	pg, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	for _, q := range []*Program{pg, pg.PureGoView()} {
		w, err := q.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		for _, test := range []struct {
			src        string
			tr         TrackKind
			group, tag uint64
			pos        int
		}{
			{"CMD: read1[] ;", 0, 1, 0, 0}, {"CMD: read1[] ;z", 0, 0, 0, 0}, {"cmd:r['it\\'s ]'] ", 0, 1, 0, 0}, {"cmd:r[[]", 0, 0, 0, 0},
			{"cmd:r[a[[]]]", 0, 1, 0, 0}, {"cmd:r[a[[]]]]", 0, 0, 0, 0}, {"cmd:r[\"x]", 0, 0, 0, 0}, {" cmd:r[]", 0, 0, 0, 0},
			{"cmd:r%5Ba%5D", 1, 1, 0, 0}, {"tag=", 0, 0, 1, 4}, {"xtag=ok;", 0, 0, 1, 5}, {"tag=ok, more", 0, 0, 2, 4},
			{"a%20tag=ok", 1, 0, 1, 6}, {"tag=x,tag=ok", 0, 0, 0, 4}, {"tag=oK", 0, 0, 0, 4}, {"tAg=ok", 0, 0, 0, 0},
			{"cmd:r[" + strings.Repeat("x", 4096) + "]", 0, 1, 0, 0}, {"tag=ok," + strings.Repeat("z", 4096), 0, 0, 2, 4},
		} {
			src := []byte(test.src)
			if _, err = q.ScanStream(src, 0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true, MaxDecodeBytes: 8192}, w); err != nil {
				t.Fatal(err)
			}
			a := w.Actions()
			clear(src)
			clear(w.NormBytes())
			_, x := g.Result(a, test.tr)
			pos, y := tag.Result(a, test.tr)
			if x != test.group || y != test.tag || pos != test.pos || x != 0 && a.Chain(test.tr, id).Hits == 0 {
				t.Errorf("length %d track %d got %d/%d/%d want %d/%d/%d", len(test.src), test.tr, x, y, pos, test.group, test.tag, test.pos)
			}
		}
	}
}
