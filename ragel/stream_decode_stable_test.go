package ragel

import (
	"reflect"
	"strings"
	"testing"
)

func TestStableQueueMatchesStagedDecode(t *testing.T) {
	type output struct {
		norm     []byte
		from, to []int32
		stats    StreamStats
	}
	var sd streamDecoder
	decode := func(raw []byte, capacity int, staged bool) (output, bool) {
		sd.reset(len(raw))
		words := normEndpointWords(capacity)
		x := output{norm: make([]byte, capacity), from: make([]int32, words), to: make([]int32, words)}
		for i := range raw {
			sd.stepRawByte(raw, i, x.norm, x.from, x.to, &x.stats)
		}
		if staged {
			sd.q1MayDecode = 1
		}
		sd.finish(x.norm, x.from, x.to, &x.stats)
		return x, x.stats.HasDecoded && !sd.s1FlagsChecked
	}
	for _, tc := range []struct {
		text   string
		direct bool
	}{
		{"Prefix%41Blue%20雪", true},
		{"%2541", false},
		{"%41" + strings.Repeat("B", 1078), true},
		{"%41" + strings.Repeat("B", 1079), true},
		{"%41" + strings.Repeat("B", 1080), false},
		{strings.Repeat("A", 2048) + "%41", false},
		{"%2b%2F%2a", false},
		{"%41%42%43", true},
	} {
		raw := []byte(tc.text)
		for _, capacity := range []int{len(raw), denseNormLimit + 1} {
			got, direct := decode(raw, capacity, false)
			want, _ := decode(raw, capacity, true)
			if direct != tc.direct || !reflect.DeepEqual(got, want) {
				t.Fatalf("length %d capacity %d direct %t, want %t, decoded %q vs %q", len(raw), capacity, direct, tc.direct, got.norm[:got.stats.NormLen], want.norm[:want.stats.NormLen])
			}
		}
	}
}

func TestReuseDecodeQueuesAcrossEngines(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	pure := p.PureGoView()
	shared, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()
	opts := StreamOptions{EnableInlineDecode: true, EnableSketch12: true, CollectMorphology: true, MaxDecodeBytes: 65537}
	for i, text := range []string{
		strings.Repeat("AS%2541%2520", 480),
		"%42",
		strings.Repeat("ab%2543AS", 360),
		strings.Repeat("x%2b%41%20", 880),
		"blue%41",
		strings.Repeat("xy%41AS", 9200),
		"%252541",
		strings.Repeat("AS%20", 777),
	} {
		raw := []byte(text)
		engine := p
		if i == 2 || i == 5 {
			engine = pure
		}
		ref, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for _, sc := range []*Scratch{shared, ref} {
			if _, err := engine.ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
		}
		if !reflect.DeepEqual(shared.Stats, ref.Stats) || !reflect.DeepEqual(shared.NormBytes(), ref.NormBytes()) {
			t.Fatalf("stale decoder data at step %d", i)
		}
		for j := range ref.NormBytes() {
			x, y := ref.NormRawRange(j, j+1)
			a, b := shared.NormRawRange(j, j+1)
			if x != a || y != b {
				t.Fatalf("stale mapping at step %d byte %d", i, j)
			}
		}
		if err := ref.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
