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

func TestPercentForkProbe(t *testing.T) {
	// Every pair of bytes after a percent sign, including truncated
	// escapes at the decode limit. The full decoder defines the fork.
	var sd streamDecoder
	raw := []byte("href=%00%AF")
	const at = 5
	var stats StreamStats
	for i := 0; i < 1<<16; i++ {
		raw[at+1], raw[at+2] = byte(i>>8), byte(i)
		for _, end := range []int{at + 1, at + 2, at + 3, len(raw)} {
			sd.decLimit = end
			var ref StreamStats
			step := decodeOneStep(raw[at:end], raw[:at], 0, false, false, false, false, false, false, -1, &ref)
			if sd.changesAt(raw, at, &stats) != step.changed {
				t.Fatalf("probe mismatch at %x", raw[:end])
			}
		}
	}
	sd.seenPlus, sd.s0.convertQueryPlus, sd.decLimit = true, true, 2
	if !sd.changesAt([]byte("+%"), 1, &stats) {
		t.Fatal("translated plus in prefix did not cause a fork")
	}
	if !reflect.DeepEqual(stats, StreamStats{}) {
		t.Fatal("probe changed live counters")
	}
}

func TestPercentASCIIEndpoints(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	const hex = "0123456789ABCDEF"
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for b := byte(32); b < 128; b++ {
			raw := []byte{'%', hex[b>>4], hex[b&15]}
			if _, err = engine.ScanStream(raw, 0, StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 3}, sc); err != nil {
				t.Fatal(err)
			}
			out := sc.NormBytes()
			if len(out) != 1 || out[0] != asciiLowerLUT[b] || sc.Stats.URLEncBytes != 3 {
				t.Fatalf("%s decoded as %q, encoded bytes %d", raw, out, sc.Stats.URLEncBytes)
			}
			if from, to := sc.NormRawRange(0, 1); from != 0 || to != 3 {
				t.Fatalf("%s mapped to [%d,%d)", raw, from, to)
			}
		}
	}
}
