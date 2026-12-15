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
