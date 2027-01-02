package ragel

import (
	"strings"
	"testing"
)

func TestDecodedPrefixCounters(t *testing.T) {
	b := NewBuilder()
	var high []byte
	for i := 128; i < 256; i++ {
		high = append(high, byte(i))
	}
	if b.ObserveDecodedPrefix(DecodedPrefix{}) == nil {
		t.Fatal("zero bound accepted")
	}
	spec := DecodedPrefix{Limit: 65, AlternateLimit: 275, AlternateFirst: "#/", Sets: [4]string{";", ";,;{", " ", string(high)}}
	if b.ObserveDecodedPrefix(spec) != nil || b.ObserveDecodedPrefix(spec) == nil {
		t.Fatal("prefix binding")
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	for _, capacity := range []int{59, 4096} {
		opts := StreamOptions{CollectMorphology: true, EnableInlineDecode: true, MaxDecodeBytes: capacity}
		for _, head := range []string{"%2523", "%2F", "%20", "%00", "%3B"} {
			for _, unit := range []string{"abc;def,,;x{foo ", "雪雨山川é ", "ab%3B%7b%20%25", "%C2%AA{xyz,", "word%00%20", "{;,"} {
				raw := []byte(head + strings.Repeat(unit, 134))
				if _, err := p.ScanStream(raw, 0, opts, sc); err != nil {
					t.Fatal(err)
				}
				v := sc.NormBytes()
				if len(v) == 0 {
					t.Fatal("empty result")
				}
				limit := int(spec.Limit)
				if strings.IndexByte(spec.AlternateFirst, v[0]) >= 0 {
					limit = int(spec.AlternateLimit)
				}
				var want [4]uint16
				for _, c := range v[:min(len(v), limit)] {
					for k, set := range spec.Sets {
						if strings.IndexByte(set, c) >= 0 {
							want[k]++
						}
					}
				}
				if got := sc.Stats.NormPrefix; got != want {
					t.Fatalf("cap=%d head=%q unit=%q len=%d got=%v want=%v", capacity, head, unit, len(v), got, want)
				}
				if _, err := p.ScanStream([]byte("plain"), 0, opts, sc); err != nil || sc.Stats.NormPrefix != [4]uint16{} {
					t.Fatalf("reset: %v %v", sc.Stats.NormPrefix, err)
				}
			}
		}
	}
}
