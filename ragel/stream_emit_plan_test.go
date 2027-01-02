//go:build cgo

package ragel

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestForkEmissionPlan(t *testing.T) {
	type event struct {
		track                    TrackKind
		from, to, rawFrom, rawTo int
	}
	actions := make(map[*Scratch][]event)
	x := configuredProductPrefixMachine(t, false, func(b *Builder, _ SlotID, _ FlagID, _ ChainID) {
		b.OnMatch(b.Lit("|"), func(c *ActionCtx) {
			actions[c.sc] = append(actions[c.sc], event{c.Track(), c.MatchStart(), c.MatchEnd(), c.RawStart(), c.RawEnd()})
		})
	})
	if !x.stream.hasC99Fast() {
		t.Skip("native scanner unavailable")
	}
	check := func(field string, cap int) {
		t.Helper()
		data := []byte(field)
		opt := x.modes[1]
		opt.MaxDecodeBytes = cap
		clear(actions)
		x.check(t, data, 0, opt)
		if !slices.Equal(actions[x.fast], actions[x.slow]) {
			t.Fatalf("different callback streams for length %d, cap %d", len(data), cap)
		}
		checkNativeSpan(t, x.fast, x.slow, x.events, len(data), cap)
	}
	// Cross group and queue boundaries. An uppercase
	// digit in the spelling of an escape must not count as output case.
	for off := 0; off < 16; off++ {
		for _, body := range []string{
			"%2B%2F%20%7c%25%32%31", "%41%62%43%44%2B%45",
			"green+tea%20ice%2Fwater", "green+tea%20ice%2Fwater ",
			"北区%20小路%E2%98%83%7C", "<note+a%20B>+home", "0%30/7&date=2026%2F12",
			"notes%zz%20%4%20end", "a%20%00b%2B%3Ctag%3E",
		} {
			prefix := "%20" + strings.Repeat("n", off)
			field := prefix + body + strings.Repeat("m", 32) + "|after%7Cclose"
			for _, limit := range []int{len(prefix) + 1, len(prefix) + 2, len(prefix) + 18, len(field)} {
				check(field, limit)
			}
		}
	}
	// Keep all named and numeric spellings, including prefixes that
	// coincide with field separators. Exercise both sides of a fork.
	for _, atom := range []string{
		"&LT;", "&Gt;", "&AMp;", "&Quot;", "&APOS;", "&Tab;", "&NEWLINE;",
		"&comma;", "&Colon;", "&sol;", "&Lpar;", "&rpar;", "&#65;", "&#x41;",
		"&color=blue", "&amperes=5", "&zone=west", "&a", "&&", "&amp",
	} {
		for _, start := range []string{"abc", "%20abc"} {
			field := start + atom + "more%7C" + strings.Repeat("n", 32)
			for cut := len(start); cut <= len(start)+len(atom); cut++ {
				check(field, cut)
			}
			check(field, len(field))
		}
	}
	for v := 0; v < 256; v++ {
		s := "%20" + strings.Repeat("t", v%16) + fmt.Sprintf("%%%02X%%%02x", v, v) + strings.Repeat("e", 32) + "%7C"
		check(s, len(s))
	}
	for _, n := range []int{255, 1079, 2044, 4097} {
		s := "%20" + strings.Repeat("n", n) + "%7C" + strings.Repeat("%4Daple+Hill%2F%20Pond+%7C", 20) + "|end"
		check(s, len(s))
	}
}

// Use the normal raw and decoded tracks, two independent products,
// statistics and the same statement of work for baseline and candidate.
func BenchmarkForkEmissionPlan(b *testing.B) {
	x := newProductPrefixTest(b)
	if !x.stream.hasC99Fast() {
		b.Skip("native scanner unavailable")
	}
	opt := x.modes[1]
	for _, tc := range []struct {
		name, head, text string
		n                int
	}{
		{"short", "%20", "North%20Park%202026", 1},
		{"labels", "%20", "ShadedHillWinterPointHikingTrail", 64},
		{"words", "%20", "Tide%20Pool%20at%20South%20Cove%2E", 52},
		{"encoded", "%20", "%42%69%72%64%20%6D%61%70", 64},
		{"form", "%20", "blue+bird+2026%2F11%2F14&zone=west&title=", 48},
		{"mixed", "%20", "Fall%20Walk%2C+Maple/Leaf%20山川%20Caf%C3%A9-09.", 84},
		{"plain", "", "ShadedHillWinterPointHikingTrail", 64},
	} {
		data := []byte(tc.head + strings.Repeat(tc.text, tc.n))
		b.Run(tc.name, func(b *testing.B) {
			if _, err := x.stream.ScanStream(data, 0, opt, x.fast); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := x.stream.ScanStream(data, 0, opt, x.fast); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
