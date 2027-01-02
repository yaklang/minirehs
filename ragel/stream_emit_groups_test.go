//go:build cgo

package ragel

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Compare the decoder at a raw handoff, before a final drain could hide
// a divergent queue. Disabling base64 selects STREAM_GENERAL with the
// same decoder, products and AC program but no grouped prefix execution.
func TestForkEmissionGroups(t *testing.T) {
	x := configuredProductPrefixMachine(t, false, func(b *Builder, _ SlotID, _ FlagID, _ ChainID) {
		b.OnMatch(b.Lit("|"), func(*ActionCtx) {})
	})
	p := x.stream
	if !p.hasC99Fast() {
		t.Skip("native scanner unavailable")
	}
	fast, ref := newContentScratch(t, p), newContentScratch(t, p)
	sameQueue := func(a, b *decodeStageBuf, n int) bool {
		return slices.Equal(a.data[:n], b.data[:n]) &&
			slices.Equal(a.rawFrom[:n], b.rawFrom[:n]) && slices.Equal(a.rawTo[:n], b.rawTo[:n])
	}
	check := func(s string, limit int, mode regionMode) {
		t.Helper()
		data := []byte(s)
		run := func(sc *Scratch, grouped bool) int {
			opts := x.modes[1]
			opts.EnableBase64Peek = grouped
			opts.MaxDecodeBytes = limit
			var lv scanLoopVars
			p.prepareScanStream(data, 0, &opts, sc, &lv, true, mode)
			lv.resetRaw()
			if !lv.useC99 {
				t.Fatal("missing native decoder")
			}
			return p.runC99RawFast(data, 0, &opts, sc, &lv)
		}
		got, want := run(fast, true), run(ref, false)
		a, b := &fast.cgo.raw.sd, &ref.cgo.raw.sd
		if got != want || *a != *b || !sameQueue(&fast.sd.q1, &ref.sd.q1, int(a.q1_tail)) ||
			!sameQueue(&fast.sd.q2, &ref.sd.q2, int(a.q2_tail)) {
			av, bv := reflect.ValueOf(a).Elem(), reflect.ValueOf(b).Elem()
			for j := 0; j < av.NumField(); j++ {
				if !av.Field(j).Equal(bv.Field(j)) {
					t.Logf("different decoder member %s", av.Type().Field(j).Name)
				}
			}
			t.Fatalf("native decoder mismatch length=%d budget=%d mode=%d cursor=%d/%d q1=%d/%d q2=%d/%d",
				len(s), limit, mode, got, want, a.q1_tail, b.q1_tail, a.q2_tail, b.q2_tail)
		}
		if mode == regionAuto {
			opts := x.modes[1]
			opts.MaxDecodeBytes = limit
			x.check(t, data, 0, opts)
			checkNativeSpan(t, x.fast, x.slow, x.events, len(s), limit)
		}
	}
	for _, tc := range emitGroupFields {
		field := strings.Repeat(tc.part, tc.repeat)
		check(field, len(field), regionAuto)
	}
	for _, mode := range []regionMode{regionAuto, regionLiteralPlus, regionJSONString} {
		for _, pad := range []int{0, 1, 2, 3, 251, 1078, 2041, 3100} {
			head := "%20" + strings.Repeat("m", pad)
			for _, part := range []string{"ab+%2BAB", "a%4F+%41", "bb%zz+", "C&zone=2", "0%30%2f", "b&amp;C", "z<ab+cd>", "a山%C3%A9", "abc\nABC"} {
				s := head + part + "|" + strings.Repeat("after", 8)
				for _, budget := range []int{len(head) + 2, len(head) + 4, len(s)} {
					check(s, budget, mode)
				}
			}
		}
	}
}

func TestStreamFastParityCleanReuse(t *testing.T) {
	p := contentProgram(t)
	opts := contentOptions()
	opts.ContentMinBytes = 0
	opts.SkipLegacyMaterialize = true
	opts.CollectChainPositions = true
	plan, err := p.CompileRegionPlan(opts)
	if err != nil {
		t.Fatal(err)
	}
	if plan.kernel.start == nil {
		t.Skip("requires compiled native startup")
	}
	sc := newContentScratch(t, p)
	ws := &arenaExecWorkspace{plan: plan}
	run := func(s string) {
		t.Helper()
		if err := p.scanStreamArenaWS([][]byte{[]byte(s)}, 0, opts, []*Scratch{sc}, nil, ws); err != nil {
			t.Fatal(err)
		}
	}
	if err := sc.SetSyntax(SyntaxOptions{Languages: SyntaxTokens}); err != nil {
		t.Fatal(err)
	}
	run("blue%20green field")
	if err := sc.SetSyntax(SyntaxOptions{}); err != nil {
		t.Fatal(err)
	}
	if sc.rawTrack.grammar == nil || sc.decTrack.grammar == nil {
		t.Fatal("expected retained raw and decoded grammars")
	}
	run("plain field/01")
	if !sc.rawTrackClean || sc.cgo.raw.arena_clean_eof != 1 {
		t.Fatalf("expected clean raw EOF after syntax, mode=%d tokens=%d", sc.cgo.raw.arena_clean_eof, sc.cgo.raw.token_count)
	}
	// A clean lane can carry position observations until its next start.
	sc.rawTrack.positions.add(1, 3)
	run("abcdefghijklmnopqrst%2fblue")
	if !sc.rawTrackClean || !sc.decTrackClean || sc.cgo.raw.arena_clean_eof != 2 {
		t.Fatal("lowercase run prevented clean fused EOF")
	}
	if string(sc.NormBytes()) != "abcdefghijklmnopqrst/blue" {
		t.Fatalf("unexpected norm bytes: %q", string(sc.NormBytes()))
	}
	for _, tr := range []TrackKind{TrackRaw, TrackDecoded} {
		if pos, ok := sc.TrackChainPositions(tr); !ok || pos.Count != 0 {
			t.Fatalf("track %d retained positions", tr)
		}
	}
	run("Abcdefghijklmnopqrst%2fblue")
	if sc.rawTrackClean {
		t.Fatal("uppercase run bypassed the extra track check")
	}
}

var emitGroupFields = []struct {
	name   string
	part   string
	repeat int
}{
	{"short", "what%20time+is+the+train%3F", 1},
	{"medium", "city=Xi%27an&start=14%3A30&stop=West+Lake&date=2026-08-22&", 4},
	{"form", "trip=West+Gate%2C+Pier%20B&day=02%2F12&note=see+you+at+10%3A00&", 48},
	{"speech", "Are%20we%20still%20on%20for%20lunch%3F+I%27ll+bring+coffee%2E+", 33},
	{"dense", "%4C%61%6B%65%20%73%69%64%65%20%74%72%61%69%6C%2E", 60},
	{"mixed", "plan=明天%20Let%27s+go+to+the+Caf%C3%A9%20🏔%20山路&time=8%3A00&", 64},
	{"words", "View%20ofNorthHill.gardens.nearBridge.WalkHome_", 48},
	{"plain", "View of North Hill gardens near Bridge. Walk Home. ", 48},
}

func BenchmarkForkEmissionGroups(b *testing.B) {
	x := newProductPrefixTest(b)
	if !x.stream.hasC99Fast() {
		b.Skip("native scanner unavailable")
	}
	opts := x.modes[1]
	for _, tc := range emitGroupFields {
		field := []byte(strings.Repeat(tc.part, tc.repeat))
		b.Run(tc.name, func(b *testing.B) {
			if _, err := x.stream.ScanStream(field, 0, opts, x.fast); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(field)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := x.stream.ScanStream(field, 0, opts, x.fast); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
