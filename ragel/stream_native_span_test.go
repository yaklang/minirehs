package ragel

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func checkNativeSpan(t *testing.T, got, want *Scratch, calls SlotID, n, budget int) {
	t.Helper()
	if got.Stats != want.Stats || got.rawFreq != want.rawFreq || got.Slot(calls) != want.Slot(calls) ||
		!bytes.Equal(got.NormBytes(), want.NormBytes()) {
		t.Fatalf("different results at length %d, decode budget %d", n, budget)
	}
	for j := range got.NormBytes() {
		a, z := got.NormRawRange(j, j+1)
		x, y := want.NormRawRange(j, j+1)
		if a != x || z != y {
			t.Fatalf("length %d, normalized byte %d maps to %d..%d, want %d..%d", n, j, a, z, x, y)
		}
	}
}

// Start or resume at each of the three look-behind offsets, including
// a callback immediately before the first complete vector. Check the
// packed roles and syntax window as well as the actual decoder spans.
func TestCommittedSpanParity(t *testing.T) {
	b := NewBuilder()
	calls := b.Slot("callbacks")
	b.OnMatch(b.Lit("!"), func(c *ActionCtx) { c.AddSlot(calls, 1) })
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	q := p.PureGoView()
	got, want := newContentScratch(t, p), newContentScratch(t, q)
	opt := contentOptions()
	opt.ContentMinBytes = 0
	opt.MaxDecodeBytes = 128 << 10
	check := func(data []byte) {
		t.Helper()
		if err := p.ScanStreamBatch([][]byte{data}, 0, opt, []*Scratch{got}); err != nil {
			t.Fatal(err)
		}
		if _, err := q.ScanStream(data, 0, opt, want); err != nil {
			t.Fatal(err)
		}
		checkNativeSpan(t, got, want, calls, len(data), opt.MaxDecodeBytes)
	}
	withCallbacks := strings.Repeat("!./Aa.中文\n\t", 100)
	continuous := strings.Repeat("A./aBb..中文\n\t", 100)
	for _, pre := range []string{"", "!", "a!", "Aa!"} {
		for _, n := range []int{1, 2, 3, 7, 15, 16, 17, 31, 32, 33, 48, 63, 64, 95, 96, 112, 127, 1008, 1024, 1041} {
			check([]byte(pre + withCallbacks[:n]))
			check([]byte(pre + continuous[:n]))
		}
	}
	// A delimiter can be literal in the first layer but acquire a partner
	// in the next one. Neither a raw callback nor the decode budget may
	// change the lead hint, the open-tag history, or any byte's provenance.
	for _, fragment := range []string{
		"0z/1*2$3<z4>'a\"b", "+word+part/0x12", "/%2Atext%2A/", "a<%78>b",
		`a''b""c""d`, "<m+a\\b>", "a$%7Bb%7D", "0%782e0x2e", "/*text*/x*y/", "a%20b%2Bc",
	} {
		for _, n := range []int{0, 14, 31, 254, 1079, 2047} {
			prefix := "%41" + strings.Repeat("z", n)
			data := []byte(prefix + fragment + "!" + fragment + strings.Repeat("b", 72))
			for _, budget := range []int{len(prefix) + 1, len(prefix) + len(fragment), len(data)} {
				opt.MaxDecodeBytes = budget
				check(data)
			}
		}
	}
}

// A late first substitution materializes the literal prefix. Raw callbacks
// may split that prefix before it exists on the decoded track. Both tracks
// must retain their original match order and byte intervals across drains.
func TestLateDecodePrefixSpans(t *testing.T) {
	b := NewBuilder()
	calls := b.Slot("calls")
	type match struct {
		track                TrackKind
		start, end, from, to int
	}
	var events []match
	b.OnMatch(b.Lit("!"), func(c *ActionCtx) {
		c.AddSlot(calls, 1)
		events = append(events, match{c.Track(), c.MatchStart(), c.MatchEnd(), c.RawStart(), c.RawEnd()})
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	q := p.PureGoView()
	got, want := newContentScratch(t, p), newContentScratch(t, q)
	opt := contentOptions()
	opt.ContentMinBytes = 0
	for _, n := range []int{15, 16, 17, 31, 32, 33, 511, 512, 1079, 1080,
		decodeStageBufCap - 4, decodeStageBufCap, decodeStageBufCap + 17, 2*decodeStageBufCap + 19} {
		for _, tail := range []string{"!+Ab+CD", "!+a b+C", "雪!É/0*", "!<a>b<c", "!<a\nB+c", "!>a<b+c"} {
			prefix := strings.Repeat("a", n-len(tail)) + tail
			data := []byte(prefix + "%21Note!%2521" + strings.Repeat("b", 72))
			for _, budget := range []int{n + 2, n + 3, len(data)} {
				opt.MaxDecodeBytes = budget
				events = nil
				if err := p.ScanStreamBatch([][]byte{data}, 0, opt, []*Scratch{got}); err != nil {
					t.Fatal(err)
				}
				native := events
				events = nil
				if _, err := q.ScanStream(data, 0, opt, want); err != nil {
					t.Fatal(err)
				}
				checkNativeSpan(t, got, want, calls, len(data), budget)
				if !slices.Equal(native, events) {
					t.Fatalf("prefix %d tail %q budget %d: callbacks %v, want %v", n, tail, budget, native, events)
				}
			}
		}
	}
}

// A one-byte after-break action is dormant at SOI. Its first occurrence
// may coincide with a genuine anchored prefix, or follow a line break
// within the lookahead itself. Reuse each lane across these cases.
func TestDormantLineAndAnchoredOverlap(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		b := NewBuilder()
		line, first, exact, visits := b.Slot("line"), b.Slot("first"), b.Slot("trim"), b.Slot("callback")
		b.OnLinePrefixAfterBreakTrack(TrackMaskDecoded, true, func(c *ActionCtx) { c.AddSlot(line, 1) }, "a", "b")
		if mixed {
			b.OnLinePrefixTrack(false, TrackMaskRaw, true, func(c *ActionCtx) { c.AddSlot(first, 1) }, "az")
		}
		b.OnPrefix(PrefixTrimSOI, true, func(c *ActionCtx) { c.AddSlot(exact, 1) }, "abc")
		b.OnMatch(b.Lit("!"), func(c *ActionCtx) { c.AddSlot(visits, 1) })
		p, err := b.Compile()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Close() })
		q := p.PureGoView()
		got, want := newContentScratch(t, p), newContentScratch(t, q)
		opts := contentOptions()
		opts.ContentMinBytes = 0
		for _, start := range []string{"a", "ab", "abc", "  AbC", "a!", "a\nb", "!\ra", "az", "%41%0Ab", "%41%42c"} {
			data := []byte(start + "-head%20part" + strings.Repeat("v", 64) + "\r\nA!%0Ab")
			if err := p.ScanStreamBatch([][]byte{data}, 0, opts, []*Scratch{got}); err != nil {
				t.Fatal(err)
			}
			if _, err := q.ScanStream(data, 0, opts, want); err != nil {
				t.Fatal(err)
			}
			if got.Stats != want.Stats || got.TrackSlot(TrackDecoded, line) == 0 {
				t.Fatalf("missing decoded line event or unequal statistics for %q", start)
			}
			for _, tr := range []TrackKind{TrackRaw, TrackDecoded} {
				for _, slot := range []SlotID{first, exact, line, visits} {
					if got.TrackSlot(tr, slot) != want.TrackSlot(tr, slot) {
						t.Fatalf("mixed %t prefix %q track %d slot %d differs", mixed, start, tr, slot)
					}
				}
			}
		}
	}
}

// A raw action splits the first queue, sometimes leaving too few bytes
// for another native chunk. Its backing slices are shared with Go but
// only the native head, tail and lookahead decide when to drain.
func TestDecoderTailAfterCallback(t *testing.T) {
	b := NewBuilder()
	hit := b.Slot("hit")
	b.OnMatch(b.Lit("!"), func(c *ActionCtx) { c.AddSlot(hit, 1) })
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	q := p.PureGoView()
	x, y := newContentScratch(t, p), newContentScratch(t, q)
	o := contentOptions()
	o.ContentMinBytes = 0
	for _, size := range []int{46, 59, 1077, 1078, 1079, 1080, 1081, 2041, 2045, 2160, 2179} {
		for _, pre := range []string{"%41", "aa/", "0B/"} {
			for _, end := range []string{
				"N>Text a0/1/2/3", "AbC+z%20Q!%2B3", "<aB>0x2e0x2e",
				"%2F%2Aok%2A%2F", "a日b%20Z!b日", "alpha''aa/\n",
				"a<%78>b", "a$%7Bb%7D", "a/%2Atext%2A/", "0%782e0x2e",
			} {
				data := []byte(pre + strings.Repeat("b", size-len(pre)) + "!" + end)
				for _, budget := range []int{size + 3, len(data), 0} {
					o.MaxDecodeBytes = budget
					if _, err = p.ScanStream(data, 0, o, x); err != nil {
						t.Fatal(err)
					}
					if _, err = q.ScanStream(data, 0, o, y); err != nil {
						t.Fatal(err)
					}
					checkNativeSpan(t, x, y, hit, len(data), budget)
				}
			}
		}
	}
}

// A batch can stop at a Go action with a short raw tail, including
// immediately before an escape or another action. Check the observable
// order within each lane independently of the batch's track scheduling.
func TestRegionActionTail(t *testing.T) {
	type event struct {
		track                    TrackKind
		from, to, rawFrom, rawTo int
		eof                      bool
	}
	var events [8][]event
	record := func(c *ActionCtx, eof bool) {
		k := c.RawInput()[0] - 'A'
		events[k] = append(events[k], event{c.Track(), c.MatchStart(), c.MatchEnd(), c.RawStart(), c.RawEnd(), eof})
	}
	b := NewBuilder()
	hits := b.Slot("visits")
	flag := b.Flag("park")
	b.OnMatch(b.Lit("!"), func(c *ActionCtx) {
		record(c, false)
		c.AddSlot(hits, 1)
	})
	b.RuleFlag(flag, b.LitI("park"))
	b.InMachine(MachineMain, func(m *MachineBuilder) { m.OnEOF(func(c *ActionCtx) { record(c, true) }) })
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	s, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	q := p.PureGoView()
	ref := newContentScratch(t, q)
	inputs := []string{
		"A!%21Park%20West", "B-May-01!park+%21+blue", "C-Map%20!%2521Park",
		"D!East!Park!Lake", "E-Tuesday!%20", "F-new-day!" + strings.Repeat("t", 47),
		"G-new-day!" + strings.Repeat("u", 48), "H-New-Day!%21午后Park",
	}
	opts := contentOptions()
	for _, budget := range []int{0, 9, 10, 11, 12, 13, 32, 0} {
		opts.MaxDecodeBytes = budget
		opts.ContentMinBytes = budget % 2
		var seen int
		visit := func(k int, raw []byte, got *Scratch) {
			if k != seen {
				t.Fatalf("visit %d, want %d", k, seen)
			}
			seen++
			actual := events[k]
			events[k] = nil
			if _, err := q.ScanStream(raw, 0, opts, ref); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(actual, events[k]) {
				t.Fatalf("lane %d, budget %d, got %v, want %v", k, budget, actual, events[k])
			}
			events[k] = nil
			checkNativeSpan(t, got, ref, hits, len(raw), budget)
			for track := TrackRaw; track <= TrackBase64; track++ {
				if got.TrackSlot(track, hits) != ref.TrackSlot(track, hits) || got.TrackHasFlag(track, flag) != ref.TrackHasFlag(track, flag) {
					t.Fatalf("lane %d, track %d changed", k, track)
				}
			}
		}
		if err := s.Begin(0, opts, RegionLimits{}, visit); err != nil {
			t.Fatal(err)
		}
		for k, v := range inputs {
			if ok, err := s.Push(k, []byte(v)); !ok || err != nil {
				t.Fatalf("push %d: %v", k, err)
			}
		}
		if _, err := s.Finish(); err != nil || seen != len(inputs) {
			t.Fatalf("visits %d, error %v", seen, err)
		}
	}
}
